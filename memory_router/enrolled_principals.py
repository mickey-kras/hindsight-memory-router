"""Agent principals of the router database (#1246).

The configuration has the principals that start the system. An admin creates each other
agent here, and the agent host gets its token with a one-time enrolment code. Each
principal is one row: an error in one of them changes nothing for the others, and a
change applies to the next request without a restart.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from .db import Database, Tx
from .errors import HttpError
from .logging import log_event
from .principals import (
    HUMAN_SOURCE,
    OWNED_SEPARATOR,
    PRINCIPAL_ID_PATTERN,
    TOKEN_PREFIX,
    Authentication,
    PrincipalGrant,
    PrincipalResolver,
    PrincipalSession,
)

_LOG = logging.getLogger("memory_router.enrolled_principals")
CODE_PREFIX = "mre_"  # noqa: S105  # nosec B105 - code format prefix, not a credential
CODE_TTL_MS = 30 * 60 * 1000
MAX_PRINCIPALS = 10_000
PENDING, ACTIVE, SUSPENDED, REVOKED = "pending", "active", "suspended", "revoked"
_CODE = re.compile(r"mre_([0-9a-f]{32})_([0-9a-f]{64})")
# Compared with the secret of an unknown key or code, so each request does the same work.
_DUMMY_DIGEST = hashlib.sha256(b"enrolled-principal:unknown").hexdigest()
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS enrolled_principals "
    "(principal_id TEXT PRIMARY KEY, role TEXT NOT NULL, state TEXT NOT NULL, "
    "created_by TEXT NOT NULL, created_at_ms BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS enrolled_keys "
    "(key_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL, secret_digest TEXT NOT NULL, "
    "created_at_ms BIGINT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS idx_enrolled_keys_principal ON enrolled_keys(principal_id)",
    "CREATE TABLE IF NOT EXISTS enrolment_codes "
    "(code_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL, secret_digest TEXT NOT NULL, "
    "expires_at_ms BIGINT NOT NULL, used INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS idx_enrolment_codes_principal ON enrolment_codes(principal_id)",
    "CREATE TABLE IF NOT EXISTS enrolled_principal_events "
    "(event_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL, action TEXT NOT NULL, "
    "actor TEXT NOT NULL, at_ms BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_enrolled_principal_events_principal "
    "ON enrolled_principal_events(principal_id, at_ms)",
    # The banks and the scopes that a person gave to one of their agents (#1247).
    "CREATE TABLE IF NOT EXISTS owned_grants "
    "(principal_id TEXT NOT NULL, bank TEXT NOT NULL, scopes TEXT NOT NULL, "
    "PRIMARY KEY(principal_id, bank))",
    "CREATE TABLE IF NOT EXISTS owned_banks "
    "(bank_id TEXT PRIMARY KEY, owner TEXT NOT NULL, created_at_ms BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_owned_banks_owner ON owned_banks(owner)",
)
# Columns of #1247 on a table that an earlier release made.
_COLUMNS = (("owner", "TEXT"), ("locked", "INTEGER NOT NULL DEFAULT 0"))
# The state that each admin action gives, and the states that the action can start from.
_TRANSITIONS = {
    "suspend": (SUSPENDED, (PENDING, ACTIVE)),
    "revoke": (REVOKED, (PENDING, ACTIVE, SUSPENDED)),
}


def _owner_suspended(row: dict[str, Any]) -> bool:
    return row["state"] == SUSPENDED and row["owner"] is not None and not row["locked"]


async def _now_ms(tx: Tx) -> int:
    if tx.dialect == "postgres":
        row = await tx.fetchone(
            "SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms"
        )
        return int((row or {})["now_ms"])
    return time.time_ns() // 1_000_000


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("ascii")).hexdigest()


def _not_found() -> HttpError:
    return HttpError(404, "principal_not_found", "no enrolled principal has this ID")


def _enrolment_refused() -> HttpError:
    # One answer for each cause: a caller cannot learn which codes exist.
    return HttpError(401, "enrolment_refused", "the enrolment code is not valid")


@dataclass(frozen=True, slots=True)
class IssuedCode:
    code: str
    expires_at_ms: int


@dataclass(frozen=True, slots=True)
class IssuedToken:
    principal_id: str
    key_id: str
    token: str


class EnrolledPrincipals:
    def __init__(self, db: Database, resolver: PrincipalResolver) -> None:
        self.db = db
        self.resolver = resolver

    async def initialize(self) -> None:
        async with self.db.transaction(capacity_lock=True) as tx:
            for statement in _SCHEMA:
                await tx.execute(statement)
            for column, kind in _COLUMNS:
                if not await tx.column_exists("enrolled_principals", column):
                    await tx.execute(f"ALTER TABLE enrolled_principals ADD COLUMN {column} {kind}")
            await tx.execute(
                "CREATE INDEX IF NOT EXISTS idx_enrolled_principals_owner "
                "ON enrolled_principals(owner)"
            )
        self.resolver.enrolled_authenticate = self.authenticate
        self.resolver.enrolled_current = self.current
        self.resolver.person_grants = self.person_grants
        self.resolver.enrolled = self

    def _require_new_id(self, principal_id: str) -> None:
        if principal_id in {".", ".."} or not PRINCIPAL_ID_PATTERN.fullmatch(principal_id):
            raise HttpError(400, "invalid_request", "principal_id is not a valid principal ID")
        principals = self.resolver.registry.principals
        if principal_id in principals:
            raise HttpError(409, "principal_exists", "the configuration has this principal ID")
        # The ID of a person can have the separator, so compare with each complete ID.
        if any(
            person.source == HUMAN_SOURCE and principal_id.startswith(person_id + OWNED_SEPARATOR)
            for person_id, person in principals.items()
        ):
            # Only the person makes an ID in their namespace, through the owner API.
            raise HttpError(400, "invalid_request", "the ID is in the namespace of a person")

    def _require_role(self, role: str) -> None:
        if role not in self.resolver.registry.roles:
            raise HttpError(400, "unknown_role", "the configuration has no such role")

    async def _record(self, tx: Tx, principal_id: str, action: str, actor: str, now: int) -> None:
        await tx.execute(
            "INSERT INTO enrolled_principal_events(event_id,principal_id,action,actor,at_ms) "
            "VALUES(?,?,?,?,?)",
            (secrets.token_hex(16), principal_id, action, actor, now),
        )

    async def _issue_code(self, tx: Tx, principal_id: str, now: int) -> IssuedCode:
        # One code for each principal: a new code makes the earlier codes of no use.
        await tx.execute(
            "UPDATE enrolment_codes SET used=1 WHERE principal_id=? AND used=0", (principal_id,)
        )
        await tx.execute("DELETE FROM enrolment_codes WHERE expires_at_ms<=?", (now,))
        code_id, secret = secrets.token_hex(16), secrets.token_hex(32)
        expires = now + CODE_TTL_MS
        await tx.execute(
            "INSERT INTO enrolment_codes(code_id,principal_id,secret_digest,expires_at_ms) "
            "VALUES(?,?,?,?)",
            (code_id, principal_id, _digest(secret), expires),
        )
        return IssuedCode(f"{CODE_PREFIX}{code_id}_{secret}", expires)

    async def create(self, principal_id: str, role: str, actor: str) -> IssuedCode:
        """A new principal in the state `pending`, and its first enrolment code."""
        self._require_new_id(principal_id)
        self._require_role(role)
        async with self.db.transaction(capacity_lock=True) as tx:
            return await self._insert(tx, principal_id, role, actor, None)

    async def _insert(
        self, tx: Tx, principal_id: str, role: str, actor: str, owner: str | None
    ) -> IssuedCode:
        now = await _now_ms(tx)
        count = await tx.fetchone("SELECT COUNT(*) AS count FROM enrolled_principals")
        if count is not None and int(count["count"]) >= MAX_PRINCIPALS:
            raise HttpError(429, "principal_capacity", "no room for more enrolled principals")
        # A revoked ID stays: a new agent cannot take the name of an old one.
        row = await tx.fetchone(
            "INSERT INTO enrolled_principals"
            "(principal_id,role,state,created_by,created_at_ms,updated_at_ms,owner) "
            "VALUES(?,?,?,?,?,?,?) ON CONFLICT(principal_id) DO NOTHING RETURNING principal_id",
            (principal_id, role, PENDING, actor, now, now, owner),
        )
        if row is None:
            raise HttpError(409, "principal_exists", "an enrolled principal has this ID")
        await self._record(tx, principal_id, "create", actor, now)
        return await self._issue_code(tx, principal_id, now)

    async def _locked_row(self, tx: Tx, principal_id: str, owner: str | None) -> dict[str, Any]:
        """The row of a principal, locked for a change. A person sees only their agents."""
        row = await tx.fetchone(
            tx.select_for_update(
                "SELECT state,owner,locked FROM enrolled_principals WHERE principal_id=?"
            ),
            (principal_id,),
        )
        if row is None or (owner is not None and row["owner"] != owner):
            raise _not_found()
        if owner is not None and row["locked"]:
            raise HttpError(409, "principal_locked", "an admin suspended this agent")
        return row

    async def new_code(self, principal_id: str, actor: str, owner: str | None = None) -> IssuedCode:
        """A code for the first key, or for a new key that replaces the present keys."""
        async with self.db.transaction(capacity_lock=True) as tx:
            now = await _now_ms(tx)
            row = await self._locked_row(tx, principal_id, owner)
            if row["state"] not in (PENDING, ACTIVE):
                raise HttpError(
                    409, "principal_not_active", "the principal is suspended or revoked"
                )
            await self._record(tx, principal_id, "code", actor, now)
            return await self._issue_code(tx, principal_id, now)

    async def set_state(
        self, principal_id: str, action: str, actor: str, owner: str | None = None
    ) -> str:
        """Suspend, resume or revoke a principal. Returns the new state.

        With `owner`, the person does the action on their agent. Without it, an admin does:
        the person cannot then resume an agent that the admin suspended.
        """
        async with self.db.transaction(capacity_lock=True) as tx:
            now = await _now_ms(tx)
            row = await self._locked_row(tx, principal_id, owner)
            state = str(row["state"])
            if action == "resume":
                if state != SUSPENDED:
                    raise HttpError(
                        409, "principal_state_conflict", "the principal is not suspended"
                    )
                key = await tx.fetchone(
                    "SELECT key_id FROM enrolled_keys WHERE principal_id=? AND revoked=0",
                    (principal_id,),
                )
                target = ACTIVE if key is not None else PENDING
            else:
                target, sources = _TRANSITIONS[action]
                # An admin can hold an agent that its owner suspended, without a resume first.
                hold = owner is None and action == "suspend" and _owner_suspended(row)
                if state not in sources and not hold:
                    raise HttpError(409, "principal_state_conflict", f"the principal is {state}")
            locked = int(owner is None and target == SUSPENDED)
            await tx.execute(
                "UPDATE enrolled_principals SET state=?,updated_at_ms=?,locked=? "
                "WHERE principal_id=?",
                (target, now, locked, principal_id),
            )
            if target == REVOKED:
                await tx.execute(
                    "UPDATE enrolled_keys SET revoked=1 WHERE principal_id=?", (principal_id,)
                )
            if target in (SUSPENDED, REVOKED):
                await tx.execute(
                    "UPDATE enrolment_codes SET used=1 WHERE principal_id=?", (principal_id,)
                )
            await self._record(tx, principal_id, action, actor, now)
            return target

    async def exchange(self, code: str) -> IssuedToken:
        """Give the token of a principal for its enrolment code, one time."""
        match = _CODE.fullmatch(code)
        code_id, secret = (match.group(1), match.group(2)) if match else ("", "")
        async with self.db.transaction(capacity_lock=True) as tx:
            now = await _now_ms(tx)
            row = await tx.fetchone(
                tx.select_for_update(
                    "SELECT c.principal_id,c.secret_digest,p.state FROM enrolment_codes c "
                    "JOIN enrolled_principals p ON p.principal_id=c.principal_id "
                    "WHERE c.code_id=? AND c.used=0 AND c.expires_at_ms>?"
                ),
                (code_id, now),
            )
            expected = str(row["secret_digest"]) if row is not None else _DUMMY_DIGEST
            valid = hmac.compare_digest(_digest(secret or "0"), expected)
            if row is None or not valid or row["state"] not in (PENDING, ACTIVE):
                raise _enrolment_refused()
            principal_id = str(row["principal_id"])
            await tx.execute("UPDATE enrolment_codes SET used=1 WHERE code_id=?", (code_id,))
            # The new key replaces each earlier key: a rotation leaves one live token.
            await tx.execute(
                "UPDATE enrolled_keys SET revoked=1 WHERE principal_id=?", (principal_id,)
            )
            key_id, key_secret = secrets.token_hex(16), secrets.token_hex(32)
            await tx.execute(
                "INSERT INTO enrolled_keys(key_id,principal_id,secret_digest,created_at_ms) "
                "VALUES(?,?,?,?)",
                (key_id, principal_id, _digest(key_secret), now),
            )
            await tx.execute(
                "UPDATE enrolled_principals SET state=?,updated_at_ms=? WHERE principal_id=?",
                (ACTIVE, now, principal_id),
            )
            await self._record(tx, principal_id, "enrol", f"code:{code_id}", now)
        log_event(
            _LOG,
            "info",
            "principal_enrolled",
            principal=principal_id,
            token_key_id=key_id,
            source="http",
            outcome="healthy",
        )
        return IssuedToken(principal_id, key_id, f"{TOKEN_PREFIX}{key_id}_{key_secret}")

    async def authenticate(self, key_id: str, secret: str) -> Authentication:
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT k.principal_id,k.secret_digest,k.revoked,p.role,p.state,p.owner "
                "FROM enrolled_keys k JOIN enrolled_principals p ON p.principal_id=k.principal_id "
                "WHERE k.key_id=?",
                (key_id,),
            )
            expected = str(row["secret_digest"]) if row is not None else _DUMMY_DIGEST
            valid = hmac.compare_digest(_digest(secret), expected)
            if row is None:
                return Authentication("unknown-key")
            principal_id = str(row["principal_id"])
            if not valid:
                return Authentication("wrong-secret", principal_id=principal_id, key_id=key_id)
            if row["revoked"] or row["state"] != ACTIVE:
                return Authentication("revoked", principal_id=principal_id, key_id=key_id)
            session = await self._session(tx, row, key_id)
        if session is None:
            # Only this principal stops: its role or its owner is gone, or the
            # configuration took its ID.
            log_event(
                _LOG,
                "warning",
                "enrolled_principal_unusable",
                principal=principal_id,
                token_key_id=key_id,
                source="http",
                outcome="failed",
            )
            return Authentication("revoked", principal_id=principal_id, key_id=key_id)
        return Authentication("ok", session)

    async def _session(self, tx: Tx, row: dict[str, Any], key_id: str) -> PrincipalSession | None:
        principal_id, owner = str(row["principal_id"]), row["owner"]
        if owner is None:
            return self.resolver.enrolled_session(principal_id, key_id, str(row["role"]))
        grants = await self.effective_grants(tx, principal_id, str(owner))
        return self.resolver.owned_session(principal_id, key_id, str(owner), grants)

    async def owner_scopes(self, tx: Tx, owner: str) -> dict[str, set[str]]:
        """The scopes that a person can give to an agent, for each bank of the person.

        A bank of the person is one that they made here, or one that the configuration
        grants to them. An agent never gets more than the person has.
        """
        person = self.resolver.owner(owner)
        if person is None:
            return {}
        allowed = set(self.resolver.registry.owners.agent_scopes)
        scopes = {grant.bank: allowed & set(grant.scopes) for grant in person.grants}
        rows = await tx.fetchall("SELECT bank_id FROM owned_banks WHERE owner=?", (owner,))
        scopes.update({str(row["bank_id"]): set(allowed) for row in rows})
        return {bank: granted for bank, granted in scopes.items() if granted}

    async def effective_grants(self, tx: Tx, principal_id: str, owner: str) -> list[PrincipalGrant]:
        """The stored grants of an agent, cut to what its owner can give now."""
        available = await self.owner_scopes(tx, owner)
        rows = await tx.fetchall(
            "SELECT bank,scopes FROM owned_grants WHERE principal_id=? ORDER BY bank",
            (principal_id,),
        )
        grants = []
        for row in rows:
            allowed = available.get(str(row["bank"]), set())
            scopes = [scope for scope in json.loads(row["scopes"]) if scope in allowed]
            if scopes:
                grants.append(PrincipalGrant(bank=str(row["bank"]), scopes=scopes))
        return grants

    async def store_grants(
        self, tx: Tx, principal_id: str, grants: Sequence[PrincipalGrant]
    ) -> None:
        await tx.execute("DELETE FROM owned_grants WHERE principal_id=?", (principal_id,))
        for grant in grants:
            await tx.execute(
                "INSERT INTO owned_grants(principal_id,bank,scopes) VALUES(?,?,?)",
                (principal_id, grant.bank, json.dumps(sorted(grant.scopes))),
            )

    async def current(self, principal_id: str) -> PrincipalSession | None:
        """The session that an active principal gets now, for a check of a queued operation."""
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT principal_id,role,owner FROM enrolled_principals "
                "WHERE principal_id=? AND state=?",
                (principal_id, ACTIVE),
            )
            return await self._session(tx, row, "-") if row is not None else None

    async def rows(self, tx: Tx, owner: str | None = None) -> list[dict[str, Any]]:
        """The principals, or only the agents of one person, without codes or tokens."""
        now = await _now_ms(tx)
        rows = await tx.fetchall(
            "SELECT p.principal_id,p.role,p.state,p.created_by,p.created_at_ms,p.updated_at_ms,"
            "p.owner,p.locked,"
            "(SELECT k.key_id FROM enrolled_keys k WHERE k.principal_id=p.principal_id "
            "AND k.revoked=0) AS key_id,"
            "(SELECT MAX(c.expires_at_ms) FROM enrolment_codes c "
            "WHERE c.principal_id=p.principal_id AND c.used=0 AND c.expires_at_ms>?) "
            "AS code_expires_at_ms "
            # The cast gives PostgreSQL the type of a parameter that is only in `IS NULL`.
            "FROM enrolled_principals p WHERE (CAST(? AS TEXT) IS NULL OR p.owner=?) "
            "ORDER BY p.principal_id",
            (now, owner, owner),
        )
        roles = self.resolver.registry.roles
        return [
            {
                **row,
                "locked": bool(row["locked"]),
                # The agent of a person has no role: the person gives its grants.
                "role_known": row["role"] in roles or row["owner"] is not None,
            }
            for row in rows
        ]

    async def principals(self) -> list[dict[str, Any]]:
        async with self.db.transaction() as tx:
            return await self.rows(tx)

    async def person_grants(self, owner: str) -> list[PrincipalGrant]:
        """The grants of a person on the banks that they made here."""
        if self.resolver.owner(owner) is None:
            return []
        scopes = sorted(self.resolver.registry.owners.agent_scopes)
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(
                "SELECT bank_id FROM owned_banks WHERE owner=? ORDER BY bank_id", (owner,)
            )
        return [PrincipalGrant(bank=str(row["bank_id"]), scopes=scopes) for row in rows]
