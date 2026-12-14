"""Agent principals of the router database (#1246).

The configuration has the principals that start the system. An admin creates each other
agent here, and the agent host gets its token with a one-time enrolment code. Each
principal is one row: an error in one of them changes nothing for the others, and a
change applies to the next request without a restart.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any

from .db import Database, Tx
from .errors import HttpError
from .logging import log_event
from .principals import (
    PRINCIPAL_ID_PATTERN,
    TOKEN_PREFIX,
    Authentication,
    PrincipalResolver,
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
)
# The state that each admin action gives, and the states that the action can start from.
_TRANSITIONS = {
    "suspend": (SUSPENDED, (PENDING, ACTIVE)),
    "revoke": (REVOKED, (PENDING, ACTIVE, SUSPENDED)),
}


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
        self.resolver.enrolled_authenticate = self.authenticate
        self.resolver.enrolled_role = self.active_role

    def _require_new_id(self, principal_id: str) -> None:
        if principal_id in {".", ".."} or not PRINCIPAL_ID_PATTERN.fullmatch(principal_id):
            raise HttpError(400, "invalid_request", "principal_id is not a valid principal ID")
        if principal_id in self.resolver.registry.principals:
            raise HttpError(409, "principal_exists", "the configuration has this principal ID")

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
            now = await _now_ms(tx)
            count = await tx.fetchone("SELECT COUNT(*) AS count FROM enrolled_principals")
            if count is not None and int(count["count"]) >= MAX_PRINCIPALS:
                raise HttpError(429, "principal_capacity", "no room for more enrolled principals")
            # A revoked ID stays: a new agent cannot take the name of an old one.
            row = await tx.fetchone(
                "INSERT INTO enrolled_principals"
                "(principal_id,role,state,created_by,created_at_ms,updated_at_ms) "
                "VALUES(?,?,?,?,?,?) ON CONFLICT(principal_id) DO NOTHING RETURNING principal_id",
                (principal_id, role, PENDING, actor, now, now),
            )
            if row is None:
                raise HttpError(409, "principal_exists", "an enrolled principal has this ID")
            await self._record(tx, principal_id, "create", actor, now)
            return await self._issue_code(tx, principal_id, now)

    async def new_code(self, principal_id: str, actor: str) -> IssuedCode:
        """A code for the first key, or for a new key that replaces the present keys."""
        async with self.db.transaction(capacity_lock=True) as tx:
            now = await _now_ms(tx)
            row = await tx.fetchone(
                tx.select_for_update("SELECT state FROM enrolled_principals WHERE principal_id=?"),
                (principal_id,),
            )
            if row is None:
                raise _not_found()
            if row["state"] not in (PENDING, ACTIVE):
                raise HttpError(
                    409, "principal_not_active", "the principal is suspended or revoked"
                )
            await self._record(tx, principal_id, "code", actor, now)
            return await self._issue_code(tx, principal_id, now)

    async def set_state(self, principal_id: str, action: str, actor: str) -> str:
        """Suspend, resume or revoke a principal. Returns the new state."""
        async with self.db.transaction(capacity_lock=True) as tx:
            now = await _now_ms(tx)
            row = await tx.fetchone(
                tx.select_for_update("SELECT state FROM enrolled_principals WHERE principal_id=?"),
                (principal_id,),
            )
            if row is None:
                raise _not_found()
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
                if state not in sources:
                    raise HttpError(409, "principal_state_conflict", f"the principal is {state}")
            await tx.execute(
                "UPDATE enrolled_principals SET state=?,updated_at_ms=? WHERE principal_id=?",
                (target, now, principal_id),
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
                "SELECT k.principal_id,k.secret_digest,k.revoked,p.role,p.state "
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
        session = self.resolver.enrolled_session(principal_id, key_id, str(row["role"]))
        if session is None:
            # Only this principal stops: its role is gone, or the configuration took its ID.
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

    async def active_role(self, principal_id: str) -> str | None:
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT role FROM enrolled_principals WHERE principal_id=? AND state=?",
                (principal_id, ACTIVE),
            )
        return str(row["role"]) if row is not None else None

    async def principals(self) -> list[dict[str, Any]]:
        async with self.db.transaction() as tx:
            now = await _now_ms(tx)
            rows = await tx.fetchall(
                "SELECT p.principal_id,p.role,p.state,p.created_by,p.created_at_ms,p.updated_at_ms,"
                "(SELECT k.key_id FROM enrolled_keys k WHERE k.principal_id=p.principal_id "
                "AND k.revoked=0) AS key_id,"
                "(SELECT MAX(c.expires_at_ms) FROM enrolment_codes c "
                "WHERE c.principal_id=p.principal_id AND c.used=0 AND c.expires_at_ms>?) "
                "AS code_expires_at_ms "
                "FROM enrolled_principals p ORDER BY p.principal_id",
                (now,),
            )
        roles = self.resolver.registry.roles
        return [{**row, "role_known": row["role"] in roles} for row in rows]
