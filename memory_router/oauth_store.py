"""Storage of the public edge OAuth server: clients, pending requests, codes, and tokens.

Codes and tokens are stored as SHA-256 digests only. A token family is one consent:
the codes, access tokens, and refresh tokens that came from it share its revocation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from typing import Any

from .db import Database, Tx
from .errors import HttpError
from .hardware_key_store import now_ms
from .repository import insert_event
from .timestamps import iso_now

CODE_TTL_MS = 60_000
REQUEST_TTL_MS = 10 * 60_000
ACCESS_TTL_MS = 15 * 60_000
FAMILY_TTL_MS = 30 * 24 * 60 * 60_000
UNUSED_CLIENT_TTL_MS = 24 * 60 * 60_000
MAX_UNUSED_CLIENTS = 100
KEPT_USED_REFRESH_TOKENS = 8
# Above what the authorize rate limit can open in one request lifetime.
MAX_OPEN_REQUESTS = 1_000
AUDIT_ID = "oauth_clients"
REGISTERED_PREFIX = "mrc_"
METADATA_PREFIX = "https://"
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS oauth_clients "
    "(client_id TEXT PRIMARY KEY, client_name TEXT NOT NULL, redirect_uris TEXT NOT NULL, "
    "created_at_ms BIGINT NOT NULL, approved_at_ms BIGINT)",
    "CREATE TABLE IF NOT EXISTS oauth_requests "
    "(request_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, "
    "code_challenge TEXT NOT NULL, scope TEXT NOT NULL, state TEXT, "
    "expires_at_ms BIGINT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS oauth_families "
    "(family_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, scope TEXT NOT NULL, "
    "credential_ref TEXT NOT NULL, created_at_ms BIGINT NOT NULL, "
    "expires_at_ms BIGINT NOT NULL, revoked_at_ms BIGINT, principal_id TEXT, "
    "first_used_at_ms BIGINT)",
    "CREATE TABLE IF NOT EXISTS oauth_codes "
    "(code_digest TEXT PRIMARY KEY, family_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, "
    "code_challenge TEXT NOT NULL, expires_at_ms BIGINT NOT NULL, used_at_ms BIGINT)",
    "CREATE TABLE IF NOT EXISTS oauth_tokens "
    "(token_digest TEXT PRIMARY KEY, family_id TEXT NOT NULL, kind TEXT NOT NULL, "
    "expires_at_ms BIGINT NOT NULL, used_at_ms BIGINT)",
    "CREATE INDEX IF NOT EXISTS idx_oauth_tokens_family ON oauth_tokens(family_id)",
    "CREATE INDEX IF NOT EXISTS idx_oauth_codes_family ON oauth_codes(family_id)",
)
_TABLES = ("oauth_tokens", "oauth_codes", "oauth_families", "oauth_requests")


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class Client:
    client_id: str
    client_name: str
    redirect_uris: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PendingRequest:
    client_id: str
    redirect_uri: str
    code_challenge: str
    scope: str
    state: str | None


@dataclass(frozen=True, slots=True)
class Grant:
    """What a code or a refresh token gives: one family, its client, and its scope."""

    family_id: str
    client_id: str
    scope: str


@dataclass(frozen=True, slots=True)
class Access:
    """What a live access token allows: its family, client, scope, and connector principal."""

    family_id: str
    client_id: str
    scope: str
    principal_id: str
    # True for the first use of any access token of the family.
    first_use: bool = False


@dataclass(frozen=True, slots=True)
class IssuedTokens:
    access_token: str
    refresh_token: str
    scope: str


class OAuthStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    async def initialize(self) -> None:
        async with self.db.transaction(capacity_lock=True) as tx:
            for statement in _SCHEMA:
                await tx.execute(statement)
            for column in ("principal_id TEXT", "first_used_at_ms BIGINT"):
                if not await tx.column_exists("oauth_families", column.split()[0]):
                    await tx.execute(f"ALTER TABLE oauth_families ADD COLUMN {column}")

    async def revoke_all(self) -> int:
        """The kill switch: delete every request, code, and token. Clients stay listed."""
        async with self.db.transaction() as tx:
            if not await tx.table_exists("oauth_families"):
                return 0
            row = await tx.fetchone(
                "SELECT COUNT(*) AS count FROM oauth_families WHERE revoked_at_ms IS NULL"
            )
            for table in _TABLES:
                await tx.execute(f"DELETE FROM {table}")  # noqa: S608  # nosec B608
        return int((row or {"count": 0})["count"])

    async def families(self) -> list[dict[str, Any]]:
        """The live token families, newest first, with the name of their client."""
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(
                "SELECT f.family_id, f.client_id, c.client_name, f.principal_id, f.scope, "
                "f.created_at_ms, f.expires_at_ms, f.first_used_at_ms FROM oauth_families f "
                "LEFT JOIN oauth_clients c ON c.client_id=f.client_id "
                "WHERE f.revoked_at_ms IS NULL AND f.expires_at_ms>? AND f.principal_id IS NOT NULL "
                "ORDER BY f.created_at_ms DESC, f.family_id",
                (await now_ms(tx),),
            )
        return rows

    async def revoke_family(self, family_id: str, actor: str) -> bool:
        """Revoke one live family for the owner. False when it is unknown or already ended."""
        async with self.db.transaction() as tx:
            now = await now_ms(tx)
            row = await tx.fetchone(
                "SELECT 1 present FROM oauth_families WHERE family_id=? "
                "AND revoked_at_ms IS NULL AND expires_at_ms>?",
                (family_id, now),
            )
            if row is not None:
                await _revoke_family(tx, family_id, now, "owner_revoked", actor)
        return row is not None

    async def revoke_live(self, actor: str) -> int:
        """The console kill switch: revoke every family and drop every open request and code."""
        async with self.db.transaction() as tx:
            now = await now_ms(tx)
            row = await tx.fetchone(
                "SELECT COUNT(*) AS count FROM oauth_families "
                "WHERE revoked_at_ms IS NULL AND expires_at_ms>?",
                (now,),
            )
            count = int((row or {"count": 0})["count"])
            await tx.execute(
                "UPDATE oauth_families SET revoked_at_ms=? WHERE revoked_at_ms IS NULL", (now,)
            )
            for table in ("oauth_tokens", "oauth_codes", "oauth_requests"):
                await tx.execute(f"DELETE FROM {table}")  # noqa: S608  # nosec B608
            details = {"families": count, "reason": "kill_switch"}
            await insert_event(
                tx, AUDIT_ID, "oauth_tokens_revoked", iso_now(), details, actor=actor
            )
        return count

    async def register_client(self, name: str, redirect_uris: tuple[str, ...]) -> str:
        client_id = REGISTERED_PREFIX + secrets.token_urlsafe(24)
        async with self.db.transaction(capacity_lock=True) as tx:
            now = await now_ms(tx)
            await _make_room(tx, now, REGISTERED_PREFIX)
            await _insert_client(tx, Client(client_id, name, redirect_uris), now)
        return client_id

    async def save_metadata_client(self, client: Client) -> None:
        """Keep the latest metadata document of a client that a URL identifies.

        Metadata clients have their own pool of unapproved clients, so they cannot block
        registration, and registration cannot block them.
        """
        async with self.db.transaction(capacity_lock=True) as tx:
            now = await now_ms(tx)
            if await tx.fetchone(
                "SELECT 1 present FROM oauth_clients WHERE client_id=?", (client.client_id,)
            ):
                await tx.execute(
                    "UPDATE oauth_clients SET client_name=?, redirect_uris=? WHERE client_id=?",
                    (client.client_name, json.dumps(list(client.redirect_uris)), client.client_id),
                )
                return
            await _make_room(tx, now, METADATA_PREFIX)
            await _insert_client(tx, client, now)

    async def client(self, client_id: str) -> Client | None:
        async with self.db.transaction() as tx:
            row = await tx.fetchone("SELECT * FROM oauth_clients WHERE client_id=?", (client_id,))
        if row is None:
            return None
        uris = json.loads(str(row["redirect_uris"]))
        return Client(str(row["client_id"]), str(row["client_name"]), tuple(uris))

    async def create_request(self, request: PendingRequest) -> str:
        request_id = secrets.token_urlsafe(32)
        async with self.db.transaction(capacity_lock=True) as tx:
            now = await now_ms(tx)
            await tx.execute("DELETE FROM oauth_requests WHERE expires_at_ms<=?", (now,))
            row = await tx.fetchone("SELECT COUNT(*) AS count FROM oauth_requests")
            if row is not None and int(row["count"]) >= MAX_OPEN_REQUESTS:
                raise HttpError(
                    429, "temporarily_unavailable", "too many open requests", {"retry-after": "60"}
                )
            await tx.execute(
                "INSERT INTO oauth_requests (request_id,client_id,redirect_uri,code_challenge,"
                "scope,state,expires_at_ms) VALUES(?,?,?,?,?,?,?)",
                (
                    request_id,
                    request.client_id,
                    request.redirect_uri,
                    request.code_challenge,
                    request.scope,
                    request.state,
                    now + REQUEST_TTL_MS,
                ),
            )
        return request_id

    async def request(self, request_id: str) -> PendingRequest | None:
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT * FROM oauth_requests WHERE request_id=? AND expires_at_ms>?",
                (request_id, await now_ms(tx)),
            )
        return None if row is None else _pending(row)

    async def take_request(self, request_id: str) -> PendingRequest | None:
        """Delete the request and return it, so one request gives at most one answer."""
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                tx.select_for_update("SELECT * FROM oauth_requests WHERE request_id=?"),
                (request_id,),
            )
            if row is None:
                return None
            await tx.execute("DELETE FROM oauth_requests WHERE request_id=?", (request_id,))
            if int(row["expires_at_ms"]) <= await now_ms(tx):
                return None
        return _pending(row)

    async def approve(self, request: PendingRequest, credential_ref: str, principal_id: str) -> str:
        """Start a token family for an approved request and return its single-use code."""
        code, family_id = secrets.token_urlsafe(32), secrets.token_urlsafe(16)
        async with self.db.transaction() as tx:
            now = await now_ms(tx)
            await tx.execute(
                "INSERT INTO oauth_families (family_id,client_id,scope,credential_ref,"
                "created_at_ms,expires_at_ms,principal_id) VALUES(?,?,?,?,?,?,?)",
                (
                    family_id,
                    request.client_id,
                    request.scope,
                    credential_ref,
                    now,
                    now + FAMILY_TTL_MS,
                    principal_id,
                ),
            )
            await tx.execute(
                "INSERT INTO oauth_codes (code_digest,family_id,redirect_uri,code_challenge,"
                "expires_at_ms) VALUES(?,?,?,?,?)",
                (
                    digest(code),
                    family_id,
                    request.redirect_uri,
                    request.code_challenge,
                    now + CODE_TTL_MS,
                ),
            )
            await tx.execute(
                "UPDATE oauth_clients SET approved_at_ms=? WHERE client_id=?",
                (now, request.client_id),
            )
            await _audit(
                tx,
                "oauth_client_approved",
                {
                    "client_id": request.client_id,
                    "scope": request.scope,
                    "credential": credential_ref,
                },
            )
        return code

    async def redeem_code(
        self, code: str, client_id: str, redirect_uri: str, challenge: str
    ) -> Grant | None:
        """Mark the code used once the caller proves the redirect URI and PKCE verifier.

        A second proven use revokes the family that the code started.
        """
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                tx.select_for_update(
                    "SELECT c.*, f.client_id, f.scope, f.revoked_at_ms FROM oauth_codes c "
                    "JOIN oauth_families f ON f.family_id=c.family_id WHERE c.code_digest=?"
                ),
                (digest(code),),
            )
            if (
                row is None
                or row["client_id"] != client_id
                or row["redirect_uri"] != redirect_uri
                or not hmac.compare_digest(str(row["code_challenge"]), challenge)
            ):
                return None
            now = await now_ms(tx)
            if row["used_at_ms"] is not None:
                await _revoke_family(tx, str(row["family_id"]), now, "code_reused")
                return None
            await tx.execute(
                "UPDATE oauth_codes SET used_at_ms=? WHERE code_digest=?", (now, digest(code))
            )
            if int(row["expires_at_ms"]) <= now or row["revoked_at_ms"] is not None:
                return None
        return Grant(str(row["family_id"]), client_id, str(row["scope"]))

    async def issue(self, grant: Grant) -> IssuedTokens:
        access, refresh = "mra_" + secrets.token_urlsafe(32), "mrr_" + secrets.token_urlsafe(32)
        async with self.db.transaction() as tx:
            now = await now_ms(tx)
            family = await tx.fetchone(
                "SELECT expires_at_ms FROM oauth_families WHERE family_id=?", (grant.family_id,)
            )
            family_end = int((family or {"expires_at_ms": now})["expires_at_ms"])
            await _prune(tx, now)
            await tx.execute(
                "DELETE FROM oauth_tokens WHERE family_id=? AND kind='access'", (grant.family_id,)
            )
            await tx.execute(
                "INSERT INTO oauth_tokens (token_digest,family_id,kind,expires_at_ms) "
                "VALUES(?,?,?,?),(?,?,?,?)",
                (
                    digest(access),
                    grant.family_id,
                    "access",
                    min(now + ACCESS_TTL_MS, family_end),
                    digest(refresh),
                    grant.family_id,
                    "refresh",
                    family_end,
                ),
            )
        return IssuedTokens(access, refresh, grant.scope)

    async def rotate(self, refresh_token: str, client_id: str) -> Grant | None:
        """Use a refresh token once. A second use revokes its whole family."""
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                tx.select_for_update(
                    "SELECT t.*, f.client_id, f.scope, f.revoked_at_ms FROM oauth_tokens t "
                    "JOIN oauth_families f ON f.family_id=t.family_id "
                    "WHERE t.token_digest=? AND t.kind='refresh'"
                ),
                (digest(refresh_token),),
            )
            if row is None or row["client_id"] != client_id:
                return None
            now = await now_ms(tx)
            if row["used_at_ms"] is not None:
                await _revoke_family(tx, str(row["family_id"]), now, "refresh_token_reused")
                return None
            if int(row["expires_at_ms"]) <= now or row["revoked_at_ms"] is not None:
                return None
            await tx.execute(
                "UPDATE oauth_tokens SET used_at_ms=? WHERE token_digest=?",
                (now, digest(refresh_token)),
            )
            # Replay detection keeps the latest used refresh tokens of the family only.
            await tx.execute(
                "DELETE FROM oauth_tokens WHERE family_id=? AND kind='refresh' "
                "AND used_at_ms IS NOT NULL AND token_digest NOT IN "
                "(SELECT token_digest FROM oauth_tokens WHERE family_id=? AND kind='refresh' "
                "AND used_at_ms IS NOT NULL ORDER BY used_at_ms DESC LIMIT ?)",
                (row["family_id"], row["family_id"], KEPT_USED_REFRESH_TOKENS),
            )
        return Grant(str(row["family_id"]), client_id, str(row["scope"]))

    async def revoke(self, token: str, client_id: str) -> None:
        """RFC 7009: revoke the family of a token of this client; unknown tokens are ignored."""
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT t.family_id, f.client_id FROM oauth_tokens t "
                "JOIN oauth_families f ON f.family_id=t.family_id WHERE t.token_digest=?",
                (digest(token),),
            )
            if row is not None and row["client_id"] == client_id:
                await _revoke_family(tx, str(row["family_id"]), await now_ms(tx), "revoked")

    async def access(self, token: str) -> Access | None:
        """What a live access token allows. Checked on every request, so revocation is immediate."""
        async with self.db.transaction() as tx:
            now = await now_ms(tx)
            row = await tx.fetchone(
                "SELECT t.family_id, f.client_id, f.scope, f.principal_id, f.first_used_at_ms "
                "FROM oauth_tokens t JOIN oauth_families f ON f.family_id=t.family_id "
                "WHERE t.token_digest=? AND t.kind='access' AND t.expires_at_ms>? "
                "AND f.revoked_at_ms IS NULL AND f.principal_id IS NOT NULL",
                (digest(token), now),
            )
            if row is None:
                return None
            first_use = row["first_used_at_ms"] is None and bool(
                await tx.fetchone(
                    "UPDATE oauth_families SET first_used_at_ms=? "
                    "WHERE family_id=? AND first_used_at_ms IS NULL RETURNING family_id",
                    (now, row["family_id"]),
                )
            )
            if first_use:
                details = {"family": row["family_id"], "client_id": row["client_id"]}
                await _audit(tx, "oauth_token_first_use", details)
        return Access(
            str(row["family_id"]),
            str(row["client_id"]),
            str(row["scope"]),
            str(row["principal_id"]),
            first_use,
        )


async def _prune(tx: Tx, now: int) -> None:
    """Delete ended families with their codes and tokens, and expired access tokens."""
    ended = "SELECT family_id FROM oauth_families WHERE expires_at_ms<=?"
    for table in ("oauth_tokens", "oauth_codes"):
        await tx.execute(
            f"DELETE FROM {table} WHERE family_id IN ({ended})",  # noqa: S608  # nosec B608
            (now,),
        )
    await tx.execute("DELETE FROM oauth_families WHERE expires_at_ms<=?", (now,))
    await tx.execute("DELETE FROM oauth_tokens WHERE kind='access' AND expires_at_ms<=?", (now,))


async def _make_room(tx: Tx, now: int, prefix: str) -> None:
    """Drop stale unapproved clients of one pool, then refuse a new one when the pool is full."""
    pool = "approved_at_ms IS NULL AND substr(client_id, 1, ?)=?"
    await tx.execute(
        f"DELETE FROM oauth_clients WHERE {pool} AND created_at_ms<=?",  # noqa: S608  # nosec B608
        (len(prefix), prefix, now - UNUSED_CLIENT_TTL_MS),
    )
    row = await tx.fetchone(
        f"SELECT COUNT(*) AS count FROM oauth_clients WHERE {pool}",  # noqa: S608  # nosec B608
        (len(prefix), prefix),
    )
    if row is not None and int(row["count"]) >= MAX_UNUSED_CLIENTS:
        raise HttpError(
            429, "temporarily_unavailable", "too many unapproved clients", {"retry-after": "3600"}
        )


async def _insert_client(tx: Tx, client: Client, now: int) -> None:
    await tx.execute(
        "INSERT INTO oauth_clients (client_id,client_name,redirect_uris,created_at_ms) "
        "VALUES(?,?,?,?)",
        (client.client_id, client.client_name, json.dumps(list(client.redirect_uris)), now),
    )


def _pending(row: dict[str, object]) -> PendingRequest:
    state = row["state"]
    return PendingRequest(
        str(row["client_id"]),
        str(row["redirect_uri"]),
        str(row["code_challenge"]),
        str(row["scope"]),
        None if state is None else str(state),
    )


async def _revoke_family(
    tx: Tx, family_id: str, now: int, reason: str, actor: str = "oauth"
) -> None:
    await tx.execute(
        "UPDATE oauth_families SET revoked_at_ms=? WHERE family_id=? AND revoked_at_ms IS NULL",
        (now, family_id),
    )
    await tx.execute("DELETE FROM oauth_tokens WHERE family_id=?", (family_id,))
    await _audit(tx, "oauth_family_revoked", {"family": family_id, "reason": reason}, actor)


async def _audit(tx: Tx, event_type: str, details: dict[str, object], actor: str = "oauth") -> None:
    await insert_event(tx, AUDIT_ID, event_type, iso_now(), details, actor=actor)
