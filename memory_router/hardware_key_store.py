"""Router-database storage for enrolled console security keys, challenges, and sessions."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from .db import Database, Tx
from .errors import HttpError
from .repository import insert_event

CREDENTIALS_TABLE = "console_credentials"
SESSION_TOKEN_PREFIX = "mrhk_"  # noqa: S105  # nosec B105 - token format prefix, not a credential
MIN_ENROLLED_KEYS = 2
MAX_ENROLLED_KEYS = 32
MAX_OPEN_CHALLENGES = 64
# Anonymous login challenges have their own, smaller pool, so they cannot starve step-up.
MAX_OPEN_LOGIN_CHALLENGES = 16
LOGIN_PURPOSE = "login"
OAUTH_CONSENT_PURPOSE = "oauth_consent"
# Purposes that callers without a console session can open. Each has its own pool,
# so they cannot use up the challenges of signed-in step-up and enrollment.
ANONYMOUS_PURPOSES = (LOGIN_PURPOSE, OAUTH_CONSENT_PURPOSE)
MAX_OPEN_SESSIONS = 64
# A renewal never moves the end of a session past this time after sign-in.
SESSION_MAX_LIFETIME_MS = 12 * 60 * 60 * 1000
# Pseudo item ids for audit events that belong to no quarantine item.
CREDENTIAL_AUDIT_ID = "console_credentials"
CLEANUP_AUDIT_ID = "quarantine_cleanup"
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS console_credentials "
    "(credential_ref TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE, "
    "public_key TEXT NOT NULL, sign_count BIGINT NOT NULL DEFAULT 0, label TEXT NOT NULL, "
    "created_at TEXT NOT NULL, last_used_at TEXT)",
    "CREATE TABLE IF NOT EXISTS console_challenges "
    "(challenge_id TEXT PRIMARY KEY, purpose TEXT NOT NULL, challenge TEXT NOT NULL, "
    "binding TEXT NOT NULL, session_ref TEXT, expires_at_ms BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_console_challenges_expiry ON console_challenges(expires_at_ms)",
    "CREATE TABLE IF NOT EXISTS console_sessions "
    "(session_ref TEXT PRIMARY KEY, secret_digest TEXT NOT NULL, credential_ref TEXT NOT NULL, "
    "expires_at_ms BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_console_sessions_expiry ON console_sessions(expires_at_ms)",
    "CREATE INDEX IF NOT EXISTS idx_console_sessions_credential "
    "ON console_sessions(credential_ref)",
    "CREATE TABLE IF NOT EXISTS console_decrypt_keys "
    "(credential_ref TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE, "
    "key_id TEXT NOT NULL UNIQUE, public_key TEXT NOT NULL, "
    "encrypted_private_key TEXT NOT NULL, created_at TEXT NOT NULL)",
    # ML-KEM-768 decrypt keys. A security key can have one key in each table.
    "CREATE TABLE IF NOT EXISTS console_pq_decrypt_keys "
    "(credential_ref TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE, "
    "key_id TEXT NOT NULL UNIQUE, public_key TEXT NOT NULL, "
    "encrypted_private_key TEXT NOT NULL, created_at TEXT NOT NULL)",
)
RSA_DECRYPT_KEY = "RSA-OAEP-SHA256"
PQ_DECRYPT_KEY = "ML-KEM-768"
# The statements of each decrypt key table: list, find a duplicate, count, insert.
_DECRYPT_KEY_SQL = {
    RSA_DECRYPT_KEY: (
        "SELECT * FROM console_decrypt_keys ORDER BY created_at",
        "SELECT 1 present FROM console_decrypt_keys "
        "WHERE credential_ref=? OR credential_id=? OR key_id=?",
        "SELECT COUNT(*) AS count FROM console_decrypt_keys",
        "INSERT INTO console_decrypt_keys (credential_ref,credential_id,key_id,"
        "public_key,encrypted_private_key,created_at) VALUES(?,?,?,?,?,?)",
    ),
    PQ_DECRYPT_KEY: (
        "SELECT * FROM console_pq_decrypt_keys ORDER BY created_at",
        "SELECT 1 present FROM console_pq_decrypt_keys "
        "WHERE credential_ref=? OR credential_id=? OR key_id=?",
        "SELECT COUNT(*) AS count FROM console_pq_decrypt_keys",
        "INSERT INTO console_pq_decrypt_keys (credential_ref,credential_id,key_id,"
        "public_key,encrypted_private_key,created_at) VALUES(?,?,?,?,?,?)",
    ),
}
_DUMMY_DIGEST = hashlib.sha256(b"console-session:unknown").hexdigest()


def credential_ref(raw_credential_id: bytes) -> str:
    """Stable audit identifier of a credential: SHA-256 of its raw credential id."""
    return hashlib.sha256(raw_credential_id).hexdigest()


@dataclass(frozen=True, slots=True)
class StoredCredential:
    credential_ref: str
    credential_id: str
    public_key: str = field(repr=False)
    sign_count: int
    label: str
    created_at: str
    last_used_at: str | None


@dataclass(frozen=True, slots=True)
class StoredChallenge:
    challenge: str = field(repr=False)
    binding: str
    session_ref: str | None


@dataclass(frozen=True, slots=True)
class ConsoleSession:
    session_ref: str
    credential_ref: str
    expires_at_ms: int


@dataclass(frozen=True, slots=True)
class IssuedConsoleSession:
    token: str = field(repr=False)
    session: ConsoleSession


@dataclass(frozen=True, slots=True)
class NewCredential:
    credential_ref: str
    credential_id: str
    public_key: str = field(repr=False)
    sign_count: int
    label: str


@dataclass(frozen=True, slots=True)
class DecryptKey:
    """A decrypt recipient whose private key only one security key can open (WebAuthn PRF)."""

    # The enrolled console credential of the security key.
    credential_ref: str
    # The PRF credential on the same security key; the browser asks it for the PRF output.
    credential_id: str
    key_id: str
    public_key: str
    encrypted_private_key: str = field(repr=False)
    created_at: str
    # RSA_DECRYPT_KEY, or PQ_DECRYPT_KEY for the share of a version 3 envelope.
    algorithm: str = RSA_DECRYPT_KEY


@dataclass(frozen=True, slots=True)
class AuditRecord:
    target: str
    event_type: str
    details: dict[str, Any]
    actor: str


async def now_ms(tx: Tx) -> int:
    if tx.dialect == "postgres":
        row = await tx.fetchone(
            "SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms"
        )
        return int((row or {})["now_ms"])
    return time.time_ns() // 1_000_000


def _credential(row: dict[str, Any]) -> StoredCredential:
    return StoredCredential(
        credential_ref=str(row["credential_ref"]),
        credential_id=str(row["credential_id"]),
        public_key=str(row["public_key"]),
        sign_count=int(row["sign_count"]),
        label=str(row["label"]),
        created_at=str(row["created_at"]),
        last_used_at=None if row["last_used_at"] is None else str(row["last_used_at"]),
    )


def _challenge_invalid() -> HttpError:
    return HttpError(
        401, "hardware_key_challenge_invalid", "the security key challenge is unknown or expired"
    )


async def _audit(tx: Tx, at: str, record: AuditRecord) -> None:
    await insert_event(tx, record.target, record.event_type, at, record.details, actor=record.actor)


async def enrolled_credential_count(db: Database) -> int | None:
    """Enrolled credentials, or None when the credential table was never created."""
    async with db.transaction() as tx:
        if not await tx.table_exists(CREDENTIALS_TABLE):
            return None
        row = await tx.fetchone("SELECT COUNT(*) AS count FROM console_credentials")
        return int((row or {"count": 0})["count"])


class HardwareKeyStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    async def initialize(self) -> None:
        async with self.db.transaction(capacity_lock=True) as tx:
            for statement in _SCHEMA:
                await tx.execute(statement)
            if not await tx.column_exists("console_sessions", "absolute_expires_at_ms"):
                await tx.execute(
                    "ALTER TABLE console_sessions ADD COLUMN absolute_expires_at_ms BIGINT"
                )

    async def credential_count(self) -> int:
        async with self.db.transaction() as tx:
            return await self._count(tx)

    @staticmethod
    async def _count(tx: Tx) -> int:
        row = await tx.fetchone("SELECT COUNT(*) AS count FROM console_credentials")
        return int((row or {"count": 0})["count"])

    async def credentials(self) -> list[StoredCredential]:
        async with self.db.transaction() as tx:
            rows = await tx.fetchall("SELECT * FROM console_credentials ORDER BY created_at")
        return [_credential(row) for row in rows]

    async def credential(self, reference: str) -> StoredCredential | None:
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT * FROM console_credentials WHERE credential_ref=?", (reference,)
            )
        return None if row is None else _credential(row)

    async def add_credential(self, credential: NewCredential, at: str, audit: AuditRecord) -> None:
        async with self.db.transaction(capacity_lock=True) as tx:
            if await self._count(tx) >= MAX_ENROLLED_KEYS:
                raise HttpError(
                    409, "hardware_key_limit", f"at most {MAX_ENROLLED_KEYS} keys can be enrolled"
                )
            if await tx.fetchone(
                "SELECT 1 present FROM console_credentials WHERE credential_ref=?",
                (credential.credential_ref,),
            ):
                raise HttpError(409, "hardware_key_enrolled", "this security key is enrolled")
            await tx.execute(
                "INSERT INTO console_credentials "
                "(credential_ref,credential_id,public_key,sign_count,label,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (
                    credential.credential_ref,
                    credential.credential_id,
                    credential.public_key,
                    credential.sign_count,
                    credential.label,
                    at,
                ),
            )
            await _audit(tx, at, audit)

    async def remove_credential(self, reference: str, at: str, audit: AuditRecord) -> None:
        async with self.db.transaction(capacity_lock=True) as tx:
            row = await tx.fetchone(
                tx.select_for_update("SELECT * FROM console_credentials WHERE credential_ref=?"),
                (reference,),
            )
            if row is None:
                raise HttpError(404, "hardware_key_not_found", "security key is not enrolled")
            if await self._count(tx) - 1 < MIN_ENROLLED_KEYS:
                raise HttpError(
                    409,
                    "hardware_key_minimum",
                    f"at least {MIN_ENROLLED_KEYS} security keys must stay enrolled",
                )
            await tx.execute("DELETE FROM console_credentials WHERE credential_ref=?", (reference,))
            # New items stop using the decrypt recipient of a removed key at once.
            await tx.execute(
                "DELETE FROM console_decrypt_keys WHERE credential_ref=?", (reference,)
            )
            await tx.execute(
                "DELETE FROM console_pq_decrypt_keys WHERE credential_ref=?", (reference,)
            )
            # A removed key ends every console session it opened.
            await tx.execute("DELETE FROM console_sessions WHERE credential_ref=?", (reference,))
            await _audit(tx, at, audit)

    async def decrypt_keys(self, algorithm: str = RSA_DECRYPT_KEY) -> list[DecryptKey]:
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(_DECRYPT_KEY_SQL[algorithm][0])
        return [
            DecryptKey(
                credential_ref=str(row["credential_ref"]),
                credential_id=str(row["credential_id"]),
                key_id=str(row["key_id"]),
                public_key=str(row["public_key"]),
                encrypted_private_key=str(row["encrypted_private_key"]),
                created_at=str(row["created_at"]),
                algorithm=algorithm,
            )
            for row in rows
        ]

    async def add_decrypt_key(self, key: DecryptKey, limit: int, audit: AuditRecord) -> None:
        _, duplicate, count, insert = _DECRYPT_KEY_SQL[key.algorithm]
        async with self.db.transaction(capacity_lock=True) as tx:
            if not await tx.fetchone(
                "SELECT 1 present FROM console_credentials WHERE credential_ref=?",
                (key.credential_ref,),
            ):
                raise HttpError(404, "hardware_key_not_found", "security key is not enrolled")
            if await tx.fetchone(duplicate, (key.credential_ref, key.credential_id, key.key_id)):
                raise HttpError(
                    409, "decrypt_key_exists", "this security key can decrypt new items already"
                )
            row = await tx.fetchone(count)
            if int((row or {"count": 0})["count"]) >= limit:
                raise HttpError(
                    409, "decrypt_key_limit", "the quarantine recipient limit is reached"
                )
            await tx.execute(
                insert,
                (
                    key.credential_ref,
                    key.credential_id,
                    key.key_id,
                    key.public_key,
                    key.encrypted_private_key,
                    key.created_at,
                ),
            )
            await _audit(tx, key.created_at, audit)

    async def record_use(self, reference: str, previous: int, current: int, at: str) -> bool:
        """Compare-and-set the sign count so one assertion cannot be accepted twice."""
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                tx.select_for_update(
                    "SELECT sign_count FROM console_credentials WHERE credential_ref=?"
                ),
                (reference,),
            )
            if row is None or int(row["sign_count"]) != previous:
                return False
            await tx.execute(
                "UPDATE console_credentials SET sign_count=?,last_used_at=? WHERE credential_ref=?",
                (current, at, reference),
            )
            return True

    async def create_challenge(
        self,
        purpose: str,
        challenge: str,
        binding: str,
        session_ref: str | None,
        ttl_ms: int,
    ) -> str:
        challenge_id = secrets.token_urlsafe(24)
        async with self.db.transaction(capacity_lock=True) as tx:
            now = await now_ms(tx)
            await tx.execute("DELETE FROM console_challenges WHERE expires_at_ms<=?", (now,))
            anonymous = purpose in ANONYMOUS_PURPOSES
            if anonymous:
                row = await tx.fetchone(
                    "SELECT COUNT(*) AS count FROM console_challenges WHERE purpose=?", (purpose,)
                )
            else:
                row = await tx.fetchone(
                    "SELECT COUNT(*) AS count FROM console_challenges WHERE purpose NOT IN (?,?)",
                    ANONYMOUS_PURPOSES,
                )
            limit = MAX_OPEN_LOGIN_CHALLENGES if anonymous else MAX_OPEN_CHALLENGES
            if row is not None and int(row["count"]) >= limit:
                raise HttpError(
                    429,
                    "hardware_key_challenge_capacity",
                    "too many open security key challenges",
                    {"retry-after": "60"},
                )
            await tx.execute(
                "INSERT INTO console_challenges "
                "(challenge_id,purpose,challenge,binding,session_ref,expires_at_ms) "
                "VALUES(?,?,?,?,?,?)",
                (challenge_id, purpose, challenge, binding, session_ref, now + ttl_ms),
            )
        return challenge_id

    async def consume_challenge(
        self, challenge_id: str, purpose: str, session_ref: str | None
    ) -> StoredChallenge:
        """Delete the challenge before any verification, so it is single use either way."""
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                tx.select_for_update("SELECT * FROM console_challenges WHERE challenge_id=?"),
                (challenge_id,),
            )
            if row is None:
                raise _challenge_invalid()
            await tx.execute("DELETE FROM console_challenges WHERE challenge_id=?", (challenge_id,))
            now = await now_ms(tx)
        if (
            int(row["expires_at_ms"]) <= now
            or row["purpose"] != purpose
            or row["session_ref"] != session_ref
        ):
            raise _challenge_invalid()
        return StoredChallenge(
            challenge=str(row["challenge"]),
            binding=str(row["binding"]),
            session_ref=None if row["session_ref"] is None else str(row["session_ref"]),
        )

    async def audit(self, at: str, record: AuditRecord) -> None:
        async with self.db.transaction() as tx:
            await _audit(tx, at, record)

    async def create_session(self, reference: str, ttl_ms: int) -> IssuedConsoleSession:
        session_ref, secret = secrets.token_hex(16), secrets.token_urlsafe(32)
        digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
        async with self.db.transaction(capacity_lock=True) as tx:
            # remove_credential takes the same lock, so a key removed during login gets no session.
            enrolled = await tx.fetchone(
                "SELECT 1 AS present FROM console_credentials WHERE credential_ref=?", (reference,)
            )
            if enrolled is None:
                raise HttpError(
                    401,
                    "hardware_key_assertion_invalid",
                    "the security key assertion could not be verified",
                )
            now = await now_ms(tx)
            await tx.execute("DELETE FROM console_sessions WHERE expires_at_ms<=?", (now,))
            row = await tx.fetchone("SELECT COUNT(*) AS count FROM console_sessions")
            if row is not None and int(row["count"]) >= MAX_OPEN_SESSIONS:
                raise HttpError(
                    429,
                    "hardware_key_session_capacity",
                    "too many open console sessions",
                    {"retry-after": "60"},
                )
            expires = now + ttl_ms
            await tx.execute(
                "INSERT INTO console_sessions(session_ref,secret_digest,credential_ref,"
                "expires_at_ms,absolute_expires_at_ms) VALUES(?,?,?,?,?)",
                (session_ref, digest, reference, expires, now + SESSION_MAX_LIFETIME_MS),
            )
        return IssuedConsoleSession(
            token=f"{SESSION_TOKEN_PREFIX}{session_ref}.{secret}",
            session=ConsoleSession(session_ref, reference, expires),
        )

    async def authenticate(self, authorization: str | None) -> ConsoleSession | None:
        parsed = parse_session_token(authorization)
        if parsed is None:
            return None
        session_ref, secret = parsed
        presented = hashlib.sha256(secret.encode("ascii")).hexdigest()
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT * FROM console_sessions WHERE session_ref=?", (session_ref,)
            )
            now = await now_ms(tx)
        expected = _DUMMY_DIGEST if row is None else str(row["secret_digest"])
        matches = hmac.compare_digest(presented, expected)
        if row is None or not matches or int(row["expires_at_ms"]) <= now:
            return None
        return ConsoleSession(session_ref, str(row["credential_ref"]), int(row["expires_at_ms"]))

    async def extend_session(self, session_ref: str, ttl_ms: int) -> None:
        """Start the lifetime of an open session again, up to its absolute end time."""
        async with self.db.transaction() as tx:
            now = await now_ms(tx)
            row = await tx.fetchone(
                "SELECT expires_at_ms,absolute_expires_at_ms FROM console_sessions "
                "WHERE session_ref=? AND expires_at_ms>?",
                (session_ref, now),
            )
            if row is None:
                return
            # A session from before the absolute limit existed keeps its end time.
            limit = row["absolute_expires_at_ms"]
            ceiling = int(row["expires_at_ms"]) if limit is None else int(limit)
            await tx.execute(
                "UPDATE console_sessions SET expires_at_ms=? WHERE session_ref=? AND expires_at_ms>?",
                (min(now + ttl_ms, ceiling), session_ref, now),
            )

    async def revoke_session(self, session_ref: str) -> None:
        async with self.db.transaction() as tx:
            await tx.execute("DELETE FROM console_sessions WHERE session_ref=?", (session_ref,))


def session_token_present(authorization: str | None) -> bool:
    return authorization is not None and authorization.startswith(f"Bearer {SESSION_TOKEN_PREFIX}")


def parse_session_token(authorization: str | None) -> tuple[str, str] | None:
    if not session_token_present(authorization) or authorization is None:
        return None
    value = authorization[len(f"Bearer {SESSION_TOKEN_PREFIX}") :]
    session_ref, separator, secret = value.partition(".")
    if (
        not separator
        or len(session_ref) != 32
        or not all(character in "0123456789abcdef" for character in session_ref)
        or not 32 <= len(secret) <= 64
        or not secret.isascii()
    ):
        return None
    return session_ref, secret
