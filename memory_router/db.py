from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator, Iterable
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiosqlite
from psycopg import AsyncConnection
from psycopg.rows import dict_row
from psycopg.sql import SQL, Identifier
from psycopg_pool import AsyncConnectionPool

from .lifecycle import cleanup_result, finish_before_cancelling
from .rate_limit import (
    InMemoryRateLimiter,
    PostgresConcurrencyLimiter,
    PostgresRateLimiter,
    RateLimiter,
)

CAPACITY_LOCK_ID = 72_499_123
SCHEMA_LOCK_ID = 72_499_124
SQLITE_PREFIX = "sqlite:"
SQLITE_MEMORY_PATH = ":memory:"

CAPACITY_INDEXES = [
    # Partial covering indexes keep retained review decisions out of admission scans.
    "CREATE INDEX IF NOT EXISTS idx_quarantine_capacity_pending ON quarantine_items(status, expires_at) WHERE status IN ('pending','postponed')",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_capacity_writer ON quarantine_items(writer_id, status, expires_at, reason) WHERE status IN ('pending','postponed') AND reason <> 'unknown_writer'",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_capacity_unknown ON quarantine_items(reason, status, expires_at) WHERE status IN ('pending','postponed') AND reason='unknown_writer'",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_capacity_family ON quarantine_items(writer_id, kind, status, expires_at, reason) WHERE status IN ('pending','postponed') AND reason <> 'unknown_writer' AND writer_id IS NULL",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_capacity_bank ON quarantine_items(bank_id, status, expires_at) WHERE status IN ('pending','postponed') AND bank_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_capacity_bytes ON quarantine_items(encrypted_bytes, status, expires_at) WHERE encrypted_bytes<>0",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_capacity_security ON quarantine_items(kind) WHERE kind='security_event'",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_capacity_bucket_pending ON quarantine_items(status, expires_at, kind, reason) WHERE status IN ('pending','postponed')",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_capacity_bucket_bytes ON quarantine_items(encrypted_bytes, status, expires_at, kind, reason) WHERE encrypted_bytes<>0",
    "CREATE INDEX IF NOT EXISTS idx_blocked_content_exception ON quarantine_items(source_content_sha256, expires_at) WHERE kind='blocked_content' AND status='reviewed_allowed'",
]

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS quarantine_items (
 quarantine_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 kind TEXT NOT NULL, reason TEXT NOT NULL, writer_id TEXT, source TEXT,
 source_bank TEXT, source_memory_id TEXT, source_content_sha256 TEXT, dedupe_key TEXT,
 sha256 TEXT NOT NULL, encrypted_envelope TEXT, encrypted_bytes INTEGER NOT NULL DEFAULT 0,
 status TEXT NOT NULL, postpone_count INTEGER NOT NULL DEFAULT 0,
 requarantine_count INTEGER NOT NULL DEFAULT 0, expires_at TEXT, bank_id TEXT, audit_summary TEXT,
 reevaluation TEXT, document_key TEXT, occurrences TEXT, last_seen_at TEXT)""",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_items_review ON quarantine_items(status, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_items_reason ON quarantine_items(reason, status, created_at)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_quarantine_items_source_memory ON quarantine_items(source_bank, source_memory_id) WHERE source_bank IS NOT NULL AND source_memory_id IS NOT NULL",
    """CREATE TABLE IF NOT EXISTS quarantine_events (
 event_id TEXT PRIMARY KEY, quarantine_id TEXT NOT NULL, occurred_at TEXT NOT NULL,
 event_type TEXT NOT NULL, details TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_events_item ON quarantine_events(quarantine_id, occurred_at)",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_events_type ON quarantine_events(event_type, occurred_at)",
    # Copies of audit events that the audit sink has not delivered yet (#1027).
    """CREATE TABLE IF NOT EXISTS audit_outbox (
 event_id TEXT PRIMARY KEY, occurred_at TEXT NOT NULL, event TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_audit_outbox_order ON audit_outbox(occurred_at, event_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_quarantine_items_dedupe_key ON quarantine_items(dedupe_key) WHERE dedupe_key IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_items_expires_at ON quarantine_items(expires_at) WHERE expires_at IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_items_bank ON quarantine_items(bank_id, status, created_at) WHERE bank_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_items_document ON quarantine_items(document_key, status) WHERE document_key IS NOT NULL",
    """CREATE TABLE IF NOT EXISTS quarantine_review_banks (
 quarantine_id TEXT NOT NULL REFERENCES quarantine_items(quarantine_id) ON DELETE CASCADE,
 bank_id TEXT NOT NULL, PRIMARY KEY (quarantine_id, bank_id))""",
    "CREATE INDEX IF NOT EXISTS idx_quarantine_review_banks_bank ON quarantine_review_banks(bank_id, quarantine_id)",
    """CREATE TABLE IF NOT EXISTS finding_exceptions (
 exception_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
 writer_id TEXT NOT NULL, bank_id TEXT, category TEXT NOT NULL, rule TEXT NOT NULL,
 excerpt_sha256 TEXT NOT NULL, max_uses INTEGER NOT NULL, uses INTEGER NOT NULL DEFAULT 0,
 created_by TEXT NOT NULL, source_quarantine_id TEXT NOT NULL, revoked_at TEXT, revoked_by TEXT)""",
    "CREATE INDEX IF NOT EXISTS idx_finding_exceptions_writer ON finding_exceptions(writer_id, expires_at)",
    """CREATE TABLE IF NOT EXISTS intake_documents (
 document_id TEXT PRIMARY KEY, source_id TEXT NOT NULL, contributor TEXT NOT NULL,
 file_sha256 TEXT NOT NULL, format TEXT NOT NULL, title TEXT NOT NULL, size INTEGER NOT NULL,
 work_key TEXT NOT NULL, edition_key TEXT NOT NULL, edition_of TEXT, supersedes TEXT,
 status TEXT NOT NULL, received_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 author TEXT, shelf TEXT, bank_shelf TEXT, pages INTEGER, shelf_set INTEGER)""",
    # Uploads of the same content register once; pulled pages may share content (#1028).
    # No literal % here: the Postgres driver reads it as a placeholder.
    "DROP INDEX IF EXISTS idx_intake_documents_content",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_intake_documents_upload_content ON intake_documents(source_id, file_sha256) WHERE substr(document_id, 1, 7) = 'upload:'",
    "CREATE INDEX IF NOT EXISTS idx_intake_documents_work ON intake_documents(source_id, work_key)",
    "CREATE INDEX IF NOT EXISTS idx_intake_documents_edition ON intake_documents(source_id, edition_key, contributor)",
    "CREATE INDEX IF NOT EXISTS idx_intake_documents_supersedes ON intake_documents(supersedes)",
    """CREATE TABLE IF NOT EXISTS intake_envelopes (
 document_id TEXT PRIMARY KEY, envelope TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS intake_reviews (
 document_id TEXT PRIMARY KEY, review TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    # The Hindsight operations of the last publish of each document.
    """CREATE TABLE IF NOT EXISTS intake_operations (
 document_id TEXT PRIMARY KEY, operation_ids TEXT NOT NULL)""",
    # The number of Hindsight documents that the publishes of each document wrote.
    """CREATE TABLE IF NOT EXISTS intake_parts (
 document_id TEXT PRIMARY KEY, parts INTEGER NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_intake_documents_status ON intake_documents(status, received_at)",
    # The English text of a document in another language, encrypted to the intake key (#1184).
    """CREATE TABLE IF NOT EXISTS intake_translations (
 document_id TEXT PRIMARY KEY, envelope TEXT NOT NULL)""",
    # The pages of the converted text, encrypted to the intake key, in batches.
    """CREATE TABLE IF NOT EXISTS intake_pages (
 document_id TEXT NOT NULL, batch INTEGER NOT NULL, envelope TEXT NOT NULL,
 PRIMARY KEY(document_id, batch))""",
    # Documents that an operator removes. The row goes away with the document.
    """CREATE TABLE IF NOT EXISTS intake_removals (
 document_id TEXT PRIMARY KEY, actor TEXT NOT NULL, requested_at TEXT NOT NULL,
 drain_until TEXT)""",
    # How far Hindsight is with the retain operations of the last publish (#1178).
    """CREATE TABLE IF NOT EXISTS intake_progress (
 document_id TEXT PRIMARY KEY, bank TEXT NOT NULL, total INTEGER NOT NULL,
 retained_at TEXT, checked_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS intake_progress_operations (
 document_id TEXT NOT NULL, operation_id TEXT NOT NULL, state TEXT NOT NULL,
 PRIMARY KEY(document_id, operation_id))""",
    # A keyed hash and a similarity sketch of the converted text (#1182): no document text.
    """CREATE TABLE IF NOT EXISTS intake_fingerprints (
 document_id TEXT PRIMARY KEY, bank TEXT NOT NULL, text_hash TEXT NOT NULL,
 sketch TEXT NOT NULL, words INTEGER NOT NULL, created_at TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_intake_fingerprints_bank ON intake_fingerprints(bank)",
    # One-time enrolment tokens (#1176), stored as a hash only.
    """CREATE TABLE IF NOT EXISTS intake_invites (
 token_hash TEXT PRIMARY KEY, invite_id TEXT NOT NULL, display_name TEXT NOT NULL,
 sources TEXT NOT NULL, key_days INTEGER, created_at TEXT NOT NULL, created_by TEXT NOT NULL,
 expires_at TEXT NOT NULL, used_at TEXT, key_id TEXT)""",
    # Contributor keys that the admin API enrolled (#1175). A revoked row stays, so its
    # key ID and its key cannot enroll again.
    """CREATE TABLE IF NOT EXISTS intake_contributors (
 key_id TEXT PRIMARY KEY, display_name TEXT, public_key TEXT NOT NULL UNIQUE,
 sources TEXT NOT NULL, created_at TEXT NOT NULL, created_by TEXT NOT NULL,
 expires_at TEXT NOT NULL, revoked_at TEXT, revoked_by TEXT)""",
    """CREATE TABLE IF NOT EXISTS intake_pull_items (
 source_id TEXT NOT NULL, external_id TEXT NOT NULL, document_id TEXT NOT NULL,
 version TEXT, etag TEXT, last_modified TEXT, content_sha256 TEXT NOT NULL,
 missing_runs INTEGER NOT NULL, seen_at TEXT NOT NULL, PRIMARY KEY (source_id, external_id))""",
    """CREATE TABLE IF NOT EXISTS intake_pull_sources (
 source_id TEXT PRIMARY KEY, lease_until TEXT, next_run_at TEXT, last_run_at TEXT,
 last_outcome TEXT, last_error TEXT, last_counts TEXT, listed INTEGER, failures INTEGER NOT NULL)""",
] + CAPACITY_INDEXES

_BANK_ID_BACKFILL = (
    "UPDATE quarantine_items SET bank_id=source_bank "
    "WHERE bank_id IS NULL AND kind='recalled_memory' AND source_bank IS NOT NULL"
)


def is_postgres(url: str) -> bool:
    return url.startswith(("postgres://", "postgresql://"))


def sqlite_path(url: str) -> str:
    value = url[len(SQLITE_PREFIX) :]
    if not value:
        raise RuntimeError("SQLite database path is required")
    if value == SQLITE_MEMORY_PATH:
        return value
    if value.startswith("///"):
        return "/" + value[3:]
    if value.startswith("/"):
        return value
    return str(Path(value).resolve())


class Tx:
    dialect: str
    # True while an audit sink runs: insert_event then also fills audit_outbox.
    audit_outbox = False

    def select_for_update(self, sql: str) -> str:
        raise NotImplementedError

    async def column_exists(self, table: str, column: str) -> bool:
        raise NotImplementedError

    async def table_exists(self, table: str) -> bool:
        raise NotImplementedError

    async def execute(self, sql: str, params: Iterable[Any] = ()) -> None:
        raise NotImplementedError

    async def fetchone(self, sql: str, params: Iterable[Any] = ()) -> dict[str, Any] | None:
        raise NotImplementedError

    async def fetchall(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        raise NotImplementedError


class Database:
    dialect: str
    audit_outbox = False

    async def initialize(self) -> None:
        raise NotImplementedError

    async def close(self) -> None:
        raise NotImplementedError

    def transaction(self, *, capacity_lock: bool = False) -> AbstractAsyncContextManager[Tx]:
        raise NotImplementedError

    async def ping(self) -> None:
        async with self.transaction() as tx:
            await tx.fetchone("SELECT 1 AS ready")


class SqliteTx(Tx):
    dialect = "sqlite"

    def select_for_update(self, sql: str) -> str:
        return sql

    async def column_exists(self, table: str, column: str) -> bool:
        return bool(
            await self.fetchone(
                "SELECT 1 present FROM pragma_table_info(?) WHERE name=?", (table, column)
            )
        )

    async def table_exists(self, table: str) -> bool:
        return bool(
            await self.fetchone(
                "SELECT 1 present FROM sqlite_master WHERE type='table' AND name=?", (table,)
            )
        )

    def __init__(self, connection: aiosqlite.Connection) -> None:
        self.connection = connection

    async def execute(self, sql: str, params: Iterable[Any] = ()) -> None:
        await self.connection.execute(sql, tuple(params))

    async def fetchone(self, sql: str, params: Iterable[Any] = ()) -> dict[str, Any] | None:
        cursor = await self.connection.execute(sql, tuple(params))
        row = await cursor.fetchone()
        return dict(row) if row else None

    async def fetchall(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        cursor = await self.connection.execute(sql, tuple(params))
        return [dict(row) for row in await cursor.fetchall()]


class SqliteDatabase(Database):
    dialect = "sqlite"

    def __init__(self, path: str) -> None:
        self.path = path
        self.connection: aiosqlite.Connection | None = None
        self.lock = asyncio.Lock()

    async def initialize(self) -> None:
        if self.path != SQLITE_MEMORY_PATH:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.connection = aiosqlite.connect(self.path)
        await finish_before_cancelling(self.connection)
        if self.path != SQLITE_MEMORY_PATH:
            os.chmod(self.path, 0o600)
        self.connection.row_factory = aiosqlite.Row
        await self.connection.execute("PRAGMA journal_mode = WAL")
        await self.connection.execute("PRAGMA foreign_keys = ON")
        await self.connection.commit()

    async def close(self) -> None:
        if self.connection:
            await self.connection.close()

    async def _rollback_or_close(self, connection: aiosqlite.Connection) -> None:
        try:
            await connection.rollback()
        except BaseException:
            self.connection = None
            await connection.close()
            raise

    @asynccontextmanager
    async def transaction(self, *, capacity_lock: bool = False) -> AsyncIterator[Tx]:
        del capacity_lock
        async with self.lock:
            connection = self.connection
            if connection is None:
                raise RuntimeError("database not initialized")
            try:
                await connection.execute("BEGIN IMMEDIATE")
                tx = SqliteTx(connection)
                tx.audit_outbox = self.audit_outbox
                yield tx
                await connection.commit()
            except BaseException as error:
                if (
                    cleanup_error := await cleanup_result(self._rollback_or_close(connection))
                ) is not None:
                    error.__cause__ = cleanup_error
                raise


def _escaped_quote(statement: str, index: int, quote: str) -> bool:
    return index + 1 < len(statement) and statement[index + 1] == quote


class PostgresTx(Tx):
    dialect = "postgres"

    def select_for_update(self, sql: str) -> str:
        return sql + " FOR UPDATE"

    async def column_exists(self, table: str, column: str) -> bool:
        return bool(
            await self.fetchone(
                "SELECT 1 present FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name=?",
                (table, column),
            )
        )

    async def table_exists(self, table: str) -> bool:
        return bool(
            await self.fetchone(
                "SELECT 1 present FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=?",
                (table,),
            )
        )

    def __init__(self, connection: Any) -> None:
        self.connection = connection

    @staticmethod
    def sql(statement: str) -> str:
        output: list[str] = []
        index = 0
        active_quote: str | None = None
        while index < len(statement):
            char = statement[index]
            if active_quote is not None:
                output.append(char)
                if char == active_quote and _escaped_quote(statement, index, active_quote):
                    output.append(active_quote)
                    index += 2
                    continue
                if char == active_quote:
                    active_quote = None
            elif char in {"'", '"'}:
                output.append(char)
                active_quote = char
            elif char == "?":
                output.append("%s")
            else:
                output.append(char)
            index += 1
        if active_quote is not None:
            raise ValueError("unterminated SQL quoted literal")
        return "".join(output)

    async def execute(self, sql: str, params: Iterable[Any] = ()) -> None:
        await self.connection.execute(self.sql(sql), tuple(params))

    async def fetchone(self, sql: str, params: Iterable[Any] = ()) -> dict[str, Any] | None:
        cursor = await self.connection.execute(self.sql(sql), tuple(params))
        row = await cursor.fetchone()
        return dict(row) if row else None

    async def fetchall(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        cursor = await self.connection.execute(self.sql(sql), tuple(params))
        return [dict(row) for row in await cursor.fetchall()]


class PostgresDatabase(Database):
    dialect = "postgres"

    def __init__(self, url: str, *, max_size: int = 5) -> None:
        self.url = url
        self.pool = AsyncConnectionPool(
            url, min_size=1, max_size=max_size, kwargs={"row_factory": dict_row}, open=False
        )

    async def initialize(self) -> None:
        await self.pool.open()
        await self.pool.wait()

    async def close(self) -> None:
        await self.pool.close()

    @asynccontextmanager
    async def transaction(self, *, capacity_lock: bool = False) -> AsyncIterator[Tx]:
        async with self.pool.connection() as connection, connection.transaction():
            tx: Tx = PostgresTx(connection)
            tx.audit_outbox = self.audit_outbox
            if capacity_lock:
                await tx.execute(f"SELECT pg_advisory_xact_lock({CAPACITY_LOCK_ID})")
            yield tx


async def create_database(url: str) -> Database:
    if is_postgres(url):
        db: Database = PostgresDatabase(url)
    elif url.startswith(SQLITE_PREFIX):
        db = SqliteDatabase(sqlite_path(url))
    else:
        raise RuntimeError(
            "QUARANTINE_DATABASE_URL must use sqlite:, postgres://, or postgresql://"
        )
    try:
        await db.initialize()
        await initialize_schema(db)
    except BaseException as error:
        if (cleanup_error := await cleanup_result(db.close())) is not None:
            error.__cause__ = cleanup_error
        raise
    return db


@dataclass(frozen=True, slots=True)
class Backend:
    database: Database
    rate_limiter: RateLimiter
    concurrency_limiter: PostgresConcurrencyLimiter | None = None
    rate_limit_database: PostgresDatabase | None = None

    def create_limiter(self) -> RateLimiter:
        return self.rate_limiter if self.rate_limit_database is not None else InMemoryRateLimiter()


async def create_backend(url: str) -> Backend:
    database = await create_database(url)
    if database.dialect != "postgres":
        return Backend(database, InMemoryRateLimiter())
    resources = AsyncExitStack()
    resources.push_async_callback(database.close)
    try:
        rate_database = PostgresDatabase(url, max_size=5)
        resources.push_async_callback(rate_database.close)
        await rate_database.initialize()
        limiter = PostgresRateLimiter(rate_database)
        await limiter.initialize()
        concurrency = PostgresConcurrencyLimiter(rate_database)
        await concurrency.initialize()
        return Backend(database, limiter, concurrency, rate_database)
    except BaseException as error:
        if (cleanup_error := await cleanup_result(resources.aclose())) is not None:
            error.__cause__ = cleanup_error
        raise


async def initialize_schema(db: Database) -> None:
    if isinstance(db, PostgresDatabase):
        await _initialize_postgres_schema(db)
    else:
        await _initialize_schema_transaction(db, SCHEMA)


async def _initialize_postgres_schema(db: PostgresDatabase) -> None:
    # This session owns the migration lock and is never returned to the pool.
    connection = await AsyncConnection.connect(db.url, autocommit=True, row_factory=dict_row)
    try:
        tx = PostgresTx(connection)
        # Finish every lock attempt: a blocking SELECT retains an old snapshot that
        # a partial concurrent index build must wait for, deadlocking both replicas.
        delay = 0.05
        while True:
            lock = await tx.fetchone(f"SELECT pg_try_advisory_lock({SCHEMA_LOCK_ID}) acquired")
            if lock and lock["acquired"]:
                break
            await asyncio.sleep(delay)
            delay = min(delay * 2, 0.5)
        await _initialize_schema_transaction(db, SCHEMA[: -len(CAPACITY_INDEXES)])
        for statement in CAPACITY_INDEXES:
            name = statement.split(" ON ", 1)[0].rsplit(" ", 1)[1]
            index = await tx.fetchone(
                "SELECT i.indisvalid valid,n.nspname schema_name "
                "FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid "
                "JOIN pg_namespace n ON n.oid=c.relnamespace "
                "WHERE i.indrelid='quarantine_items'::regclass AND c.relname=?",
                (name,),
            )
            if index and index["valid"]:
                continue
            if index:
                # A cancelled/failed concurrent build can leave an invalid index behind.
                await connection.execute(
                    SQL("DROP INDEX CONCURRENTLY {}").format(
                        Identifier(str(index["schema_name"]), name)
                    )
                )
            await tx.execute(
                statement.replace("CREATE INDEX IF NOT EXISTS", "CREATE INDEX CONCURRENTLY", 1)
            )
    except BaseException as error:
        if (cleanup_error := await cleanup_result(connection.close())) is not None:
            error.__cause__ = cleanup_error
        raise
    else:
        await finish_before_cancelling(connection.close())


async def _initialize_schema_transaction(db: Database, statements: list[str]) -> None:
    async with db.transaction(capacity_lock=True) as tx:
        await tx.execute(SCHEMA[0])
        for name, definition in (
            ("dedupe_key", "dedupe_key TEXT"),
            ("requarantine_count", "requarantine_count INTEGER NOT NULL DEFAULT 0"),
            ("expires_at", "expires_at TEXT"),
            ("bank_id", "bank_id TEXT"),
            ("audit_summary", "audit_summary TEXT"),
            ("reevaluation", "reevaluation TEXT"),
            ("document_key", "document_key TEXT"),
            ("occurrences", "occurrences TEXT"),
            ("last_seen_at", "last_seen_at TEXT"),
        ):
            if not await tx.column_exists("quarantine_items", name):
                await tx.execute(f"ALTER TABLE quarantine_items ADD COLUMN {definition}")
                if name == "bank_id":
                    await tx.execute(_BANK_ID_BACKFILL)
        if await tx.table_exists("intake_documents"):
            # `bank_shelf`: the shelf tag that the memories in the bank have. During a change:
            # "+" and each shelf whose tag they can have.
            # `shelf_set`: 1 after an operator selected a shelf or no shelf.
            for name, kind in (
                ("author", "TEXT"),
                ("shelf", "TEXT"),
                ("bank_shelf", "TEXT"),
                ("pages", "INTEGER"),
                ("shelf_set", "INTEGER"),
            ):
                if not await tx.column_exists("intake_documents", name):
                    await tx.execute(f"ALTER TABLE intake_documents ADD COLUMN {name} {kind}")
        for statement in statements[1:]:
            if tx.dialect == "postgres" and statement.startswith(
                ("CREATE INDEX", "CREATE UNIQUE INDEX")
            ):
                name = statement.split(" ON ", 1)[0].rsplit(" ", 1)[1]
                # Even IF NOT EXISTS can request a table lock; skip existing legacy indexes.
                if await tx.fetchone(
                    "SELECT 1 present FROM pg_indexes WHERE schemaname=current_schema() AND indexname=?",
                    (name,),
                ):
                    continue
            await tx.execute(statement)


async def validate_storage(db: Database, url: str) -> None:
    try:
        await db.ping()
    except Exception as exc:
        raise RuntimeError(f"quarantine storage is unreachable: {exc}") from exc
    if not url.startswith(SQLITE_PREFIX):
        return
    path = sqlite_path(url)
    if path == SQLITE_MEMORY_PATH:
        return
    if not os.access(Path(path).parent, os.W_OK) or (
        Path(path).exists() and not os.access(path, os.W_OK)
    ):
        raise RuntimeError(f"quarantine storage at {path} is not writable")
