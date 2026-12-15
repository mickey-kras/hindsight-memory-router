"""Knowledge intake uploads (#1026): envelope, contributor keys, checks and the registry."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import struct
import zipfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from memory_router import app as app_module
from memory_router.cli import intake as intake_cli
from memory_router.db import SqliteDatabase, Tx, initialize_schema
from memory_router.errors import HttpError
from memory_router.intake import Intake
from memory_router.intake_config import Contributor, IntakeConfig
from memory_router.intake_envelope import MAGIC, UploadHeader, seal
from memory_router.intake_uploads import INTAKE_AUDIT_ID, IntakeUploads, load_intake_key
from memory_router.rate_limit import InMemoryRateLimiter
from tests.request_helpers import request

NOW = datetime(2026, 12, 1, tzinfo=UTC)
INTAKE_KEY = X25519PrivateKey.generate()
ANN = Ed25519PrivateKey.generate()
BOB = Ed25519PrivateKey.generate()


def _public(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def _config(**source: Any) -> IntakeConfig:
    return IntakeConfig.model_validate(
        {
            "sources": [
                {
                    "id": "books",
                    "kind": "upload",
                    "review": "manual",
                    "bank": "knowledge",
                    "formats": ["txt", "epub", "pdf"],
                    **source,
                },
                {
                    "id": "docs",
                    "kind": "upload",
                    "review": "auto",
                    "bank": "knowledge",
                    "formats": ["md"],
                },
            ],
            "contributors": [
                {"key_id": "ann-1", "public_key": _public(ANN), "sources": ["books"]},
                {
                    "key_id": "bob-1",
                    "public_key": _public(BOB),
                    "sources": ["books"],
                    "expires_at": datetime(2026, 11, 1, tzinfo=UTC),
                },
            ],
        }
    )


def _envelope(
    file: bytes = b"A plain chapter.",
    *,
    format_: str = "txt",
    title: str = "A Book",
    metadata: dict[str, str] | None = None,
    key_id: str = "ann-1",
    signer: Ed25519PrivateKey = ANN,
    source_id: str = "books",
    recipient: X25519PrivateKey = INTAKE_KEY,
    size: int | None = None,
) -> bytes:
    header = UploadHeader(
        filename=f"book.{format_}",
        format=format_,
        title=title,
        metadata=metadata or {},
        file_sha256=hashlib.sha256(file).hexdigest(),
        size=size or len(file),
    )
    return seal(
        file,
        header,
        source_id=source_id,
        key_id=key_id,
        signing_key=signer,
        intake_key=recipient.public_key(),
    )


def _epub() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("mimetype", "application/epub+zip", compress_type=zipfile.ZIP_STORED)
        archive.writestr("content.opf", "<package/>", compress_type=zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


def _encrypted_epub() -> bytes:
    """An EPUB whose `mimetype` entry has the ZIP encryption flag in both headers."""
    data = bytearray(_epub())
    central = data.index(b"PK\x01\x02")
    data[6] |= 0x1
    data[central + 8] |= 0x1
    return bytes(data)


@pytest.fixture
async def database(tmp_path: Path) -> AsyncIterator[SqliteDatabase]:
    db = SqliteDatabase(str(tmp_path / "intake.db"))
    await db.initialize()
    try:
        await initialize_schema(db)
        yield db
    finally:
        await db.close()


def _uploads(db: SqliteDatabase, **source: Any) -> IntakeUploads:
    return IntakeUploads(_config(**source), db, InMemoryRateLimiter(), INTAKE_KEY)


async def _status(call: Any) -> tuple[int, str]:
    with pytest.raises(HttpError) as error:
        await call
    return error.value.status, error.value.code


async def test_a_valid_upload_is_registered_with_its_ciphertext(database: SqliteDatabase) -> None:
    data = _envelope()
    result = await _uploads(database).receive("books", data, NOW)
    digest = hashlib.sha256(b"A plain chapter.").hexdigest()
    assert result == {"document_id": f"upload:books:{digest}", "status": "received"}
    async with database.transaction() as tx:
        row = await tx.fetchone("SELECT * FROM intake_documents")
        stored = await tx.fetchone("SELECT envelope FROM intake_envelopes")
        events = await tx.fetchall(
            "SELECT event_type FROM quarantine_events WHERE quarantine_id=?", (INTAKE_AUDIT_ID,)
        )
    assert row is not None
    assert stored is not None
    assert (row["contributor"], row["status"], row["format"]) == ("ann-1", "received", "txt")
    assert base64.b64decode(stored["envelope"]) == data
    assert b"A plain chapter." not in base64.b64decode(stored["envelope"])
    assert [event["event_type"] for event in events] == ["intake_received"]


@pytest.mark.parametrize(
    "data",
    [
        _envelope(key_id="nobody-1"),
        _envelope(key_id="bob-1", signer=ANN),
        _envelope(key_id="ann-1", signer=BOB),
        _envelope(source_id="docs"),
    ],
    ids=["unknown", "expired-wrong-signer", "wrong-signer", "other-source"],
)
async def test_an_unknown_or_misused_key_is_rejected(database: SqliteDatabase, data: bytes) -> None:
    assert await _status(_uploads(database).receive("books", data, NOW)) == (
        403,
        "contributor_key_rejected",
    )


async def test_an_expired_key_gets_a_reason_code_for_its_holder(database: SqliteDatabase) -> None:
    data = _envelope(key_id="bob-1", signer=BOB)
    assert await _status(_uploads(database).receive("books", data, NOW)) == (
        403,
        "contributor_key_expired",
    )


async def test_a_dropped_key_is_rejected_after_rotation(database: SqliteDatabase) -> None:
    config = _config()
    config.contributors = [c for c in config.contributors if c.key_id != "ann-1"]
    uploads = IntakeUploads(config, database, InMemoryRateLimiter(), INTAKE_KEY)
    assert await _status(uploads.receive("books", _envelope(), NOW)) == (
        403,
        "contributor_key_rejected",
    )


async def test_tampered_or_foreign_envelopes_are_rejected(database: SqliteDatabase) -> None:
    data = bytearray(_envelope())
    data[40] ^= 1
    uploads = _uploads(database)
    assert await _status(uploads.receive("books", bytes(data), NOW)) == (
        403,
        "contributor_key_rejected",
    )
    assert await _status(uploads.receive("books", b"not an envelope", NOW)) == (
        400,
        "invalid_envelope",
    )
    foreign = _envelope(recipient=X25519PrivateKey.generate())
    assert await _status(uploads.receive("books", foreign, NOW)) == (400, "invalid_envelope")


async def test_duplicates_editions_and_new_versions(database: SqliteDatabase) -> None:
    uploads = _uploads(database)
    first = await uploads.receive(
        "books", _envelope(metadata={"author": "Ann", "isbn": "978-1"}), NOW
    )
    assert await _status(uploads.receive("books", _envelope(), NOW)) == (409, "intake_duplicate")
    edition = await uploads.receive(
        "books",
        _envelope(b"Second edition text.", metadata={"author": "ann ", "isbn": "978-2"}),
        NOW,
    )
    assert edition["edition_of"] == first["document_id"]
    version = await uploads.receive(
        "books", _envelope(b"Fixed typo.", metadata={"author": "Ann", "isbn": "9781"}), NOW
    )
    assert version["supersedes"] == first["document_id"]
    third = await uploads.receive(
        "books", _envelope(b"Fixed another typo.", metadata={"author": "Ann", "isbn": "978-1"}), NOW
    )
    assert third["supersedes"] == version["document_id"]


@pytest.mark.parametrize(
    ("file", "format_", "status"),
    [
        (b"plain text", "pdf", 415),
        (b"PK\x03\x04 not a zip", "epub", 415),
        (_encrypted_epub(), "epub", 415),
        (b"\xff\xfe binary", "txt", 415),
        (b"text with \0 NUL", "txt", 415),
        (b"# notes", "md", 415),
        (b"%PDF-1.7\n", "pdf", 202),
        (_epub(), "epub", 202),
    ],
)
async def test_the_file_type_comes_from_the_bytes(
    database: SqliteDatabase, file: bytes, format_: str, status: int
) -> None:
    call = _uploads(database).receive("books", _envelope(file, format_=format_), NOW)
    if status == 202:
        assert (await call)["status"] == "received"
    else:
        assert await _status(call) == (415, "intake_format_rejected")


async def test_size_and_rate_limits(database: SqliteDatabase) -> None:
    small = _uploads(database, max_bytes=8)
    assert await _status(small.receive("books", _envelope(), NOW)) == (
        413,
        "intake_upload_too_large",
    )
    limited = _uploads(database, uploads_per_hour=1)
    await limited.receive("books", _envelope(b"one"), NOW)
    assert await _status(limited.receive("books", _envelope(b"two"), NOW)) == (
        429,
        "intake_rate_limited",
    )
    assert await _status(limited.receive("docs", _envelope(), NOW)) == (
        403,
        "contributor_key_rejected",
    )


async def test_the_upload_route_takes_raw_envelopes(
    database: SqliteDatabase, monkeypatch: pytest.MonkeyPatch
) -> None:
    uploads = _uploads(database)
    monkeypatch.setattr(app_module.runtime, "intake", Intake(uploads.config, uploads))
    response = await app_module.dispatch(
        "x", request("POST", "/v1/intake/sources/books/uploads", body=_envelope())
    )
    assert response.status_code == 202
    request_value = request("POST", "/v1/intake/sources/films/uploads", body=b"x")
    with pytest.raises(HttpError) as missing:
        await app_module.dispatch("x", request_value)
    assert missing.value.status == 404
    request_value_2 = request("GET", "/v1/intake/sources/books/uploads")
    with pytest.raises(HttpError) as method:
        await app_module.dispatch("x", request_value_2)
    assert method.value.status == 405


def test_the_intake_key_comes_from_a_pem_file(tmp_path: Path) -> None:
    path = tmp_path / "intake.pem"
    path.write_bytes(
        INTAKE_KEY.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    assert load_intake_key(str(path)).public_key() == INTAKE_KEY.public_key()
    with pytest.raises(RuntimeError, match="MEMORY_ROUTER_INTAKE_KEY_FILE"):
        load_intake_key(None)
    path.write_bytes(
        ANN.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    str_value = str(path)
    with pytest.raises(RuntimeError, match="X25519"):
        load_intake_key(str_value)


async def test_the_cli_seals_an_upload_the_router_accepts(
    tmp_path: Path, database: SqliteDatabase
) -> None:
    contributor = intake_cli.keygen("contributor", tmp_path / "ann.pem")
    intake_public = intake_cli.keygen("intake", tmp_path / "intake.pem")
    assert (tmp_path / "ann.pem").stat().st_mode & 0o777 == 0o600
    book = tmp_path / "book.txt"
    book.write_bytes(b"A plain chapter.")
    out = tmp_path / "book.hmri"
    assert (
        intake_cli.main(
            [
                "seal",
                str(book),
                "--source=books",
                "--key-id=carol-1",
                f"--signing-key={tmp_path / 'ann.pem'}",
                f"--intake-public-key={intake_public}",
                "--title=A Book",
                "--meta=author=Carol",
                f"--out={out}",
            ]
        )
        == 0
    )
    config = _config()
    config.contributors.append(
        Contributor.model_validate(
            {"key_id": "carol-1", "public_key": contributor, "sources": ["books"]}
        )
    )
    uploads = IntakeUploads(
        config, database, InMemoryRateLimiter(), load_intake_key(str(tmp_path / "intake.pem"))
    )
    assert (await uploads.receive("books", out.read_bytes(), NOW))["status"] == "received"
    assert intake_cli.main(["keygen", "intake", f"--out={tmp_path / 'intake.pem'}"]) == 1


async def test_another_contributor_links_but_does_not_supersede(database: SqliteDatabase) -> None:
    config = _config()
    config.contributors[1].expires_at = None
    uploads = IntakeUploads(config, database, InMemoryRateLimiter(), INTAKE_KEY)
    await uploads.receive("books", _envelope(metadata={"isbn": "978-1"}), NOW)
    other = await uploads.receive(
        "books",
        _envelope(b"Bob's copy.", metadata={"isbn": "978-1"}, key_id="bob-1", signer=BOB),
        NOW,
    )
    assert "supersedes" not in other


async def test_concurrent_uploads_of_the_same_content_register_once(
    database: SqliteDatabase,
) -> None:
    uploads = _uploads(database)
    data = _envelope()
    results = await asyncio.gather(
        uploads.receive("books", data, NOW),
        uploads.receive("books", data, NOW),
        return_exceptions=True,
    )
    assert sorted(type(result).__name__ for result in results) == ["HttpError", "dict"]


@pytest.mark.parametrize(
    "first",
    [
        _envelope(key_id="nobody-1")[:64],
        MAGIC + struct.pack(">H", 65) + b"a" * 56,
        MAGIC + struct.pack(">H", 0) + b"a" * 56,
    ],
    ids=["unknown", "long", "empty"],
)
async def test_the_route_refuses_an_unknown_key_before_the_body(
    database: SqliteDatabase, monkeypatch: pytest.MonkeyPatch, first: bytes
) -> None:
    uploads = _uploads(database)
    monkeypatch.setattr(app_module.runtime, "intake", Intake(uploads.config, uploads))
    chunks = [first, b"x" * 1024]
    sent: list[bytes] = []

    async def receive() -> dict[str, object]:
        if not chunks:
            return {"type": "http.disconnect"}
        sent.append(chunks.pop(0))
        return {"type": "http.request", "body": sent[-1], "more_body": bool(chunks)}

    streamed = request("POST", "/v1/intake/sources/books/uploads")
    streamed._receive = receive
    with pytest.raises(HttpError) as error:
        await app_module.dispatch("x", streamed)
    assert (error.value.status, len(sent)) == (403, 1)
    request_value_3 = request("POST", "/v1/intake/sources/books/uploads", body=b"GARBAGE!" * 4)
    with pytest.raises(HttpError) as garbage:
        await app_module.dispatch("x", request_value_3)
    assert garbage.value.code == "invalid_envelope"


async def test_postgres_registration_locks_the_contributor_edition(
    database: SqliteDatabase, monkeypatch: pytest.MonkeyPatch
) -> None:
    locks: list[tuple[Any, ...]] = []
    transaction = database.transaction

    class PostgresTx(Tx):
        dialect = "postgres"

        def __init__(self, tx: Tx) -> None:
            self.tx = tx

        async def execute(self, sql: str, params: Any = ()) -> None:
            if "pg_advisory_xact_lock" in sql:
                locks.append(tuple(params))
                return
            await self.tx.execute(sql, params)

        async def fetchone(self, sql: str, params: Any = ()) -> dict[str, Any] | None:
            assert locks, "the lock comes before the predecessor lookup"
            return await self.tx.fetchone(sql, params)

    @asynccontextmanager
    async def postgres_transaction(*, capacity_lock: bool = False) -> AsyncIterator[Tx]:
        async with transaction(capacity_lock=capacity_lock) as tx:
            yield PostgresTx(tx)

    monkeypatch.setattr(database, "transaction", postgres_transaction)
    uploads = _uploads(database)
    await uploads.receive("books", _envelope(metadata={"author": "Ann", "isbn": "978-1"}), NOW)
    assert len(locks) == 1
    assert locks[0][0].startswith("intake:books:ann-1:")


async def test_a_separator_in_a_title_does_not_join_two_books(database: SqliteDatabase) -> None:
    uploads = _uploads(database)
    await uploads.receive("books", _envelope(b"one", title="A|B", metadata={"author": "C"}), NOW)
    other = await uploads.receive(
        "books", _envelope(b"two", title="A", metadata={"author": "B|C"}), NOW
    )
    assert "supersedes" not in other
    assert "edition_of" not in other
