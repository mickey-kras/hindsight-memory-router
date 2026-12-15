"""The same document under a different file hash (#1182): text hash and similarity sketch."""

from __future__ import annotations

import io
import json
import random
import re
import zipfile
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from memory_router import intake_admin
from memory_router.db import SqliteDatabase
from memory_router.errors import HttpError
from memory_router.hindsight import HindsightGateway
from memory_router.intake_config import IntakeConfig
from memory_router.intake_pipeline import IntakePipeline, duplicate_view
from memory_router.intake_similarity import (
    SKETCH_SIZE,
    decode_sketch,
    fingerprint,
    similarity,
    similarity_key,
)
from memory_router.intake_uploads import IntakeUploads
from memory_router.limits import HindsightLimitConfig
from memory_router.rate_limit import ADVISORY_LOCK_SQL, InMemoryRateLimiter
from tests.test_intake_pipeline import (
    FakeBank,
    _admin,
    _events,
    _json,
    _pdf,
    _status,
    bank,  # noqa: F401 - a fixture of the pipeline tests
    database,  # noqa: F401 - a fixture of the pipeline tests
)
from tests.test_intake_uploads import ANN, INTAKE_KEY, NOW, _envelope, _public

BEA = Ed25519PrivateKey.generate()
KEY = similarity_key(INTAKE_KEY)
_VOCABULARY = [f"word{number}" for number in range(400)]


def _book(seed: int, sentences: int = 120) -> list[str]:
    """Sentences of a made-up book. The same seed gives the same book."""
    source = random.Random(seed)  # noqa: S311 - test data, not a secret
    return [
        " ".join(source.choice(_VOCABULARY) for _ in range(12)).capitalize() + "."
        for _ in range(sentences)
    ]


GUIDE = _book(1)
OTHER = _book(2)


def _text(sentences: list[str]) -> bytes:
    return "\n\n".join(" ".join(sentences[i : i + 6]) for i in range(0, len(sentences), 6)).encode()


def _epub(sentences: list[str], note: str = "") -> bytes:
    """An EPUB of the sentences. `note` changes the file, and not the text of the book."""
    body = "".join(f"<p>{sentence}</p>" for sentence in sentences)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("mimetype", "application/epub+zip", compress_type=zipfile.ZIP_STORED)
        archive.writestr(
            "META-INF/container.xml",
            '<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles>'
            '<rootfile full-path="content.opf"/></rootfiles></container>',
        )
        archive.writestr(
            "content.opf",
            '<package xmlns="http://www.idpf.org/2007/opf">'
            f"<metadata><description>{note}</description></metadata><manifest>"
            '<item id="c1" href="chapter.xhtml" media-type="application/xhtml+xml"/>'
            '</manifest><spine><itemref idref="c1"/></spine></package>',
        )
        archive.writestr("chapter.xhtml", f"<html><body>{body}</body></html>")
    return buffer.getvalue()


def _pdf_book(sentences: list[str]) -> bytes:
    """A PDF of the sentences, with a page header that the EPUB does not have."""
    lines = ["(Page 1 of the print edition) Tj", *(f"0 -14 Td ({s}) Tj" for s in sentences)]
    return _pdf(("BT /F1 10 Tf 40 760 Td " + " ".join(lines) + " ET").encode())


def _config(**books: Any) -> IntakeConfig:
    upload = {"kind": "upload", "formats": ["txt", "epub", "pdf"]}
    return IntakeConfig.model_validate(
        {
            "sources": [
                {"id": "books", "review": "manual", "bank": "knowledge", **upload, **books},
                {"id": "shelf", "review": "manual", "bank": "knowledge", **upload},
                {"id": "notes", "review": "auto", "bank": "notes-bank", **upload},
            ],
            "contributors": [
                {"key_id": "ann-1", "public_key": _public(ANN), "sources": ["books", "notes"]},
                {"key_id": "bea-1", "public_key": _public(BEA), "sources": ["shelf", "notes"]},
            ],
        }
    )


def _pipeline(
    db: SqliteDatabase, fake: FakeBank, config: IntakeConfig | None = None
) -> IntakePipeline:
    return IntakePipeline(
        config or _config(), db, INTAKE_KEY, cast(HindsightGateway, fake), HindsightLimitConfig()
    )


async def _upload(
    db: SqliteDatabase, source: str, file: bytes, title: str, *, by: str = "ann", **header: Any
) -> str:
    uploads = IntakeUploads(_config(), db, InMemoryRateLimiter(), INTAKE_KEY)
    signer, key_id = (ANN, "ann-1") if by == "ann" else (BEA, "bea-1")
    if file.startswith(b"PK"):
        header.setdefault("format_", "epub")
    envelope = _envelope(
        file, source_id=source, title=title, key_id=key_id, signer=signer, **header
    )
    return str((await uploads.receive(source, envelope, NOW))["document_id"])


async def _matches(pipeline: IntakePipeline, document_id: str) -> list[dict[str, Any]]:
    view = _json(await _admin(pipeline, "GET", f"/admin/intake/documents/{document_id}"))
    return [finding["match"] for finding in view["findings"] if finding["rule"] == "duplicate_text"]


def test_the_text_hash_ignores_case_spacing_and_punctuation() -> None:
    one = fingerprint(["The quick  brown fox.\n\nIt jumps!"], KEY)
    two = fingerprint(["the QUICK brown fox", "it — jumps"], KEY)
    assert one.text_hash == two.text_hash
    assert one.sketch == two.sketch
    assert one.words == 6
    assert fingerprint(["The quick brown cat. It jumps."], KEY).text_hash != one.text_hash
    # The values need the intake key: another key gives other values for the same text.
    other = fingerprint(
        ["the quick brown fox it jumps"], similarity_key(X25519PrivateKey.generate())
    )
    assert other.text_hash != one.text_hash
    assert not set(other.sketch) & set(one.sketch)
    assert decode_sketch(one.encoded_sketch()) == one.sketch


def test_the_similarity_follows_the_share_of_common_text() -> None:
    guide = fingerprint([" ".join(GUIDE)], KEY)
    assert len(guide.sketch) == SKETCH_SIZE
    assert similarity(guide.sketch, guide.sketch) == 1.0
    edited = [*GUIDE[:117], *OTHER[:3]]
    assert similarity(guide.sketch, fingerprint([" ".join(edited)], KEY).sketch) > 0.9
    half = [*GUIDE[:60], *OTHER[:60]]
    assert 0.2 < similarity(guide.sketch, fingerprint([" ".join(half)], KEY).sketch) < 0.5
    assert similarity(guide.sketch, fingerprint([" ".join(OTHER)], KEY).sketch) < 0.05
    # A text of fewer than three words has no sketch, and it matches nothing.
    short = fingerprint(["Two words"], KEY)
    assert short.sketch == ()
    assert similarity(short.sketch, guide.sketch) == 0.0


async def test_the_same_epub_with_changed_metadata_is_an_exact_text_match(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    pipeline = _pipeline(database, bank)
    first = await _upload(database, "books", _epub(GUIDE), "A Field Guide")
    await pipeline.run_once()
    assert await _matches(pipeline, first) == []
    # Another contributor sends the book to another source of the same bank.
    second = await _upload(
        database, "shelf", _epub(GUIDE, "a new download"), "Field Guide", by="bea"
    )
    await pipeline.run_once()
    assert await _matches(pipeline, second) == [
        {
            "document_id": first,
            "title": "A Field Guide",
            "status": "pending_review",
            "similarity": 100,
            "exact": True,
        }
    ]
    view = _json(await _admin(pipeline, "GET", f"/admin/intake/documents/{second}"))
    # The finding does not block an approval.
    assert view["blocking"] is False
    assert view["status"] == "pending_review"
    async with database.transaction() as tx:
        stored = await tx.fetchall("SELECT * FROM intake_fingerprints ORDER BY created_at")
    assert [row["bank"] for row in stored] == ["knowledge", "knowledge"]
    # Fingerprints only: no word of the book is in the registry.
    assert not re.search(r"word\d", json.dumps([dict(row) for row in stored]))


def test_only_an_exact_match_shows_100_percent() -> None:
    row = {"document_id": "upload:books:1", "title": "A Field Guide", "status": "published"}
    # The sketch can show two texts with a small difference as equal.
    assert duplicate_view(1.0, {**row, "exact": False})["match"]["similarity"] == 99
    assert duplicate_view(0.937, {**row, "exact": False})["match"]["similarity"] == 93
    assert duplicate_view(1.0, {**row, "exact": True})["match"]["similarity"] == 100


async def test_the_same_book_as_epub_and_as_pdf_is_a_near_match(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    pipeline = _pipeline(database, bank)
    epub = await _upload(database, "books", _epub(GUIDE), "A Field Guide")
    await pipeline.run_once()
    pdf = await _upload(database, "books", _pdf_book(GUIDE), "Field Guide (print)", format_="pdf")
    await pipeline.run_once()
    (match,) = await _matches(pipeline, pdf)
    assert match["document_id"] == epub
    assert match["exact"] is False
    assert 90 <= match["similarity"] < 100


async def test_two_different_books_and_another_bank_give_no_match(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    pipeline = _pipeline(database, bank)
    await _upload(database, "books", _text(GUIDE), "A Field Guide", metadata={"author": "Ann"})
    await pipeline.run_once()
    other = await _upload(
        database, "books", _text(OTHER), "A Second Book", metadata={"author": "Ann"}
    )
    # The same text in a source of another bank is not a match: the scope is the bank.
    elsewhere = await _upload(database, "notes", _text(GUIDE), "A Field Guide")
    await pipeline.run_once()
    assert await _matches(pipeline, other) == []
    assert await _matches(pipeline, elsewhere) == []
    assert await _status(database, elsewhere) == "published"


async def test_an_auto_source_holds_a_near_match_for_review(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    pipeline = _pipeline(database, bank)
    first = await _upload(database, "notes", _text(GUIDE), "A Field Guide")
    await pipeline.run_once()
    assert await _status(database, first) == "published"
    near = await _upload(
        database, "notes", _text([*GUIDE[:117], *OTHER[:3]]), "Guide, new print", by="bea"
    )
    partly = await _upload(
        database, "notes", _text([*GUIDE[:95], *OTHER[:25]]), "Guide, abridged", by="bea"
    )
    await pipeline.run_once()
    # Over the limit of 90 the document waits. Under it the finding is there, and it publishes.
    assert await _status(database, near) == "pending_review"
    assert (await _matches(pipeline, near))[0]["similarity"] >= 90
    assert await _status(database, partly) == "published"
    assert 50 <= (await _matches(pipeline, partly))[0]["similarity"] < 90


async def test_the_same_words_with_different_paragraphs_are_an_exact_match(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    tokens = [f"token{number}" for number in range(1500)]
    # One paragraph of 1,500 words: a chunk boundary divides a word.
    one = " ".join(tokens).encode()
    many = "\n\n".join(" ".join(tokens[i : i + 10]) for i in range(0, 1500, 10)).encode()
    pipeline = _pipeline(database, bank)
    first = await _upload(database, "books", many, "Tokens")
    await pipeline.run_once()
    second = await _upload(database, "shelf", one, "Tokens, one paragraph", by="bea")
    await pipeline.run_once()
    (match,) = await _matches(pipeline, second)
    assert (match["document_id"], match["exact"], match["similarity"]) == (first, True, 100)
    async with database.transaction() as tx:
        rows = await tx.fetchall("SELECT words FROM intake_fingerprints")
    assert [row["words"] for row in rows] == [1500, 1500]


async def test_two_workers_that_review_the_same_text_find_the_document_of_the_other(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    one, other = _pipeline(database, bank), _pipeline(database, bank)
    first = await _upload(database, "books", _text(GUIDE), "A Field Guide")
    second = await _upload(database, "shelf", _epub(GUIDE), "Field Guide, EPUB", by="bea")
    compare = one._matches
    seen: list[str] = []

    async def late(*args: Any) -> list[dict[str, Any]]:
        if not seen:
            # The second worker reviews the other upload before this comparison reads.
            await other.run_once()
            seen.extend(match["status"] for match in await _matches(other, second))
        return await compare(*args)

    one._matches = late  # type: ignore[method-assign]
    await one.run_once()
    # The fingerprint of the first document was there before its comparison.
    assert seen == ["converting"]
    assert [match["document_id"] for match in await _matches(one, first)] == [second]
    assert await _status(database, first) == await _status(database, second) == "pending_review"
    # Each document names the other. Only one of them can replace the other.
    path = "/admin/intake/documents/{}/approve"
    await _admin(one, "POST", path.format(first), {"replaces": second})
    format_value = path.format(second)
    with pytest.raises(HttpError) as error:
        await _admin(one, "POST", format_value, {"replaces": first})
    assert (error.value.status, error.value.code) == (409, "intake_state_conflict")
    await one.run_once()
    assert await _status(database, first) == "published"
    assert await _status(database, second) == "superseded"


async def test_an_exact_match_stays_in_the_list_when_near_matches_have_the_same_score(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    pipeline = _pipeline(database, bank)
    first = await _upload(database, "books", _text(GUIDE), "A Field Guide")
    await pipeline.run_once()
    # Three documents with the same sketch and a different text hash. Their IDs sort first.
    async with database.transaction() as tx:
        document = await tx.fetchone("SELECT * FROM intake_documents WHERE document_id=?", (first,))
        print_ = await tx.fetchone(
            "SELECT * FROM intake_fingerprints WHERE document_id=?", (first,)
        )
        assert document is not None
        assert print_ is not None
        for number in range(3):
            near = f"upload:books:{number:064d}"
            for table, row, change in (
                ("intake_documents", document, {"file_sha256": f"{number:064d}"}),
                ("intake_fingerprints", print_, {"text_hash": f"near-{number}"}),
            ):
                values = {**row, **change, "document_id": near}
                marks = ",".join("?" * len(values))
                await tx.execute(
                    f"INSERT INTO {table}({','.join(values)}) VALUES({marks})",  # noqa: S608
                    tuple(values.values()),
                )
    second = await _upload(database, "shelf", _epub(GUIDE), "Field Guide, EPUB", by="bea")
    await pipeline.run_once()
    matches = await _matches(pipeline, second)
    assert [(match["document_id"], match["exact"], match["similarity"]) for match in matches] == [
        (first, True, 100),
        (f"upload:books:{0:064d}", False, 99),
        (f"upload:books:{1:064d}", False, 99),
    ]


async def test_the_replacement_checks_use_one_lock_for_all_replicas() -> None:
    class Tx:
        dialect = "postgres"

        def __init__(self) -> None:
            self.statements: list[tuple[str, tuple[Any, ...]]] = []

        async def execute(self, sql: str, values: tuple[Any, ...] = ()) -> None:
            self.statements.append((sql, values))

        async def fetchone(self, sql: str, values: tuple[Any, ...] = ()) -> dict[str, Any] | None:
            self.statements.append((sql, values))
            if "supersedes=?" in sql:
                return None
            # The match is a later version of the document.
            chain = {"b": {"status": "approved", "supersedes": "a"}}
            return chain.get(str(values[0]))

    tx = Tx()
    cast_value = cast(Any, tx)
    with pytest.raises(HttpError) as error:
        await intake_admin._check_replacement(cast_value, "a", "b")
    assert (error.value.status, error.value.code) == (409, "intake_state_conflict")
    # The lock is the first statement, before a read of the registry.
    assert tx.statements[0] == (ADVISORY_LOCK_SQL, ("intake-replace",))
    free = Tx()
    await intake_admin._check_replacement(cast(Any, free), "c", "b")
    assert len(free.statements) == 4


async def test_a_match_with_a_later_version_that_waits_cannot_be_replaced(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    pipeline = _pipeline(database, bank)
    first = await _upload(database, "books", _text(GUIDE), "A Field Guide")
    await pipeline.run_once()
    await _admin(pipeline, "POST", f"/admin/intake/documents/{first}/approve", {})
    await pipeline.run_once()
    # Ann sends a new version of her edition. It waits for review.
    update = await _upload(database, "books", _text([*GUIDE[:119], *OTHER[:1]]), "A Field Guide")
    other = await _upload(database, "shelf", _epub(GUIDE), "Field Guide, EPUB", by="bea")
    await pipeline.run_once()
    async with database.transaction() as tx:
        row = await tx.fetchone(
            "SELECT supersedes, status FROM intake_documents WHERE document_id=?", (update,)
        )
    assert row == {"supersedes": first, "status": "pending_review"}
    path = f"/admin/intake/documents/{other}/approve"
    with pytest.raises(HttpError) as error:
        await _admin(pipeline, "POST", path, {"replaces": first})
    assert (error.value.status, error.value.code) == (409, "intake_state_conflict")
    # After a reject of the later version, the replacement is possible.
    await _admin(pipeline, "POST", f"/admin/intake/documents/{update}/reject", {})
    assert _json(await _admin(pipeline, "POST", path, {"replaces": first}))["status"] == "approved"


async def test_a_new_version_of_the_same_edition_is_not_a_match(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    pipeline = _pipeline(database, bank)
    first = await _upload(database, "notes", _text(GUIDE), "A Field Guide")
    await pipeline.run_once()
    # The same contributor sends the same edition again: the version chain replaces the first.
    second = await _upload(database, "notes", _text([*GUIDE[:118], *OTHER[:2]]), "A Field Guide")
    await pipeline.run_once()
    assert await _matches(pipeline, second) == []
    assert await _status(database, second) == "published"
    assert await _status(database, first) == "superseded"


async def test_the_reviewer_publishes_a_match_as_a_replacement_or_as_a_separate_document(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    pipeline = _pipeline(database, bank)
    first = await _upload(database, "books", _text(GUIDE), "A Field Guide")
    await pipeline.run_once()
    await _admin(pipeline, "POST", f"/admin/intake/documents/{first}/approve", {})
    await pipeline.run_once()
    assert await _status(database, first) == "published"
    second = await _upload(database, "shelf", _epub(GUIDE), "Field Guide, EPUB", by="bea")
    third = await _upload(database, "shelf", _epub(GUIDE, "x"), "Field Guide, again", by="bea")
    await pipeline.run_once()

    async def refused(document_id: str, action: str, body: dict[str, Any]) -> tuple[int, str]:
        with pytest.raises(HttpError) as error:
            await _admin(pipeline, "POST", f"/admin/intake/documents/{document_id}/{action}", body)
        return error.value.status, error.value.code

    # Only a match of the review can be replaced, and only with approve.
    assert await refused(second, "approve", {"replaces": "upload:books:" + "0" * 64}) == (
        409,
        "intake_match_not_found",
    )
    assert await refused(second, "approve", {"replaces": 7}) == (400, "invalid_request")
    assert await refused(second, "reject", {"replaces": first}) == (400, "invalid_request")
    assert await _status(database, second) == "pending_review"

    replaced = await _admin(
        pipeline, "POST", f"/admin/intake/documents/{second}/approve", {"replaces": first}
    )
    assert _json(replaced)["status"] == "approved"
    # One document replaces a match: a second replacement of the same match is a conflict,
    # before the publication of the first replacement and after it.
    assert first in [match["document_id"] for match in await _matches(pipeline, third)]
    assert await refused(third, "approve", {"replaces": first}) == (409, "intake_state_conflict")
    await pipeline.run_once()
    assert await _status(database, second) == "published"
    assert await _status(database, first) == "superseded"
    assert await refused(third, "approve", {"replaces": first}) == (409, "intake_state_conflict")
    assert await _status(database, third) == "pending_review"
    assert any(first.replace(":", "%3A") in path or first in path for path in bank.deletes)
    approved = [
        details for kind, _, details in await _events(database) if kind == "intake_approved"
    ]
    assert approved[-1]["replaces"] == first
    # A separate document: a plain approval publishes it beside the other one.
    await _admin(pipeline, "POST", f"/admin/intake/documents/{third}/approve", {})
    await pipeline.run_once()
    assert await _status(database, third) == "published"
    assert await _status(database, second) == "published"


async def test_a_replacement_needs_a_document_without_an_earlier_version_and_a_live_match(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    pipeline = _pipeline(database, bank)
    first = await _upload(database, "shelf", _text(GUIDE), "Field Guide", by="bea")
    old = await _upload(database, "books", _text(OTHER), "A Field Guide")
    await pipeline.run_once()
    # A new version of Ann's edition that has the text of Bea's document.
    new = await _upload(database, "books", _text([*GUIDE[:119], *OTHER[:1]]), "A Field Guide")
    await pipeline.run_once()
    assert [match["document_id"] for match in await _matches(pipeline, new)] == [first]
    path = f"/admin/intake/documents/{new}/approve"
    with pytest.raises(HttpError) as error:
        await _admin(pipeline, "POST", path, {"replaces": first})
    assert (error.value.status, error.value.code) == (409, "intake_state_conflict")
    async with database.transaction() as tx:
        await tx.execute("UPDATE intake_documents SET supersedes=NULL WHERE document_id=?", (new,))
    await _admin(pipeline, "POST", f"/admin/intake/documents/{first}/reject", {})
    with pytest.raises(HttpError) as error:
        await _admin(pipeline, "POST", path, {"replaces": first})
    assert (error.value.status, error.value.code) == (409, "intake_match_not_found")
    assert old != new


async def test_the_hold_limit_is_a_setting_of_the_source(
    database: SqliteDatabase,  # noqa: F811
    bank: FakeBank,  # noqa: F811
) -> None:
    assert _config().sources[0].duplicate_hold == 90  # type: ignore[union-attr]
    for bad in (49, 101):
        with pytest.raises(ValueError, match="duplicate_hold"):
            _config(duplicate_hold=bad)
