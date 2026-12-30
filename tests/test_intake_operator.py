"""Operator upload in the console (#1177): an admin route seals a file of the operator."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from starlette.responses import Response

from memory_router.admin import AdminActor
from memory_router.db import SqliteDatabase
from memory_router.errors import HttpError
from memory_router.hindsight import HindsightGateway
from memory_router.intake_admin import intake_admin_response
from memory_router.intake_contributors import ContributorDirectory
from memory_router.intake_convert import ConversionError
from memory_router.intake_envelope import parse
from memory_router.intake_operator import (
    OPERATOR_KEY_ID,
    UPLOAD_HEADER,
    OperatorUpload,
    operator_signing_key,
)
from memory_router.intake_pipeline import IntakePipeline
from memory_router.intake_uploads import INTAKE_AUDIT_ID, IntakeUploads
from memory_router.limits import HindsightLimitConfig
from memory_router.rate_limit import InMemoryRateLimiter
from tests.request_helpers import request
from tests.test_intake_invites import _epub
from tests.test_intake_uploads import (
    INTAKE_KEY,
    NOW,
    _config,
    _envelope,
    _status,
    database,  # noqa: F401 - the fixture of the upload tests
)

ACTOR = AdminActor(token_scope="review")  # noqa: S106 - a scope name, not a secret
PATH = "/admin/intake/sources/books/uploads"
TEXT = b"A plain chapter."


def _uploads(db: SqliteDatabase, **source: Any) -> IntakeUploads:
    config = _config(**source)
    directory = ContributorDirectory(config, db, 90)
    return IntakeUploads(config, db, InMemoryRateLimiter(), INTAKE_KEY, directory)


def _pipeline(uploads: IntakeUploads) -> IntakePipeline:
    return IntakePipeline(
        uploads.config,
        uploads.db,
        INTAKE_KEY,
        cast(HindsightGateway, None),
        HindsightLimitConfig(),
        uploads.contributors,
    )


def _fields(file: bytes = TEXT, filename: str = "chapter.txt", **more: Any) -> OperatorUpload:
    return OperatorUpload(filename=filename, sha256=hashlib.sha256(file).hexdigest(), **more)


def _header(fields: dict[str, Any]) -> dict[str, str]:
    raw = json.dumps(fields).encode()
    return {UPLOAD_HEADER: base64.urlsafe_b64encode(raw).decode().rstrip("=")}


async def _post(
    uploads: IntakeUploads,
    file: bytes,
    fields: dict[str, Any] | None,
    actor: AdminActor = ACTOR,
    path: str = PATH,
) -> Response:
    async def json_body(_request: Any) -> Any:
        raise AssertionError("the upload route reads no JSON body")

    headers = _header(fields) if fields is not None else {}
    response = await intake_admin_response(
        request("POST", path, body=file, headers=headers),
        path,
        actor,
        _pipeline(uploads),
        None,
        json_body,
        None,
        uploads,
    )
    assert response is not None
    return response


async def test_an_uploaded_epub_is_received_as_a_sealed_envelope_of_the_operator(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    uploads = _uploads(database)
    book = _epub()
    digest = hashlib.sha256(book).hexdigest()
    fields = _fields(book, "guide.epub", title="A Field Guide", metadata={"author": "Ann"})
    result = await uploads.operator_upload("books", book, fields, "review", NOW)
    assert result == {"document_id": f"upload:books:{digest}", "status": "received"}
    async with database.transaction() as tx:
        row = await tx.fetchone("SELECT * FROM intake_documents")
        stored = await tx.fetchone("SELECT envelope FROM intake_envelopes")
        event = await tx.fetchone(
            "SELECT event_type, details FROM quarantine_events WHERE quarantine_id=?",
            (INTAKE_AUDIT_ID,),
        )
    assert row is not None
    assert stored is not None
    assert event is not None
    assert (row["contributor"], row["status"], row["format"], row["title"]) == (
        OPERATOR_KEY_ID,
        "received",
        "epub",
        "A Field Guide",
    )
    # Nothing new is stored in clear: the registry has the envelope only.
    envelope = base64.b64decode(stored["envelope"])
    assert parse(envelope).key_id == OPERATOR_KEY_ID
    assert b"Chapter one" not in envelope
    assert event["event_type"] == "intake_received"
    assert json.loads(event["details"]) == {
        "document_id": f"upload:books:{digest}",
        "source_id": "books",
        "format": "epub",
        "size": len(book),
        "file_sha256": digest,
        "actor": "review",
    }
    # The same conversion as a contributor upload reads it.
    pipeline = _pipeline(uploads)
    document = await pipeline.document(result["document_id"])
    assert document is not None
    file, header = await pipeline._uploaded(document, envelope)
    assert (file, header.format) == (book, "epub")
    # A changed envelope does not pass, and neither does one signed with another key.
    forged = _envelope(key_id=OPERATOR_KEY_ID, signer=Ed25519PrivateKey.generate())
    with pytest.raises(ConversionError, match="signature does not match"):
        await pipeline._uploaded(document, forged)


async def test_the_limits_of_the_source_apply(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    uploads = _uploads(database, max_bytes=64, formats=["txt", "epub"])
    await uploads.operator_upload("books", TEXT, _fields(), "review", NOW)
    cases: list[tuple[bytes, OperatorUpload, tuple[int, str]]] = [
        (TEXT, _fields(), (409, "intake_duplicate")),
        (b"x" * 65, _fields(b"x" * 65), (413, "intake_upload_too_large")),
        (b"", _fields(b""), (400, "invalid_request")),
        (b"More.", _fields(TEXT), (400, "invalid_request")),
        (b"%PDF-1.7", _fields(b"%PDF-1.7", "a.pdf"), (415, "intake_format_rejected")),
        (b"plain", _fields(b"plain", "a.epub"), (415, "intake_format_rejected")),
        (b"plain", _fields(b"plain", "no-extension"), (415, "intake_format_rejected")),
    ]
    for file, fields, expected in cases:
        assert await _status(uploads.operator_upload("books", file, fields, "review", NOW)) == (
            expected
        )
    missing = uploads.operator_upload("films", TEXT, _fields(), "review", NOW)
    assert await _status(missing) == (404, "intake_source_not_found")
    # Without a title the file name is the title.
    assert _fields(filename="My Notes.txt").final_title == "My Notes"
    assert _fields(filename=".txt").final_title == ".txt"


async def test_the_contributor_route_refuses_the_operator_key(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    uploads = _uploads(database)
    for signer in (Ed25519PrivateKey.generate(), operator_signing_key(X25519PrivateKey.generate())):
        forged = _envelope(key_id=OPERATOR_KEY_ID, signer=signer)
        assert await _status(uploads.receive("books", forged, NOW)) == (
            403,
            "contributor_key_rejected",
        )
    # No enrolment can take the ID of the operator.
    body = {"key_id": OPERATOR_KEY_ID, "public_key": "A" * 43 + "=", "sources": ["books"]}
    assert await _status(uploads.contributors.enroll(body, "review", NOW)) == (
        400,
        "invalid_request",
    )
    # Each replica derives the same signing key from the intake key.
    one, two = operator_signing_key(INTAKE_KEY), operator_signing_key(INTAKE_KEY)
    assert one.public_key().public_bytes_raw() == two.public_key().public_bytes_raw()


async def test_the_admin_route_takes_the_file_as_the_body_and_the_fields_in_a_header(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    uploads = _uploads(database, max_bytes=64)
    digest = hashlib.sha256(TEXT).hexdigest()
    fields = {"filename": "chapter.txt", "sha256": digest, "title": "Chapter"}
    accepted = await _post(uploads, TEXT, fields)
    assert accepted.status_code == 202
    assert accepted.headers["cache-control"] == "no-store"
    assert json.loads(bytes(accepted.body))["status"] == "received"
    bad: list[tuple[bytes, dict[str, Any] | None, AdminActor, tuple[int, str]]] = [
        (TEXT, fields, ACTOR, (409, "intake_duplicate")),
        (TEXT, None, ACTOR, (400, "invalid_request")),
        (TEXT, {"filename": "chapter.txt"}, ACTOR, (400, "invalid_request")),
        (TEXT, {**fields, "sha256": "0" * 64}, ACTOR, (400, "invalid_request")),
        (
            b"y" * 65,
            {**fields, "sha256": hashlib.sha256(b"y" * 65).hexdigest()},
            ACTOR,
            (413, "intake_upload_too_large"),
        ),
        # A hardware-key confirmation of another digest does not cover this file.
        (
            TEXT,
            fields,
            AdminActor(credential_ref="a" * 64, step_up=True, confirmed_sha256="1" * 64),
            (409, "intake_document_changed"),
        ),
    ]
    for file, header, actor, expected in bad:
        assert await _status(_post(uploads, file, header, actor)) == expected
    for raw in ("!!!", base64.urlsafe_b64encode(b"[1]").decode(), "A" * 20_000):
        call = intake_admin_response(
            request("POST", PATH, body=TEXT, headers={UPLOAD_HEADER: raw}),
            PATH,
            ACTOR,
            _pipeline(uploads),
            None,
            cast(Any, None),
            None,
            uploads,
        )
        assert await _status(call) == (400, "invalid_request")
    unknown = "/admin/intake/sources/films/uploads"
    assert await _status(_post(uploads, TEXT, fields, path=unknown)) == (
        404,
        "intake_source_not_found",
    )
    request_value = request("POST", PATH, body=TEXT, headers=_header(fields))
    pipeline_value = _pipeline(uploads)
    cast_value = cast(Any, None)
    with pytest.raises(HttpError) as error:
        await intake_admin_response(
            request_value,
            PATH,
            ACTOR,
            pipeline_value,
            None,
            cast_value,
        )
    assert error.value.code == "intake_source_not_found"
