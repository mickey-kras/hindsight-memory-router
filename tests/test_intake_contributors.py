"""Contributor keys in the database (#1175): enrol, renew, revoke, and the key lifetime."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.responses import Response

from memory_router.admin import AdminActor
from memory_router.config import RouterSettings
from memory_router.db import SqliteDatabase
from memory_router.errors import HttpError
from memory_router.hindsight import HindsightGateway
from memory_router.intake_admin import intake_admin_response
from memory_router.intake_contributors import ContributorDirectory
from memory_router.intake_convert import ConversionError
from memory_router.intake_pipeline import IntakePipeline
from memory_router.intake_uploads import INTAKE_AUDIT_ID, IntakeUploads
from memory_router.limits import HindsightLimitConfig
from memory_router.rate_limit import InMemoryRateLimiter
from tests.request_helpers import request
from tests.test_intake_uploads import (
    INTAKE_KEY,
    NOW,
    _config,
    _envelope,
    _public,
    _status,
    database,  # noqa: F401 - the fixture of the upload tests
)

CAROL = Ed25519PrivateKey.generate()
CAROL_RAW = CAROL.public_key().public_bytes_raw()
ACTOR = AdminActor(token_scope="review")  # noqa: S106 - a scope name, not a secret
PATH = "/admin/intake/contributors"


def _directory(db: SqliteDatabase, days: int = 90, **source: Any) -> ContributorDirectory:
    return ContributorDirectory(_config(**source), db, days)


def _uploads(directory: ContributorDirectory) -> IntakeUploads:
    return IntakeUploads(
        directory.config, directory.db, InMemoryRateLimiter(), INTAKE_KEY, directory
    )


def _pipeline(directory: ContributorDirectory) -> IntakePipeline:
    return IntakePipeline(
        directory.config,
        directory.db,
        INTAKE_KEY,
        cast(HindsightGateway, None),
        HindsightLimitConfig(),
        directory,
    )


def _enrolment(signer: Ed25519PrivateKey = CAROL, **fields: Any) -> dict[str, Any]:
    return {"key_id": "carol-1", "public_key": _public(signer), "sources": ["books"], **fields}


def _carol(**header: Any) -> bytes:
    return _envelope(key_id="carol-1", signer=CAROL, **header)


async def _events(db: SqliteDatabase) -> list[tuple[str, dict[str, Any]]]:
    async with db.transaction() as tx:
        rows = await tx.fetchall(
            "SELECT event_type, details FROM quarantine_events WHERE quarantine_id=? "
            "ORDER BY occurred_at, rowid",
            (INTAKE_AUDIT_ID,),
        )
    return [(row["event_type"], json.loads(row["details"])) for row in rows]


async def test_an_enrolled_key_uploads_without_a_restart_and_expires_after_the_lifetime(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    directory = _directory(database)
    uploads = _uploads(directory)
    assert await _status(uploads.receive("books", _carol(), NOW)) == (
        403,
        "contributor_key_rejected",
    )
    enrolled = await directory.enroll(_enrolment(display_name=" Carol "), "review", NOW)
    assert enrolled == {"key_id": "carol-1", "expires_at": "2027-03-01T00:00:00.000Z"}
    # Another replica reads the same database.
    replica = _uploads(_directory(database))
    assert (await replica.receive("books", _carol(), NOW))["status"] == "received"

    last = NOW + timedelta(days=90) - timedelta(seconds=1)
    assert (await replica.receive("books", _carol(file=b"Second."), last))["status"]
    expired = replica.receive("books", _carol(file=b"Third."), NOW + timedelta(days=90))
    assert await _status(expired) == (403, "contributor_key_expired")
    assert (await _events(database))[0] == (
        "intake_contributor_enrolled",
        {
            "key_id": "carol-1",
            "expires_at": "2027-03-01T00:00:00.000Z",
            "sources": ["books"],
            "actor": "review",
        },
    )


async def test_an_expired_key_gets_its_answer_only_with_a_valid_signature(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    directory = _directory(database)
    await directory.enroll(_enrolment(), "review", NOW)
    forged = _envelope(key_id="carol-1", signer=Ed25519PrivateKey.generate())
    late = NOW + timedelta(days=91)
    assert await _status(_uploads(directory).receive("books", forged, late)) == (
        403,
        "contributor_key_rejected",
    )


async def test_the_lifetime_comes_from_the_setting_or_the_source(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    assert RouterSettings.model_fields["memory_router_intake_key_days"].default == 90
    week = await _directory(database, days=7).enroll(_enrolment(), "review", NOW)
    assert week["expires_at"] == "2026-12-08T00:00:00.000Z"
    # The shortest lifetime of the sources of the key applies.
    both = _enrolment(Ed25519PrivateKey.generate(), key_id="dave-1", sources=["books", "docs"])
    short = await _directory(database, days=30, key_days=2).enroll(both, "review", NOW)
    assert short["expires_at"] == "2026-12-03T00:00:00.000Z"


async def test_renew_extends_the_same_key_and_revoke_stops_it_at_once(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    directory = _directory(database)
    uploads = _uploads(directory)
    await directory.enroll(_enrolment(), "review", NOW)
    later = NOW + timedelta(days=100)
    assert await _status(uploads.receive("books", _carol(), later)) == (
        403,
        "contributor_key_expired",
    )
    renewed = await directory.renew("carol-1", "review", later)
    assert renewed["expires_at"] == "2027-06-09T00:00:00.000Z"
    # The same key works again: a renewal does not change it.
    assert (await uploads.receive("books", _carol(), later))["status"] == "received"

    await directory.revoke("carol-1", "review", later)
    assert await _status(uploads.receive("books", _carol(file=b"More."), later)) == (
        403,
        "contributor_key_rejected",
    )
    # A revoked key does not come back, and neither its ID nor its key enrolls again.
    for call in (
        directory.renew("carol-1", "review", later),
        directory.revoke("carol-1", "review", later),
    ):
        assert await _status(call) == (404, "intake_contributor_not_found")
    # Base64 has more than one text for the same key bytes: the last character has spare bits.
    text = _public(CAROL)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    spare = next(
        c for c in alphabet if c != text[-2] and base64.b64decode(text[:-2] + c + "=") == CAROL_RAW
    )
    other_text = _enrolment(key_id="carol-3", public_key=text[:-2] + spare + "=")
    for body in (_enrolment(), _enrolment(key_id="carol-2"), other_text):
        assert await _status(directory.enroll(body, "review", later)) == (
            409,
            "intake_contributor_exists",
        )
    assert [event[0] for event in await _events(database)] == [
        "intake_contributor_enrolled",
        "intake_contributor_renewed",
        "intake_received",
        "intake_contributor_revoked",
    ]


async def test_a_revoked_key_stops_the_conversion_but_an_expired_key_does_not(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    directory = _directory(database, days=1)
    await directory.enroll(_enrolment(), "review", datetime(2020, 1, 1))
    key = await directory.find("carol-1")
    assert key is not None
    assert key.expired(NOW)
    await directory.renew("carol-1", "review", NOW)
    document_id = (await _uploads(directory).receive("books", _carol(), NOW))["document_id"]
    pipeline = _pipeline(directory)
    document = await pipeline.document(document_id)
    assert document is not None
    # The key expires, but it signed the document while it was valid.
    async with database.transaction() as tx:
        await tx.execute("UPDATE intake_contributors SET expires_at='2020-01-01T00:00:00.000Z'")
    file, header = await pipeline._uploaded(document, _carol())
    assert (file, header.format) == (b"A plain chapter.", "txt")
    await directory.revoke("carol-1", "review")
    carol_value = _carol()
    with pytest.raises(ConversionError, match="no longer enrolled"):
        await pipeline._uploaded(document, carol_value)


async def test_the_source_file_stays_a_read_only_seed(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    directory = _directory(database)
    assert (await _uploads(directory).receive("books", _envelope(), NOW))["status"] == "received"
    # A file key keeps its own expiry, also none, and the admin API does not change it.
    for call in (
        directory.renew("ann-1", "review", NOW),
        directory.revoke("ann-1", "review", NOW),
    ):
        assert await _status(call) == (404, "intake_contributor_not_found")
    ann = next(c.public_key for c in directory.config.contributors if c.key_id == "ann-1")
    for body in (_enrolment(key_id="ann-1"), _enrolment(public_key=ann)):
        assert await _status(directory.enroll(body, "review", NOW)) == (
            409,
            "intake_contributor_exists",
        )
    listed = {item["key_id"]: item for item in await directory.list(NOW)}
    assert listed["ann-1"] == {
        "key_id": "ann-1",
        "display_name": None,
        "sources": ["books"],
        "origin": "file",
        "state": "active",
        "created_at": None,
        "expires_at": None,
        "revoked_at": None,
        "last_upload_at": "2026-12-01T00:00:00.000Z",
        "uploads": 1,
    }
    assert listed["bob-1"]["state"] == "expired"


async def test_the_list_warns_about_a_key_that_expires_soon(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    directory = _directory(database)
    await directory.enroll(_enrolment(display_name="Carol"), "review", NOW)

    async def state(days: int) -> str:
        listed = await directory.list(NOW + timedelta(days=days))
        return str(next(item["state"] for item in listed if item["key_id"] == "carol-1"))

    assert [await state(days) for days in (0, 75, 76, 90)] == [
        "active",
        "active",
        "expiring",
        "expired",
    ]
    await directory.revoke("carol-1", "review", NOW)
    assert await state(0) == "revoked"


@pytest.mark.parametrize(
    "body",
    [
        [],
        _enrolment(key_id="bad id"),
        _enrolment(key_id="."),
        _enrolment(key_id=".."),
        _enrolment(public_key="AAAA"),
        _enrolment(sources=[]),
        _enrolment(sources=["films"]),
        _enrolment(display_name=""),
        _enrolment(display_name="x" * 101),
    ],
)
async def test_an_invalid_enrolment_names_the_field_only(
    database: SqliteDatabase,  # noqa: F811
    body: Any,
) -> None:
    directory_value = _directory(database)
    with pytest.raises(HttpError) as error:
        await directory_value.enroll(body, "review", NOW)
    assert (error.value.status, error.value.code) == (400, "invalid_request")
    assert "AAAA" not in error.value.message
    assert "bad id" not in error.value.message


async def _admin(
    directory: ContributorDirectory, method: str, path: str, body: Any = None
) -> Response:
    async def json_body(_request: Any) -> Any:
        return body

    response = await intake_admin_response(
        request(method, path, body=body), path, ACTOR, _pipeline(directory), None, json_body
    )
    assert response is not None
    return response


def _json(response: Response) -> Any:
    return json.loads(bytes(response.body))


async def test_the_admin_api_lists_enrolls_renews_and_revokes(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    directory = _directory(database)
    created = await _admin(directory, "POST", PATH, _enrolment())
    assert created.status_code == 201
    assert created.headers["cache-control"] == "no-store"
    listed = _json(await _admin(directory, "GET", PATH))["items"]
    assert [item["key_id"] for item in listed] == ["carol-1", "ann-1", "bob-1"]
    assert listed[0]["origin"] == "database"
    assert listed[0]["state"] == "active"
    assert "public_key" not in listed[0]
    renewed = _json(await _admin(directory, "POST", f"{PATH}/carol-1/renew", {}))
    assert renewed["key_id"] == "carol-1"
    revoked = _json(await _admin(directory, "POST", f"{PATH}/carol-1/revoke", {}))
    assert revoked["key_id"] == "carol-1"
    assert revoked["revoked_at"]
    for method, bad in (("POST", f"{PATH}/nobody/renew"), ("GET", f"{PATH}/carol-1/renew")):
        with pytest.raises(HttpError) as error:
            await _admin(directory, method, bad, {})
        assert error.value.status == 404
    assert [event[1].get("actor") for event in await _events(database)] == ["review"] * 3
