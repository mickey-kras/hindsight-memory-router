"""The console's Intake list (#1026): review, approve, reject and remove documents.

In hardware-key mode, approve, reject and remove each need a fresh assertion
bound to the action, the document ID and the file digest. The pull sources
(#1028) show their sync status, and "sync now" makes a source due at once.
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import unquote

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .admin import AdminActor
from .db import Tx
from .errors import HttpError
from .intake_contributors import CONTRIBUTORS_PATH, contributors_response
from .intake_convert import ConversionError
from .intake_invites import INVITES_PATH, IntakeInvites
from .intake_operator import OPERATOR_UPLOAD_PATH, upload_fields, upload_header
from .intake_pipeline import (
    INTAKE_AUDIT_ID,
    IntakePipeline,
    RemovalConflict,
    RetainInProgress,
    drop_progress,
)
from .intake_scheduler import PullScheduler
from .intake_text import drop_translation, utc_now
from .intake_uploads import IntakeUploads, too_large
from .rate_limit import ADVISORY_LOCK_SQL
from .repository import insert_event

# The router's bounded body reader, which also returns a body the step-up gate already read.
JsonBody = Callable[[Request], Awaitable[Any]]
PREFIX = "/admin/intake/"
ACTIONS = ("approve", "reject", "remove")
ACTION_PATH = re.compile(r"/admin/intake/documents/([^/]+)/(approve|reject|remove)")
_DOCUMENT_PATH = re.compile(r"/admin/intake/documents/([^/]+)")
_SYNC_PATH = re.compile(r"/admin/intake/sources/([^/]+)/sync")
_STATUSES = frozenset(
    {
        "received",
        "converting",
        "pending_review",
        "approved",
        "publishing",
        "published",
        "failed",
        "rejected",
        "removed",
        "removing",
        "superseded",
    }
)
# The states each action may start from.
_FROM = {
    "approve": ("pending_review",),
    "reject": ("pending_review", "failed", "received"),
    "remove": (
        "pending_review",
        "failed",
        "received",
        "approved",
        "published",
        "rejected",
        # Only a claim older than the lease: the removal that held it stopped.
        "removing",
    ),
}
_PREVIEW_CHARS = 2_000
_EXCERPT_CHARS = 1_000
_MAX_EXCERPTS = 5
_LIST_LIMIT = 200
_OPERATIONS = "(SELECT COUNT(*) FROM intake_progress_operations o WHERE o.document_id=d.document_id"
_COLUMNS = (
    "d.document_id, d.source_id, d.contributor, d.file_sha256, d.format, d.title, d.size, "
    "d.edition_of, d.supersedes, d.status, d.received_at, d.updated_at, r.review, "
    "p.total AS retain_total, p.retained_at, "
    f"{_OPERATIONS}) AS retain_sent, "
    f"{_OPERATIONS} AND o.state<>'pending') AS retain_completed, "
    f"{_OPERATIONS} AND o.state='failed') AS retain_failed"
)
_JOINS = (
    "LEFT JOIN intake_reviews r ON r.document_id=d.document_id "
    "LEFT JOIN intake_progress p ON p.document_id=d.document_id"
)


def _document_id(segment: str) -> str:
    """The console percent-encodes the document ID in the path."""
    try:
        return unquote(segment, errors="strict")
    except UnicodeDecodeError as exc:
        raise HttpError(400, "invalid_path_encoding", "the document ID is not valid UTF-8") from exc


def _retain_view(row: dict[str, Any]) -> dict[str, Any] | None:
    """How far Hindsight is with the retain operations of a document (#1178).

    `published` means that Hindsight accepted each batch. `done` means that it finished them.
    """
    total, retained_at = row.pop("retain_total"), row.pop("retained_at")
    sent, completed = row.pop("retain_sent"), row.pop("retain_completed")
    failed = row.pop("retain_failed")
    if total is None or row["status"] not in ("publishing", "published"):
        return None
    return {
        "total": int(total),
        # The batches that Hindsight accepted.
        "sent": int(sent),
        # Finished operations, also the failed ones.
        "completed": int(completed),
        "failed": int(failed),
        "done": retained_at is not None,
        "retained_at": retained_at,
    }


def _view(row: dict[str, Any]) -> dict[str, Any]:
    review = json.loads(row.pop("review") or "{}")
    findings = review.get("findings", [])
    retain = _retain_view(row)
    return {
        **row,
        "retain": retain,
        "chunks": review.get("chunks"),
        "language": review.get("language"),
        "translation_chunks": review.get("translation_chunks"),
        "translation_language": review.get("translation_language"),
        "hidden_characters_removed": review.get("hidden_characters_removed", 0),
        "error": review.get("error"),
        "findings": findings,
        "blocking": any(finding.get("blocking") for finding in findings),
    }


async def _documents(pipeline: IntakePipeline, request: Request) -> Response:
    status = request.query_params.get("status")
    if status is not None and status not in _STATUSES:
        raise HttpError(400, "invalid_request", "status is not an intake status")
    where, params = ("WHERE d.status=?", (status,)) if status else ("", ())
    async with pipeline.db.transaction() as tx:
        rows = await tx.fetchall(
            f"SELECT {_COLUMNS} FROM intake_documents d "  # nosec B608  # noqa: S608
            f"{_JOINS} {where} "
            f"ORDER BY d.received_at DESC, d.document_id LIMIT {_LIST_LIMIT}",
            params,
        )
    items = [_view(row) for row in rows]
    return JSONResponse(
        {"items": items, "total": len(items)}, headers={"Cache-Control": "no-store"}
    )


async def _row(pipeline: IntakePipeline, document_id: str) -> dict[str, Any]:
    async with pipeline.db.transaction() as tx:
        row = await tx.fetchone(
            f"SELECT {_COLUMNS} FROM intake_documents d "  # nosec B608  # noqa: S608
            f"{_JOINS} WHERE d.document_id=?",
            (document_id,),
        )
    if row is None:
        raise HttpError(404, "intake_document_not_found", "intake document not found")
    return _view(row)


async def _detail(pipeline: IntakePipeline, document_id: str) -> Response:
    """The document with a text preview, converted again from the stored envelope."""
    view = await _row(pipeline, document_id)
    document = await pipeline.document(document_id)
    preview: dict[str, Any] = {}
    if document is not None and view["status"] not in {"rejected", "removed", "superseded"}:
        try:
            text = await pipeline.text(document)
        except ConversionError as exc:
            preview = {"preview_error": str(exc)}
        else:
            marked = sorted(
                {
                    f["chunk"]
                    for f in view["findings"]
                    if f.get("chunk") is not None and not f.get("translation")
                }
            )
            preview = {
                "preview": text.chunks[0][:_PREVIEW_CHARS],
                "excerpts": [
                    {"chunk": index, "text": text.chunks[index][:_EXCERPT_CHARS]}
                    for index in marked[:_MAX_EXCERPTS]
                    if index < len(text.chunks)
                ],
            }
            english = await pipeline.translation(document_id)
            if english is not None:
                # The reviewer sees the English text that the bank gets.
                noted = sorted(
                    {
                        f["chunk"]
                        for f in view["findings"]
                        if f.get("translation") and f.get("chunk") is not None
                    }
                )
                preview["translation_preview"] = english[0][:_PREVIEW_CHARS]
                preview["translation_excerpts"] = [
                    {"chunk": index, "text": english[index][:_EXCERPT_CHARS]}
                    for index in noted[:_MAX_EXCERPTS]
                    if index < len(english)
                ]
    return JSONResponse({**view, **preview}, headers={"Cache-Control": "no-store"})


def _replaced(body: dict[str, Any], row: dict[str, Any], action: str) -> str | None:
    """The matched document that an approval replaces, or None for a separate document.

    Only a match of the review can be replaced, and only by this explicit action. Thus an
    upload alone never replaces a document of another contributor. In hardware-key mode the
    assertion binds `replaces`, because the gate reads it from the same body.
    """
    replaces = body.get("replaces")
    if replaces is None:
        return None
    if action != "approve" or not isinstance(replaces, str):
        raise HttpError(400, "invalid_request", "replaces is valid only with approve")
    matched = {
        finding["match"]["document_id"]
        for finding in row["findings"]
        if isinstance(finding.get("match"), dict)
    }
    if replaces not in matched:
        raise HttpError(409, "intake_match_not_found", "the review has no match with this ID")
    if row["supersedes"] is not None:
        raise HttpError(
            409, "intake_state_conflict", "the document already replaces an earlier version"
        )
    return replaces


async def _check_replacement(tx: Tx, document_id: str, replaces: str) -> None:
    """The state checks of a replacement, in the transaction of the approval.

    One lock serializes these checks and the update for all replicas. Thus two approvals
    at the same time cannot each make the other document their earlier version.
    """
    if tx.dialect == "postgres":
        await tx.execute(ADVISORY_LOCK_SQL, ("intake-replace",))
    seen = {document_id}
    current: str | None = replaces
    status: str | None = None
    while current is not None:
        if current in seen:
            # The match is already a later version of this document: no chain goes in a circle.
            raise HttpError(
                409, "intake_state_conflict", "the match already replaces this document"
            )
        seen.add(current)
        row = await tx.fetchone(
            "SELECT status, supersedes FROM intake_documents WHERE document_id=?", (current,)
        )
        if row is None:
            break
        status = status or str(row["status"])
        current = row["supersedes"]
    if status is None or status in ("removed", "removing", "rejected"):
        raise HttpError(409, "intake_match_not_found", "the matched document is not there")
    taken = await tx.fetchone(
        # Also a later version that waits for review: its approval does not look for a
        # document that replaced the match in the meantime.
        "SELECT document_id FROM intake_documents WHERE supersedes=? AND document_id<>? "
        "AND status NOT IN ('removed','rejected','failed')",
        (replaces, document_id),
    )
    if status == "superseded" or taken is not None:
        # A different document replaced the match after this review, or it can.
        raise HttpError(409, "intake_state_conflict", "the match already has a later version")


async def _remove_from_bank(pipeline: IntakePipeline, row: Any, document_id: str) -> None:
    source = pipeline.config.source(row["source_id"])
    if source is None:
        raise HttpError(
            409, "intake_source_removed", "the source of the document is not in the config"
        )
    try:
        await pipeline.remove(source.bank, document_id, row["status"])
    except RemovalConflict as exc:
        raise HttpError(409, "intake_state_conflict", str(exc)) from exc
    except RetainInProgress as exc:
        raise HttpError(
            409,
            "intake_retain_in_progress",
            "Hindsight has not finished the retain. Try again later.",
        ) from exc


async def _act(
    pipeline: IntakePipeline, body: Any, document_id: str, action: str, actor: AdminActor
) -> Response:
    if not isinstance(body, dict):
        raise HttpError(400, "invalid_request", f"{action} body must be an object")
    expected = body.get("expected_sha256")
    digest = actor.bound_sha256(expected if isinstance(expected, str) else None)
    row = await _row(pipeline, document_id)
    if digest is not None and digest != row["file_sha256"]:
        raise HttpError(409, "intake_document_changed", "the document changed before confirmation")
    if row["status"] not in _FROM[action]:
        raise HttpError(409, "intake_state_conflict", f"cannot {action} a {row['status']} document")
    replaces = _replaced(body, row, action)
    claimed = row["status"]
    if action == "remove":
        await _remove_from_bank(pipeline, row, document_id)
        claimed = "removing"
    status = {"approve": "approved", "reject": "rejected", "remove": "removed"}[action]
    at = utc_now()
    async with pipeline.db.transaction() as tx:
        if replaces is not None:
            await _check_replacement(tx, document_id, replaces)
        if not await tx.fetchone(
            # A replacement makes the matched document the earlier version of this one (#1182).
            "UPDATE intake_documents SET status=?, updated_at=?, supersedes=COALESCE(?, supersedes) "
            "WHERE document_id=? AND status=? RETURNING document_id",
            (status, at, replaces, document_id, claimed),
        ):
            raise HttpError(409, "intake_state_conflict", "the document changed meanwhile")
        if action != "approve":
            await tx.execute("DELETE FROM intake_envelopes WHERE document_id=?", (document_id,))
            await drop_translation(tx, document_id)
        if action == "remove":
            await tx.execute("DELETE FROM intake_operations WHERE document_id=?", (document_id,))
            await tx.execute("DELETE FROM intake_parts WHERE document_id=?", (document_id,))
            await drop_progress(tx, document_id)
        details = {"document_id": document_id, "from": row["status"], "to": status}
        if replaces is not None:
            details["replaces"] = replaces
        await insert_event(tx, INTAKE_AUDIT_ID, f"intake_{status}", at, details, actor=actor.label)
    pipeline.wake()
    return JSONResponse({"document_id": document_id, "status": status})


async def _sync(scheduler: PullScheduler | None, source_id: str, actor: AdminActor) -> Response:
    if scheduler is None or not await scheduler.sync_now(source_id):
        raise HttpError(404, "intake_source_not_found", "pull source not found")
    async with scheduler.db.transaction() as tx:
        details = {"source_id": source_id}
        await insert_event(
            tx, INTAKE_AUDIT_ID, "intake_sync_requested", utc_now(), details, actor=actor.label
        )
    return JSONResponse({"source_id": source_id, "status": "scheduled"}, status_code=202)


async def _operator_upload(
    request: Request, source_id: str, actor: AdminActor, uploads: IntakeUploads
) -> Response:
    """The body is the file. The router holds it in memory only until it seals it."""
    source = uploads.upload_source(source_id)
    fields = upload_fields(upload_header(request))
    if actor.confirmed_sha256 not in (None, fields.sha256):
        raise HttpError(409, "intake_document_changed", "the file is not the confirmed file")
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > source.max_bytes:
        raise too_large()
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > source.max_bytes:
            raise too_large()
    result = await uploads.operator_upload(source.id, bytes(body), fields, actor.label)
    return JSONResponse(result, status_code=202, headers={"Cache-Control": "no-store"})


async def _setup_response(
    request: Request,
    pathname: str,
    actor: AdminActor,
    json_body: JsonBody,
    invites: IntakeInvites | None,
    uploads: IntakeUploads | None,
) -> Response | None:
    """The routes for an operator upload and for the invites."""
    method = request.method
    if method == "POST" and (upload := OPERATOR_UPLOAD_PATH.fullmatch(pathname)) is not None:
        if uploads is None:
            raise HttpError(404, "intake_source_not_found", "no upload source with this id")
        return await _operator_upload(request, upload.group(1), actor, uploads)
    if pathname == INVITES_PATH and method == "POST" and invites is not None:
        created = await invites.create(await json_body(request), actor.label)
        return JSONResponse(created, status_code=201, headers={"Cache-Control": "no-store"})
    return None


async def _contributor_response(
    request: Request,
    pathname: str,
    actor: AdminActor,
    pipeline: IntakePipeline,
    json_body: JsonBody,
) -> Response | None:
    """The routes for the contributors."""
    if not pathname.startswith(CONTRIBUTORS_PATH):
        return None
    body = await json_body(request) if request.method == "POST" else None
    response = await contributors_response(request, pathname, actor, pipeline.contributors, body)
    if response is None:
        raise HttpError(404, "admin_endpoint_not_found", "admin endpoint not found")
    return response


async def _document_response(
    request: Request,
    pathname: str,
    actor: AdminActor,
    pipeline: IntakePipeline,
    scheduler: PullScheduler | None,
    json_body: JsonBody,
) -> Response | None:
    """The routes for the sources and the documents."""
    method = request.method
    if method == "GET" and pathname == "/admin/intake/sources":
        items = [] if scheduler is None else await scheduler.status()
        return JSONResponse({"items": items}, headers={"Cache-Control": "no-store"})
    if method == "POST" and (match := _SYNC_PATH.fullmatch(pathname)):
        return await _sync(scheduler, _document_id(match.group(1)), actor)
    if method == "GET" and pathname == "/admin/intake/documents":
        return await _documents(pipeline, request)
    if method == "GET" and (match := _DOCUMENT_PATH.fullmatch(pathname)):
        return await _detail(pipeline, _document_id(match.group(1)))
    if method == "POST" and (match := ACTION_PATH.fullmatch(pathname)):
        body = await json_body(request)
        document_id = _document_id(match.group(1))
        return await _act(pipeline, body, document_id, match.group(2), actor)
    return None


async def intake_admin_response(
    request: Request,
    pathname: str,
    actor: AdminActor,
    pipeline: IntakePipeline | None,
    scheduler: PullScheduler | None,
    json_body: JsonBody,
    invites: IntakeInvites | None = None,
    uploads: IntakeUploads | None = None,
) -> Response | None:
    if not pathname.startswith(PREFIX):
        return None
    if pipeline is None:
        raise HttpError(404, "admin_endpoint_not_found", "knowledge intake is not configured")
    setup = await _setup_response(request, pathname, actor, json_body, invites, uploads)
    if setup is not None:
        return setup
    people = await _contributor_response(request, pathname, actor, pipeline, json_body)
    if people is not None:
        return people
    found = await _document_response(request, pathname, actor, pipeline, scheduler, json_body)
    if found is not None:
        return found
    raise HttpError(404, "admin_endpoint_not_found", "admin endpoint not found")
