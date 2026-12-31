"""The console's Intake list (#1026): review, approve, reject and remove documents.

In hardware-key mode, approve, reject and remove each need a fresh assertion
bound to the action, the document ID and the file digest. One assertion can also
confirm a set of documents. A change of the title, the author or the shelf needs only
the console session: it does not release or delete text. The pull sources (#1028) show
their sync status, and "sync now" makes a source due at once.
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import unquote

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from . import reference_scan
from .admin import AdminActor
from .db import Tx
from .errors import HttpError
from .intake_bulk import INTAKE_BULK_PATH, parse_intake_entries
from .intake_contributors import CONTRIBUTORS_PATH, contributors_response
from .intake_convert import ConversionError
from .intake_invites import INVITES_PATH, IntakeInvites
from .intake_operator import OPERATOR_UPLOAD_PATH, upload_fields, upload_header
from .intake_pages import drop_pages, read_page
from .intake_pipeline import (
    EXCERPT_CHARS,
    INTAKE_AUDIT_ID,
    MAX_EXCERPTS,
    PREVIEW_CHARS,
    IntakePipeline,
)
from .intake_scheduler import PullScheduler
from .intake_text import drop_translation, utc_now
from .intake_uploads import IntakeUploads, too_large
from .rate_limit import ADVISORY_LOCK_SQL
from .repository import insert_event
from .scan_executor import scan_reference_fields
from .unicode_security import remove_hidden_characters

# The router's bounded body reader, which also returns a body the step-up gate already read.
JsonBody = Callable[[Request], Awaitable[Any]]
PREFIX = "/admin/intake/"
ACTIONS = ("approve", "reject", "remove")
ACTION_PATH = re.compile(r"/admin/intake/documents/([^/]+)/(approve|reject|remove)")
_DOCUMENT_PATH = re.compile(r"/admin/intake/documents/([^/]+)")
_EDIT_PATH = re.compile(r"/admin/intake/documents/([^/]+)/edit")
_PAGE_PATH = re.compile(r"/admin/intake/documents/([^/]+)/pages/([1-9]\d{0,5})", re.ASCII)
_SYNC_PATH = re.compile(r"/admin/intake/sources/([^/]+)/sync")
_STATUSES = frozenset(
    {
        "received",
        "converting",
        "pending_review",
        "approved",
        "publishing",
        "published",
        "stopping",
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
    # Each state: a removal stops a conversion or a publication that runs.
    "remove": tuple(_STATUSES - {"removed"}),
}
# The states of a document that an operator already removed: the list leaves them out.
_LEAVING = ("stopping", "removing", "removed")
# The states in which the title and the author can change. A worker holds the others.
_TITLED = ("pending_review", "approved", "published", "failed")
_SHELVED = (*_TITLED, "received", "converting", "publishing")
_MAX_TITLE_CHARS = 300
_MAX_AUTHOR_CHARS = 200
_LIST_LIMIT = 500
_OFFSET = re.compile(r"\d{1,7}", re.ASCII)
_OPERATIONS = "(SELECT COUNT(*) FROM intake_progress_operations o WHERE o.document_id=d.document_id"
_COLUMNS = (
    "d.document_id, d.source_id, d.contributor, d.file_sha256, d.format, d.title, d.size, "
    "d.edition_of, d.supersedes, d.status, d.received_at, d.updated_at, d.author, d.shelf, "
    "d.pages, r.review, p.total AS retain_total, p.retained_at, "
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


def _view(pipeline: IntakePipeline, row: dict[str, Any]) -> dict[str, Any]:
    review = json.loads(row.pop("review") or "{}")
    findings = review.get("findings", [])
    retain = _retain_view(row)
    source = pipeline.config.source(row["source_id"])
    return {
        **row,
        "bank": source.bank if source is not None else None,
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
    offset = request.query_params.get("offset", "0")
    if not _OFFSET.fullmatch(offset):
        raise HttpError(400, "invalid_request", "offset must be a number from 0 to 9999999")
    params: tuple[str, ...]
    if status:
        where, params = "WHERE d.status=?", (status,)
    else:
        where, params = "WHERE d.status NOT IN (?,?,?)", _LEAVING
    async with pipeline.db.transaction() as tx:
        rows = await tx.fetchall(
            f"SELECT {_COLUMNS} FROM intake_documents d "  # nosec B608  # noqa: S608
            f"{_JOINS} {where} "
            f"ORDER BY d.received_at DESC, d.document_id LIMIT {_LIST_LIMIT} OFFSET ?",
            (*params, int(offset)),
        )
        total = await tx.fetchone(
            f"SELECT COUNT(*) AS count FROM intake_documents d {where}",  # nosec B608  # noqa: S608
            params,
        )
        removing = await tx.fetchone("SELECT COUNT(*) AS count FROM intake_removals")
    return JSONResponse(
        {
            "items": [_view(pipeline, row) for row in rows],
            "total": int(total["count"]) if total else 0,
            "removing": int(removing["count"]) if removing else 0,
            "shelves": {
                source.id: list(await pipeline.shelves(source.id))
                for source in pipeline.config.sources
            },
        },
        headers={"Cache-Control": "no-store"},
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
    return _view(pipeline, row)


async def _detail(pipeline: IntakePipeline, document_id: str) -> Response:
    """The document with the start of its text and its contents list."""
    view = await _row(pipeline, document_id)
    document = await pipeline.document(document_id)
    preview: dict[str, Any] = {}
    if document is not None:
        try:
            summary = await pipeline.ensure_pages(document)
            if summary is not None:
                preview = {
                    "preview": summary["preview"],
                    "excerpts": summary["excerpts"],
                    "contents": summary["contents"],
                    "pages": summary["pages"],
                    **await _translated(pipeline, view),
                }
        except ConversionError as exc:
            preview = {"preview_error": str(exc)}
    return JSONResponse({**view, **preview}, headers={"Cache-Control": "no-store"})


async def _translated(pipeline: IntakePipeline, view: dict[str, Any]) -> dict[str, Any]:
    """The English text that the bank gets, for the reviewer."""
    english = await pipeline.translation(view["document_id"])
    if english is None:
        return {}
    noted = sorted(
        {
            finding["chunk"]
            for finding in view["findings"]
            if finding.get("translation") and finding.get("chunk") is not None
        }
    )
    return {
        "translation_preview": english[0][:PREVIEW_CHARS],
        "translation_excerpts": [
            {"chunk": index, "text": english[index][:EXCERPT_CHARS]}
            for index in noted[:MAX_EXCERPTS]
            if index < len(english)
        ],
    }


async def _page(pipeline: IntakePipeline, document_id: str, number: int) -> Response:
    """The text of one page. Only its part of the stored text is decrypted."""
    document = await pipeline.document(document_id)
    try:
        if document is None or await pipeline.ensure_pages(document) is None:
            raise HttpError(404, "intake_page_not_found", "the document has no stored pages")
        text = await read_page(pipeline.db, document_id, number, pipeline.private_key)
    except ConversionError as exc:
        raise HttpError(409, "intake_page_unreadable", str(exc)) from exc
    if text is None:
        raise HttpError(404, "intake_page_not_found", "the document has no page with this number")
    return JSONResponse({"page": number, "text": text}, headers={"Cache-Control": "no-store"})


def _short(body: dict[str, Any], name: str, limit: int) -> str | None:
    """One line of text from the operator. Empty text is None."""
    value = body[name]
    if value is not None and not isinstance(value, str):
        raise HttpError(400, "invalid_request", f"{name} must be a string or null")
    text = " ".join(remove_hidden_characters(value or "").split())
    if len(text) > limit:
        raise HttpError(400, "invalid_request", f"{name} has more than {limit} characters")
    return text or None


async def _edit_changes(
    pipeline: IntakePipeline, body: dict[str, Any], source_id: str
) -> dict[str, str | None]:
    """The new values that the body gives, after the checks."""
    changes: dict[str, str | None] = {}
    if "title" in body:
        changes["title"] = _short(body, "title", _MAX_TITLE_CHARS)
        if changes["title"] is None:
            raise HttpError(400, "invalid_request", "the title must not be empty")
    if "author" in body:
        changes["author"] = _short(body, "author", _MAX_AUTHOR_CHARS)
    if text := [value for value in changes.values() if value]:
        # The title goes to agents with the text, so it gets the same scan.
        held, _ = reference_scan.split(await scan_reference_fields(text))
        if held:
            raise HttpError(400, "intake_text_blocked", "the scan refused the title or the author")
    if "shelf" in body:
        shelf = body["shelf"]
        if shelf is not None and shelf not in await pipeline.shelves(source_id):
            raise HttpError(400, "invalid_request", "this source has no shelf with this name")
        changes["shelf"] = shelf
    return changes


async def _edit(
    pipeline: IntakePipeline, body: Any, document_id: str, actor: AdminActor
) -> Response:
    """Change the title, the author or the shelf. Fields that are absent stay the same."""
    if not isinstance(body, dict) or not {"title", "author", "shelf"} & set(body):
        raise HttpError(400, "invalid_request", "give a title, an author or a shelf")
    row = await _row(pipeline, document_id)
    changes = await _edit_changes(pipeline, body, row["source_id"])
    states = _SHELVED if set(changes) == {"shelf"} else _TITLED
    at = utc_now()
    columns = [f"{name}=?" for name in changes]
    if "shelf" in changes:
        # A conversion that runs keeps this choice.
        columns.append("shelf_set=1")
    async with pipeline.db.transaction() as tx:
        # `updated_at` stays: it holds the claim time of a worker.
        if not await tx.fetchone(
            f"UPDATE intake_documents SET {','.join(columns)} "  # nosec B608  # noqa: S608
            f"WHERE document_id=? AND status IN ({','.join('?' * len(states))}) "
            "RETURNING document_id",
            (*changes.values(), document_id, *states),
        ):
            raise HttpError(
                409, "intake_state_conflict", f"cannot change a {row['status']} document now"
            )
        details = {"document_id": document_id, "fields": sorted(changes)}
        await insert_event(tx, INTAKE_AUDIT_ID, "intake_edited", at, details, actor=actor.label)
    pipeline.wake()
    return JSONResponse({"document_id": document_id, **changes})


async def _bulk(pipeline: IntakePipeline, body: Any, action: str, actor: AdminActor) -> Response:
    """Apply one action to each document of the set. Each document has its own result."""
    entries = parse_intake_entries(body)
    for entry in entries:
        # Refuse the whole set before the first change when a file is not the file selected.
        if (await _row(pipeline, entry.document_id))["file_sha256"] != entry.expected_sha256:
            raise HttpError(409, "intake_document_changed", "a document changed meanwhile")
    results: list[dict[str, Any]] = []
    for entry in entries:
        try:
            if action == "approve" and (await _row(pipeline, entry.document_id))["findings"]:
                raise HttpError(
                    409, "intake_review_needed", "open this document and read its findings first"
                )
            status = await _apply(
                pipeline,
                {"expected_sha256": entry.expected_sha256},
                entry.document_id,
                action,
                actor,
            )
        except HttpError as error:
            results.append(
                {
                    "document_id": entry.document_id,
                    "ok": False,
                    "error": error.code,
                    "message": error.message,
                }
            )
        else:
            results.append({"document_id": entry.document_id, "ok": True, "status": status})
    succeeded = sum(1 for result in results if result["ok"])
    return JSONResponse(
        {
            "action": action,
            "total": len(results),
            "succeeded": succeeded,
            "failed": len(results) - succeeded,
            "results": results,
        }
    )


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
    if status is None or status in (*_LEAVING, "rejected"):
        raise HttpError(409, "intake_match_not_found", "the matched document is not there")
    taken = await tx.fetchone(
        # Also a later version that waits for review: its approval does not look for a
        # document that replaced the match in the meantime.
        "SELECT document_id FROM intake_documents WHERE supersedes=? AND document_id<>? "
        "AND status NOT IN ('removed','removing','stopping','rejected','failed')",
        (replaces, document_id),
    )
    if status == "superseded" or taken is not None:
        # A different document replaced the match after this review, or it can.
        raise HttpError(409, "intake_state_conflict", "the match already has a later version")


async def _remove(
    pipeline: IntakePipeline, row: dict[str, Any], document_id: str, actor: AdminActor
) -> str:
    if await pipeline.bank_of(document_id, row["source_id"]) is None and await pipeline.retained(
        document_id
    ):
        raise HttpError(
            409, "intake_source_removed", "the router does not know the bank of the document"
        )
    if not await pipeline.request_removal(row, actor.label):
        raise HttpError(409, "intake_state_conflict", "the document changed meanwhile")
    pipeline.wake()
    return "removing"


async def _apply(
    pipeline: IntakePipeline, body: Any, document_id: str, action: str, actor: AdminActor
) -> str:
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
    if action == "remove":
        return await _remove(pipeline, row, document_id, actor)
    status = {"approve": "approved", "reject": "rejected"}[action]
    at = utc_now()
    async with pipeline.db.transaction() as tx:
        if replaces is not None:
            await _check_replacement(tx, document_id, replaces)
        if not await tx.fetchone(
            # A replacement makes the matched document the earlier version of this one (#1182).
            "UPDATE intake_documents SET status=?, updated_at=?, supersedes=COALESCE(?, supersedes) "
            "WHERE document_id=? AND status=? RETURNING document_id",
            (status, at, replaces, document_id, row["status"]),
        ):
            raise HttpError(409, "intake_state_conflict", "the document changed meanwhile")
        if action == "reject":
            await tx.execute("DELETE FROM intake_envelopes WHERE document_id=?", (document_id,))
            await drop_translation(tx, document_id)
            await drop_pages(tx, document_id)
        details = {"document_id": document_id, "from": row["status"], "to": status}
        if replaces is not None:
            details["replaces"] = replaces
        await insert_event(tx, INTAKE_AUDIT_ID, f"intake_{status}", at, details, actor=actor.label)
    pipeline.wake()
    return status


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


async def _read_response(
    request: Request, pathname: str, pipeline: IntakePipeline, scheduler: PullScheduler | None
) -> Response | None:
    """The GET routes for the sources and the documents."""
    if pathname == "/admin/intake/sources":
        items = [] if scheduler is None else await scheduler.status()
        return JSONResponse({"items": items}, headers={"Cache-Control": "no-store"})
    if pathname == "/admin/intake/documents":
        return await _documents(pipeline, request)
    if match := _PAGE_PATH.fullmatch(pathname):
        return await _page(pipeline, _document_id(match.group(1)), int(match.group(2)))
    if match := _DOCUMENT_PATH.fullmatch(pathname):
        return await _detail(pipeline, _document_id(match.group(1)))
    return None


async def _change_response(
    request: Request,
    pathname: str,
    actor: AdminActor,
    pipeline: IntakePipeline,
    scheduler: PullScheduler | None,
    json_body: JsonBody,
) -> Response | None:
    """The POST routes for the sources and the documents."""
    if match := _SYNC_PATH.fullmatch(pathname):
        return await _sync(scheduler, _document_id(match.group(1)), actor)
    if match := ACTION_PATH.fullmatch(pathname):
        body = await json_body(request)
        document_id = _document_id(match.group(1))
        status = await _apply(pipeline, body, document_id, match.group(2), actor)
        return JSONResponse({"document_id": document_id, "status": status})
    if match := _EDIT_PATH.fullmatch(pathname):
        body = await json_body(request)
        return await _edit(pipeline, body, _document_id(match.group(1)), actor)
    if match := INTAKE_BULK_PATH.fullmatch(pathname):
        return await _bulk(pipeline, await json_body(request), match.group(1), actor)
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
    found = None
    if request.method == "GET":
        found = await _read_response(request, pathname, pipeline, scheduler)
    elif request.method == "POST":
        found = await _change_response(request, pathname, actor, pipeline, scheduler, json_body)
    if found is not None:
        return found
    raise HttpError(404, "admin_endpoint_not_found", "admin endpoint not found")
