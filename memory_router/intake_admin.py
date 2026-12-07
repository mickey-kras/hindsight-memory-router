"""The console's Intake list (#1026): review, approve, reject and remove documents.

In hardware-key mode, approve, reject and remove each need a fresh assertion
bound to the action, the document ID and the file digest.
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .admin import AdminActor
from .errors import HttpError
from .intake_convert import ConversionError
from .intake_pipeline import CLAIM_LEASE, INTAKE_AUDIT_ID, IntakePipeline, utc_now
from .repository import insert_event
from .timestamps import iso_format

# The router's bounded body reader, which also returns a body the step-up gate already read.
JsonBody = Callable[[Request], Awaitable[Any]]
PREFIX = "/admin/intake/"
ACTIONS = ("approve", "reject", "remove")
ACTION_PATH = re.compile(r"/admin/intake/documents/([^/]+)/(approve|reject|remove)")
_DOCUMENT_PATH = re.compile(r"/admin/intake/documents/([^/]+)")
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
_COLUMNS = (
    "d.document_id, d.source_id, d.contributor, d.file_sha256, d.format, d.title, d.size, "
    "d.edition_of, d.supersedes, d.status, d.received_at, d.updated_at, r.review"
)


def _document_id(segment: str) -> str:
    """The console percent-encodes the document ID in the path."""
    try:
        return unquote(segment, errors="strict")
    except UnicodeDecodeError as exc:
        raise HttpError(400, "invalid_path_encoding", "the document ID is not valid UTF-8") from exc


def _view(row: dict[str, Any]) -> dict[str, Any]:
    review = json.loads(row.pop("review") or "{}")
    findings = review.get("findings", [])
    return {
        **row,
        "chunks": review.get("chunks"),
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
            f"LEFT JOIN intake_reviews r ON r.document_id=d.document_id {where} "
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
            "LEFT JOIN intake_reviews r ON r.document_id=d.document_id WHERE d.document_id=?",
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
            marked = sorted({f["chunk"] for f in view["findings"] if f.get("chunk") is not None})
            preview = {
                "preview": text.chunks[0][:_PREVIEW_CHARS],
                "excerpts": [
                    {"chunk": index, "text": text.chunks[index][:_EXCERPT_CHARS]}
                    for index in marked[:_MAX_EXCERPTS]
                    if index < len(text.chunks)
                ],
            }
    return JSONResponse({**view, **preview}, headers={"Cache-Control": "no-store"})


async def _remove_from_bank(pipeline: IntakePipeline, row: dict[str, Any]) -> str:
    """Claim the document for removal, then delete what Hindsight holds of it.

    The claim keeps the worker from publishing the document while the bank delete runs.
    If the delete cannot run, the document goes back to its earlier state.
    """
    document_id = row["document_id"]
    expired = iso_format(datetime.now(UTC) - CLAIM_LEASE)
    async with pipeline.db.transaction() as tx:
        before = await tx.fetchone(
            "SELECT updated_at FROM intake_documents WHERE document_id=? AND status=?",
            (document_id, row["status"]),
        )
        if before is None:
            raise HttpError(409, "intake_state_conflict", "the document changed meanwhile")
        if row["status"] == "removing" and before["updated_at"] >= expired:
            raise HttpError(409, "intake_state_conflict", "another removal is in progress")
        await tx.execute(
            "UPDATE intake_documents SET status='removing', updated_at=? "
            "WHERE document_id=? AND status=?",
            (utc_now(), document_id, row["status"]),
        )
    try:
        # A failed publish can leave accepted batches in the bank, so remove checks them too.
        if row["status"] in ("published", "removing") or await pipeline.retained(document_id):
            source = next(s for s in pipeline.config.sources if s.id == row["source_id"])
            # A queued retain would write the document again after the delete.
            if await pipeline.retains_pending(source.bank, document_id):
                raise HttpError(
                    409,
                    "intake_retain_in_progress",
                    "Hindsight has not finished the retain. Try again later.",
                )
            await pipeline.remove_from_bank(source.bank, document_id)
    except BaseException:
        async with pipeline.db.transaction() as tx:
            await tx.execute(
                "UPDATE intake_documents SET status=?, updated_at=? "
                "WHERE document_id=? AND status='removing'",
                (row["status"], before["updated_at"], document_id),
            )
        raise
    return "removing"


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
    claimed = row["status"]
    if action == "remove":
        claimed = await _remove_from_bank(pipeline, row)
    status = {"approve": "approved", "reject": "rejected", "remove": "removed"}[action]
    at = utc_now()
    async with pipeline.db.transaction() as tx:
        if not await tx.fetchone(
            "UPDATE intake_documents SET status=?, updated_at=? "
            "WHERE document_id=? AND status=? RETURNING document_id",
            (status, at, document_id, claimed),
        ):
            raise HttpError(409, "intake_state_conflict", "the document changed meanwhile")
        if action != "approve":
            await tx.execute("DELETE FROM intake_envelopes WHERE document_id=?", (document_id,))
        if action == "remove":
            await tx.execute("DELETE FROM intake_operations WHERE document_id=?", (document_id,))
        details = {"document_id": document_id, "from": row["status"], "to": status}
        await insert_event(tx, INTAKE_AUDIT_ID, f"intake_{status}", at, details, actor=actor.label)
    pipeline.wake()
    return JSONResponse({"document_id": document_id, "status": status})


async def intake_admin_response(
    request: Request,
    pathname: str,
    method: str,
    actor: AdminActor,
    pipeline: IntakePipeline | None,
    json_body: JsonBody,
) -> Response | None:
    if not pathname.startswith(PREFIX):
        return None
    if pipeline is None:
        raise HttpError(404, "admin_endpoint_not_found", "knowledge intake is not configured")
    if method == "GET" and pathname == "/admin/intake/documents":
        return await _documents(pipeline, request)
    if method == "GET" and (match := _DOCUMENT_PATH.fullmatch(pathname)):
        return await _detail(pipeline, _document_id(match.group(1)))
    if method == "POST" and (match := ACTION_PATH.fullmatch(pathname)):
        body = await json_body(request)
        document_id = _document_id(match.group(1))
        return await _act(pipeline, body, document_id, match.group(2), actor)
    raise HttpError(404, "admin_endpoint_not_found", "admin endpoint not found")
