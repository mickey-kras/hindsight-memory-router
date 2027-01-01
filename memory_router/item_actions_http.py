"""Handlers of the review actions on one quarantine item.

The dispatcher in app.py authorizes the request and selects the action.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import Request, Response
from fastapi.responses import JSONResponse

from .admin import AdminActor, QuarantineAdminService
from .errors import HttpError

# Reads the JSON object of a request; the second argument names the action in an error.
type ReadBody = Callable[[Request, str], Awaitable[dict[str, Any]]]


async def _approve_item_response(
    request: Request,
    admin: QuarantineAdminService,
    item_id: str,
    actor: AdminActor,
    read_body: ReadBody,
) -> Response:
    body = await read_body(request, "approve")
    return JSONResponse(await admin.approve(item_id, body, actor))


async def _reevaluate_item_response(
    request: Request,
    admin: QuarantineAdminService,
    item_id: str,
    actor: AdminActor,
    read_body: ReadBody,
) -> Response:
    result = await admin.reevaluate(item_id, await read_body(request, "reevaluate"), actor)
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


async def _mask_preview_response(
    request: Request,
    admin: QuarantineAdminService,
    item_id: str,
    actor: AdminActor,
    read_body: ReadBody,
) -> Response:
    result = await admin.mask_preview(item_id, await read_body(request, "mask_preview"), actor)
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


async def _approve_masked_response(
    request: Request,
    admin: QuarantineAdminService,
    item_id: str,
    actor: AdminActor,
    read_body: ReadBody,
) -> Response:
    body = await read_body(request, "approve_masked")
    return JSONResponse(await admin.approve_masked(item_id, body, actor))


async def _optional_review_hash(request: Request, action: str, read_body: ReadBody) -> str | None:
    body = await read_body(request, action)
    if "expected_sha256" not in body:
        return None
    expected_sha256 = body["expected_sha256"]
    if not isinstance(expected_sha256, str) or not expected_sha256:
        raise HttpError(400, "invalid_request", "expected_sha256 must be a non-empty string")
    return expected_sha256


async def _reject_item_response(
    request: Request,
    admin: QuarantineAdminService,
    item_id: str,
    actor: AdminActor,
    read_body: ReadBody,
) -> Response:
    expected_sha256 = await _optional_review_hash(request, "reject", read_body)
    return JSONResponse(await admin.reject(item_id, actor, expected_sha256=expected_sha256))


async def _revoke_item_response(
    request: Request,
    admin: QuarantineAdminService,
    item_id: str,
    actor: AdminActor,
    read_body: ReadBody,
) -> Response:
    return JSONResponse(await admin.revoke(item_id, actor))


async def _postpone_item_response(
    request: Request,
    admin: QuarantineAdminService,
    item_id: str,
    actor: AdminActor,
    read_body: ReadBody,
) -> Response:
    expected_sha256 = await _optional_review_hash(request, "postpone", read_body)
    return JSONResponse(await admin.postpone(item_id, actor, expected_sha256=expected_sha256))


async def _reconcile_item_response(
    request: Request,
    admin: QuarantineAdminService,
    item_id: str,
    actor: AdminActor,
    read_body: ReadBody,
) -> Response:
    body = await read_body(request, "reconcile")
    return JSONResponse(await admin.reconcile(item_id, body, actor))


type ItemAction = Callable[
    [Request, QuarantineAdminService, str, AdminActor, ReadBody], Awaitable[Response]
]
ITEM_ACTIONS: dict[str, ItemAction] = {
    "revoke": _revoke_item_response,
    "approve": _approve_item_response,
    "approve_masked": _approve_masked_response,
    "mask_preview": _mask_preview_response,
    "reject": _reject_item_response,
    "postpone": _postpone_item_response,
    "reconcile": _reconcile_item_response,
    "reevaluate": _reevaluate_item_response,
}
