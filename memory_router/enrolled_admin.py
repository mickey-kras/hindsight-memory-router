"""HTTP routes of the enrolled principals (#1246).

`/admin/principals` is for the central admin: list, create, give a new code, suspend,
resume and revoke. `/auth/enrol` is for the agent host: it gives the token for a code.
In hardware-key mode each admin change needs a fresh assertion bound to the action, to
the principal ID and, for a create, to the role.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .admin import AdminActor, log_admin_action
from .db import Database
from .enrolled_principals import EnrolledPrincipals as EnrolledPrincipals
from .enrolled_principals import IssuedCode
from .errors import HttpError
from .principals import PrincipalResolver

PREFIX = "/admin/principals"
ENROL_PATH = "/auth/enrol"
ACTION_PATH = re.compile(r"/admin/principals/([A-Za-z0-9._:-]{1,128})/(code|suspend|resume|revoke)")
CREATE_ACTION = "principal_create"
STEP_UP_ACTIONS = frozenset(
    {CREATE_ACTION, *(f"principal_{action}" for action in ("code", "suspend", "resume", "revoke"))}
)
# The largest body of an enrolment: one code.
_ENROL_BODY_BYTES = 1024
_NO_STORE = {"Cache-Control": "no-store"}

type JsonBody = Callable[..., Awaitable[Any]]


def is_admin_path(pathname: str) -> bool:
    return pathname == PREFIX or pathname.startswith(PREFIX + "/")


async def start(db: Database, resolver: PrincipalResolver | None) -> EnrolledPrincipals | None:
    """The enrolled principals of a router in principal mode. None without that mode."""
    if resolver is None:
        return None
    principals = EnrolledPrincipals(db, resolver)
    await principals.initialize()
    return principals


def stop(resolver: PrincipalResolver | None) -> None:
    """Take the database from the resolver: the configuration stays after a stop."""
    if resolver is not None:
        resolver.enrolled_authenticate = None
        resolver.enrolled_current = None
        resolver.person_grants = None
        resolver.enrolled = None


def _text(body: Any, name: str) -> str:
    value = body.get(name) if isinstance(body, dict) else None
    if not isinstance(value, str) or not value:
        raise HttpError(400, "invalid_request", f"{name} must be a non-empty string")
    return value


def step_up_detail(action: str, body: dict[str, Any]) -> dict[str, str]:
    """What an assertion binds: the principal and, for a create, its role."""
    detail = {"principal_id": _text(body, "principal_id")}
    if action == CREATE_ACTION:
        detail["role"] = _text(body, "role")
    return detail


def step_up_request(pathname: str) -> tuple[str, dict[str, str]] | None:
    """The action of an admin POST, and the fields that its path gives to the binding."""
    if pathname == PREFIX:
        return CREATE_ACTION, {}
    match = ACTION_PATH.fullmatch(pathname)
    if match is None:
        return None
    return f"principal_{match.group(2)}", {"principal_id": match.group(1)}


def _code(principal_id: str, issued: IssuedCode) -> JSONResponse:
    # The code is in this one answer and in no log: the router keeps only its digest.
    return JSONResponse(
        {
            "principal_id": principal_id,
            "enrolment_code": issued.code,
            "expires_at_ms": issued.expires_at_ms,
        },
        headers=_NO_STORE,
    )


async def principals_admin(
    request: Request,
    pathname: str,
    actor: AdminActor,
    principals: EnrolledPrincipals | None,
    json_body: JsonBody,
) -> Response | None:
    if not is_admin_path(pathname):
        return None
    if principals is None:
        raise HttpError(404, "admin_endpoint_not_found", "principal mode is off")
    method = request.method
    if method == "GET" and pathname == PREFIX:
        return JSONResponse(
            {
                "items": await principals.principals(),
                "roles": sorted(principals.resolver.registry.roles),
            },
            headers=_NO_STORE,
        )
    if method == "POST" and pathname == PREFIX:
        body = await json_body(request)
        principal_id, role = _text(body, "principal_id"), _text(body, "role")
        issued = await principals.create(principal_id, role, actor.label)
        log_admin_action(CREATE_ACTION, actor, target_principal=principal_id)
        return _code(principal_id, issued)
    if method == "POST" and (match := ACTION_PATH.fullmatch(pathname)):
        principal_id, action = match.group(1), match.group(2)
        if action == "code":
            issued = await principals.new_code(principal_id, actor.label)
            log_admin_action("principal_code", actor, target_principal=principal_id)
            return _code(principal_id, issued)
        state = await principals.set_state(principal_id, action, actor.label)
        log_admin_action(f"principal_{action}", actor, target_principal=principal_id)
        return JSONResponse({"principal_id": principal_id, "state": state}, headers=_NO_STORE)
    raise HttpError(404, "admin_endpoint_not_found", "admin endpoint not found")


async def enrol_response(
    request: Request,
    principals: EnrolledPrincipals | None,
    json_body: JsonBody,
    on_failure: Callable[[str], Awaitable[None]],
) -> Response:
    """Give a token for an enrolment code. The code is the only credential of the request."""
    if principals is None or request.method != "POST":
        raise HttpError(404, "not_found", "not found")
    body = await json_body(request, max_bytes=_ENROL_BODY_BYTES)
    code = body.get("code") if isinstance(body, dict) else None
    try:
        issued = await principals.exchange(code if isinstance(code, str) else "")
    except HttpError:
        # A wrong code counts as a failed sign-in, so a search for codes meets the limit.
        await on_failure("router")
        raise
    return JSONResponse(
        {"principal_id": issued.principal_id, "key_id": issued.key_id, "token": issued.token},
        headers=_NO_STORE,
    )
