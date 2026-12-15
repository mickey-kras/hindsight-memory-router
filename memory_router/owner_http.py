"""The owner API (#1247): a person manages their own agents and banks.

The credential is the router session of the person. The ID of the owner comes from that
session, so a request cannot name a different person. With the owner functions off, or
for a principal that is not a person, each route returns 404.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .enrolled_principals import EnrolledPrincipals, IssuedCode
from .errors import HttpError
from .logging import log_event
from .observability import current_request_id
from .owners import Owners, owned_id
from .principals import HUMAN_SOURCE, SCOPE_BANK_ADMIN, PrincipalResolver, PrincipalSession

PREFIX = "/v1/owner"
AGENTS_PATH = "/v1/owner/agents"
BANKS_PATH = "/v1/owner/banks"
AGENT_ACTION_PATH = re.compile(
    r"/v1/owner/agents/([a-z0-9][a-z0-9._-]{0,47})/(code|suspend|resume|revoke)"
)
GRANTS_PATH = re.compile(r"/v1/owner/agents/([a-z0-9][a-z0-9._-]{0,47})/grants")
_NO_STORE = {"Cache-Control": "no-store"}
_LOG = logging.getLogger("memory_router.owner")

type JsonBody = Callable[..., Awaitable[Any]]
type Rate = Callable[[PrincipalSession, str, str], Awaitable[None]]
type Concurrency = Callable[
    [Request, PrincipalSession, str, Callable[[], Awaitable[Any]]], Awaitable[Any]
]


class Dependencies(Protocol):
    """What the owner routes use from the dependencies of the dispatcher."""

    @property
    def resolver(self) -> PrincipalResolver | None: ...
    @property
    def json_body(self) -> JsonBody: ...
    @property
    def principal_rate(self) -> Rate: ...
    @property
    def concurrency(self) -> Concurrency: ...


def _not_found() -> HttpError:
    return HttpError(404, "not_found", "not found")


def _json(body: dict[str, Any], status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers=_NO_STORE)


def _log(action: str, session: PrincipalSession, target: str) -> None:
    # `principal` is the agent or the bank. Its ID starts with the ID of the owner.
    log_event(
        _LOG,
        "info",
        "owner_action",
        request_id=current_request_id(),
        operation="configuration",
        action=action,
        principal=target,
        token_key_id=session.key_id,
        source="http",
        outcome="healthy",
    )


def _code(principal_id: str, issued: IssuedCode) -> JSONResponse:
    # The code is in this one answer and in no log: the router keeps only its digest.
    return _json(
        {
            "principal_id": principal_id,
            "enrolment_code": issued.code,
            "expires_at_ms": issued.expires_at_ms,
        }
    )


async def _agent_action(
    owners: Owners, session: PrincipalSession, name: str, action: str
) -> Response:
    owner = session.principal_id
    principal_id = owned_id(owner, name)
    if action == "code":
        issued = await owners.enrolled.new_code(principal_id, owner, owner)
        _log("principal_code", session, principal_id)
        return _code(principal_id, issued)
    state = await owners.enrolled.set_state(principal_id, action, owner, owner)
    _log(f"principal_{action}", session, principal_id)
    return _json({"principal_id": principal_id, "state": state})


async def _fields(
    request: Request, session: PrincipalSession, json_body: JsonBody
) -> dict[str, Any]:
    # The body limit of the person for this class of request, as on each other route.
    body = await json_body(request, max_bytes=session.limits["admin"].max_body_bytes)
    return body if isinstance(body, dict) else {}


async def _read(pathname: str, owners: Owners, owner: str) -> Response:
    if pathname == PREFIX:
        return _json(await owners.overview(owner))
    if pathname == AGENTS_PATH:
        return _json({"items": await owners.agents(owner)})
    raise _not_found()


async def _create_agent(
    owners: Owners, session: PrincipalSession, fields: dict[str, Any]
) -> Response:
    principal_id, issued = await owners.create_agent(
        session.principal_id, fields.get("name"), fields.get("grants")
    )
    _log("principal_create", session, principal_id)
    return _code(principal_id, issued)


async def _create_bank(
    owners: Owners, session: PrincipalSession, fields: dict[str, Any]
) -> Response:
    bank_id = await owners.create_bank(session.principal_id, fields.get("name"))
    _log("bank_create", session, bank_id)
    return _json({"bank": bank_id}, 201)


async def _set_grants(
    owners: Owners, session: PrincipalSession, name: str, fields: dict[str, Any]
) -> Response:
    owner = session.principal_id
    principal_id = owned_id(owner, name)
    grants = await owners.set_grants(owner, principal_id, fields.get("grants"))
    _log("principal_grants", session, principal_id)
    return _json({"principal_id": principal_id, "grants": grants})


async def _route(
    request: Request, pathname: str, owners: Owners, session: PrincipalSession, json_body: JsonBody
) -> Response:
    method = request.method
    if method == "GET":
        return await _read(pathname, owners, session.principal_id)
    if method == "POST" and pathname == AGENTS_PATH:
        return await _create_agent(owners, session, await _fields(request, session, json_body))
    if method == "POST" and pathname == BANKS_PATH:
        return await _create_bank(owners, session, await _fields(request, session, json_body))
    if method == "POST" and (match := AGENT_ACTION_PATH.fullmatch(pathname)):
        return await _agent_action(owners, session, match.group(1), match.group(2))
    if method == "PUT" and (match := GRANTS_PATH.fullmatch(pathname)):
        fields = await _fields(request, session, json_body)
        return await _set_grants(owners, session, match.group(1), fields)
    raise _not_found()


async def owner_response(
    request: Request,
    pathname: str,
    session: PrincipalSession | None,
    deps: Dependencies,
    route_class: str,
) -> Response | None:
    if pathname != PREFIX and not pathname.startswith(PREFIX + "/"):
        return None
    enrolled = deps.resolver.enrolled if deps.resolver is not None else None
    owners = Owners(enrolled) if isinstance(enrolled, EnrolledPrincipals) else None
    if (
        owners is None
        or session is None
        or session.source != HUMAN_SOURCE
        or not owners.enabled_for(session.principal_id)
    ):
        # An agent, or a deployment without owners, learns nothing about these routes.
        raise _not_found()
    await deps.principal_rate(session, SCOPE_BANK_ADMIN, route_class)

    async def operation() -> Response:
        return await _route(request, pathname, owners, session, deps.json_body)

    # The same concurrency limit of the person as on each other route of that class.
    response: Response = await deps.concurrency(request, session, SCOPE_BANK_ADMIN, operation)
    return response
