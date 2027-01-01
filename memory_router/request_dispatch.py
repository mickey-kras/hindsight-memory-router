from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from fastapi import Request, Response
from fastapi.responses import JSONResponse

from .blocked_exceptions import AUTHORIZATION_CONTEXT, authorization_context
from .canonical import clean_json_body
from .errors import HttpError
from .facade_routes import match_facade_route
from .hindsight import HindsightGateway
from .intake import Intake
from .intake_recall import recall_intake
from .models import WriterRule
from .openclaw import OpenClawFacade
from .owner_http import owner_response
from .owner_review import OwnerReview
from .policy import RouterPolicy
from .principal_gate import granted_bank, log_authorization_decision, require_grant
from .principals import (
    SCOPE_BANK_ADMIN,
    SCOPE_BANK_LIST,
    SCOPE_MEMORY_RECALL,
    SCOPE_MEMORY_RETAIN,
    PrincipalResolver,
    PrincipalSession,
    facade_scope,
    scope_limit_operation,
)
from .request_outcomes import RejectionResponse, request_outcome
from .validation import parse_recall_body, parse_reflect_body, parse_retain_body

EMPTY_BODY = object()
_PRINCIPAL_RESOLVER_COMPONENT = "principal resolver"
MEMORY_ROUTE = re.compile(r"/v1/default/banks/([^/]+)/memories(?:/(recall))?")
MAX_BANK_LIST_LIMIT = 500


class JsonBodyReader(Protocol):
    async def __call__(
        self,
        request: Request,
        *,
        empty_as_none: bool = False,
        max_bytes: int | None = None,
    ) -> Any: ...


class ConcurrencyRunner(Protocol):
    async def __call__(
        self,
        request: Request,
        session: PrincipalSession,
        scope: str,
        operation: Callable[[], Awaitable[Any]],
    ) -> Any: ...


PrincipalRate = Callable[[PrincipalSession, str, str], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class DispatchDependencies:
    policy: RouterPolicy
    resolver: PrincipalResolver | None
    hindsight: HindsightGateway | None
    json_body: JsonBodyReader
    principal_rate: PrincipalRate
    concurrency: ConcurrencyRunner
    decode_path_segment: Callable[[str], str]
    intake: Intake | None = None
    review: OwnerReview | None = None


class AuthenticatedRequestDispatcher:
    def __init__(self, dependencies: DispatchDependencies) -> None:
        self.deps = dependencies

    async def dispatch(
        self,
        request: Request,
        pathname: str,
        method: str,
        principal: PrincipalSession | None,
        route_class: str,
    ) -> Response:
        context = (
            authorization_context(principal, self.deps.resolver.registry)
            if principal is not None and self.deps.resolver is not None
            else None
        )
        token = AUTHORIZATION_CONTEXT.set(context)
        try:
            return await self._dispatch_authenticated(
                request, pathname, method, principal, route_class
            )
        finally:
            AUTHORIZATION_CONTEXT.reset(token)

    async def _dispatch_authenticated(
        self,
        request: Request,
        pathname: str,
        method: str,
        principal: PrincipalSession | None,
        route_class: str,
    ) -> Response:
        response = await owner_response(request, pathname, principal, self.deps, route_class)
        if response is not None:
            return response
        response = await self._dispatch_bank_list(request, pathname, method, principal, route_class)
        if response is not None:
            return response
        response = await self._dispatch_memory(request, pathname, method, principal, route_class)
        if response is not None:
            return response
        response = await self._dispatch_facade(request, pathname, method, principal, route_class)
        if response is not None:
            return response
        return await self._dispatch_denied(request, pathname, method, principal, route_class)

    async def _memory_body(self, request: Request, **options: Any) -> Any:
        """Read a body that enters the memory flow, with hidden characters removed.

        An admin body stays as it is: a review hashes the decrypted item.
        """
        value = await self.deps.json_body(request, **options)
        size = len(getattr(request.state, "memory_router_body", None) or b"")
        return value if value is EMPTY_BODY else await clean_json_body(value, size)

    async def _dispatch_bank_list(
        self,
        request: Request,
        pathname: str,
        method: str,
        principal: PrincipalSession | None,
        route_class: str,
    ) -> Response | None:
        if principal is not None and method == "GET" and pathname == "/v1/default/banks":
            resolver = _require(self.deps.resolver, _PRINCIPAL_RESOLVER_COMPONENT)
            banks = resolver.list_banks(principal)
            if len(banks) == 1:
                request_outcome(request.scope).bank = banks[0]
            await self.deps.principal_rate(principal, SCOPE_BANK_LIST, route_class)
            if not banks:
                log_authorization_decision(
                    route_class=route_class,
                    session=principal,
                    bank="-",
                    scope=SCOPE_BANK_LIST,
                    allowed=False,
                    latency_ms=0.0,
                )
                raise HttpError(403, "authorization_denied", "principal lacks the required grant")
            for bank in banks:
                log_authorization_decision(
                    route_class=route_class,
                    session=principal,
                    bank=bank,
                    scope=SCOPE_BANK_LIST,
                    allowed=True,
                    latency_ms=0.0,
                )
            q, limit, offset = _bank_list_query(request)
            hindsight = _require(self.deps.hindsight, "hindsight gateway")

            async def list_safe_banks() -> dict[str, Any]:
                payload = await hindsight.list_banks(banks, q=q, limit=limit, offset=offset)
                await OpenClawFacade(self.deps.policy).validate_safe_response(
                    "banks",
                    principal.principal_id,
                    principal.source,
                    payload,
                    banks[0] if len(banks) == 1 else None,
                    bank_ids=banks,
                    request_context={
                        "method": "GET",
                        "resource": "banks",
                        "operation": SCOPE_BANK_LIST,
                        "bank_ids": banks,
                        "query": q,
                        "limit": limit,
                        "offset": offset,
                    },
                )
                return payload

            payload = await self.deps.concurrency(
                request,
                principal,
                SCOPE_BANK_LIST,
                list_safe_banks,
            )
            return JSONResponse(payload)
        return None

    async def _dispatch_memory(
        self,
        request: Request,
        pathname: str,
        method: str,
        principal: PrincipalSession | None,
        route_class: str,
    ) -> Response | None:
        match = MEMORY_ROUTE.fullmatch(pathname)
        if method == "POST" and match:
            writer_id, action = self.deps.decode_path_segment(match.group(1)), match.group(2)
            if principal is None:
                return await self._dispatch_legacy_memory(request, writer_id, action)
            request_outcome(request.scope).bank = granted_bank(principal, writer_id)
            scope = SCOPE_MEMORY_RECALL if action == "recall" else SCOPE_MEMORY_RETAIN
            await self.deps.principal_rate(principal, scope, route_class)
            require_grant(
                resolver=_require(self.deps.resolver, _PRINCIPAL_RESOLVER_COMPONENT),
                session=principal,
                scope=scope,
                bank=writer_id,
                route_class=route_class,
            )
            body_limit = principal.limits[scope_limit_operation(scope)].max_body_bytes
            if action == "recall":
                body = parse_recall_body(await self._memory_body(request, max_bytes=body_limit))
                self.deps.policy.limits.assert_recall_bounds(body)
                payload = await self.deps.concurrency(
                    request,
                    principal,
                    scope,
                    lambda: (
                        recall_intake(
                            self.deps.policy,
                            principal.principal_id,
                            writer_id,
                            body,
                            principal.source,
                        )
                        if self.deps.intake and writer_id in self.deps.intake.banks
                        else self.deps.policy.recall_bank(
                            principal.principal_id, writer_id, body, source=principal.source
                        )
                    ),
                )
            else:
                body = parse_retain_body(await self._memory_body(request, max_bytes=body_limit))
                self.deps.policy.limits.assert_retain_bounds(body)
                payload = await self.deps.concurrency(
                    request,
                    principal,
                    scope,
                    lambda: self.deps.policy.retain_bank(
                        principal.principal_id, writer_id, body, source=principal.source
                    ),
                )
            return JSONResponse(payload)
        return None

    async def _dispatch_legacy_memory(
        self, request: Request, writer_id: str, action: str | None
    ) -> Response:
        writer = self._legacy_writer(writer_id)
        if writer is not None:
            if action != "recall":
                request_outcome(request.scope).bank = writer.write_bank
            elif len(writer.read_banks) == 1:
                request_outcome(request.scope).bank = writer.read_banks[0]
        if action == "recall":
            body = parse_recall_body(await self._memory_body(request))
            self.deps.policy.limits.assert_recall_bounds(body)
            return JSONResponse(await self.deps.policy.recall(writer_id, body))
        body = parse_retain_body(await self._memory_body(request))
        self.deps.policy.limits.assert_retain_bounds(body)
        return JSONResponse(await self.deps.policy.retain(writer_id, body))

    async def _dispatch_facade(
        self,
        request: Request,
        pathname: str,
        method: str,
        principal: PrincipalSession | None,
        route_class: str,
    ) -> Response | None:
        matched = self._match_facade(method, pathname)
        if matched is None:
            return None
        route, route_match = matched
        bank = route_match.group("bank")
        query = list(request.query_params.multi_items())
        scope = facade_scope(route, query=query) if principal is not None else facade_scope(route)
        if principal is not None:
            request_outcome(request.scope).bank = granted_bank(principal, bank)
            await self.deps.principal_rate(principal, scope, route_class)
            require_grant(
                resolver=_require(self.deps.resolver, _PRINCIPAL_RESOLVER_COMPONENT),
                session=principal,
                scope=scope,
                bank=bank,
                route_class=route_class,
            )
        elif (writer := self._legacy_writer(bank)) is not None:
            request_outcome(request.scope).bank = writer.write_bank
        body = await self._facade_body(request, route.body, route.body_label, principal, scope)
        if route.template == "reflect" and body is not None:
            body = parse_reflect_body(body)
        facade = OpenClawFacade(self.deps.policy)

        def operation() -> Awaitable[dict[str, Any]]:
            return facade.forward(
                route=route,
                writer_id=principal.principal_id if principal is not None else bank,
                params={name: route_match.group(name) for name in route.params},
                body=body,
                query=query or None,
                bank_override=bank if principal is not None else None,
                source=principal.source if principal is not None else "openclaw",
            )

        payload = (
            await self.deps.concurrency(request, principal, scope, operation)
            if principal is not None
            else await operation()
        )
        return JSONResponse(payload, status_code=route.success_status)

    def _match_facade(self, method: str, pathname: str) -> Any:
        if not pathname.startswith("/v1/default/banks/"):
            return match_facade_route(method, pathname)
        try:
            decoded = "/".join(self.deps.decode_path_segment(part) for part in pathname.split("/"))
        except HttpError as exc:
            if exc.code == "invalid_path_segment":
                raise
            matched = match_facade_route(method, pathname)
            if matched is not None:
                raise
            return None
        return match_facade_route(method, decoded)

    async def _facade_body(
        self,
        request: Request,
        requirement: str,
        label: str,
        principal: PrincipalSession | None,
        scope: str,
    ) -> dict[str, Any] | None:
        if requirement == "none":
            return None
        max_bytes = (
            principal.limits[scope_limit_operation(scope)].max_body_bytes
            if principal is not None
            else None
        )
        raw = await self._memory_body(request, empty_as_none=True, max_bytes=max_bytes)
        if raw is EMPTY_BODY:
            if requirement == "required":
                raise HttpError(400, "invalid_request", f"{label} body is required")
            return None
        if raw is None:
            if requirement != "optional":
                raise HttpError(400, "invalid_request", f"{label} body must be an object")
            return None
        if not isinstance(raw, dict):
            raise HttpError(400, "invalid_request", f"{label} body must be an object")
        return raw

    async def _dispatch_denied(
        self,
        request: Request,
        pathname: str,
        method: str,
        principal: PrincipalSession | None,
        route_class: str,
    ) -> Response:
        if principal is not None:
            bank = granted_bank(principal, self._bank_path_segment(pathname))
            request_outcome(request.scope).bank = bank
            await self.deps.principal_rate(principal, SCOPE_BANK_ADMIN, route_class)
            denied = await self.deps.policy.deny_endpoint(
                method,
                pathname,
                writer_id=principal.principal_id,
                bank_id=bank,
            )
        else:
            candidate = self._bank_path_segment(pathname)
            writer = self._legacy_writer(candidate) if candidate is not None else None
            if writer is None:
                denied = await self.deps.policy.deny_endpoint(method, pathname)
            else:
                request_outcome(request.scope).bank = writer.write_bank
                denied = await self.deps.policy.deny_endpoint(
                    method,
                    pathname,
                    writer_id=candidate,
                    bank_id=writer.write_bank,
                )
        return RejectionResponse(denied, status_code=404, error_code="denied_endpoint")

    def _bank_path_segment(self, pathname: str) -> str | None:
        match = re.match(r"/v1/default/banks/([^/]+)(?:/|$)", pathname)
        if match is None:
            return None
        try:
            return self.deps.decode_path_segment(match.group(1))
        except HttpError:
            return None

    def _legacy_writer(self, writer_id: str) -> WriterRule | None:
        registry = getattr(self.deps.policy, "registry", None)
        return registry.writers.get(writer_id) if registry is not None else None


def _bank_list_query(request: Request) -> tuple[str | None, int, int]:
    pairs = list(request.query_params.multi_items())
    if any(key not in {"q", "limit", "offset"} for key, _ in pairs):
        raise HttpError(400, "invalid_query", "unsupported bank-list query parameter")
    if any(sum(1 for key, _ in pairs if key == name) > 1 for name in {"q", "limit", "offset"}):
        raise HttpError(400, "invalid_query", "duplicate bank-list query parameter")
    q = request.query_params.get("q")
    try:
        limit = int(request.query_params.get("limit", "100"), 10)
        offset = int(request.query_params.get("offset", "0"), 10)
    except ValueError as exc:
        raise HttpError(400, "invalid_query", "invalid integer query parameter") from exc
    if limit < 0 or offset < 0:
        raise HttpError(400, "invalid_query", "integer query parameter out of range")
    # The response gives the applied limit, so a client can continue from it.
    return q, min(limit, MAX_BANK_LIST_LIMIT), offset


def _require[T](value: T | None, component: str) -> T:
    if value is None:
        raise RuntimeError(f"memory-router runtime {component} is not initialized")
    return value
