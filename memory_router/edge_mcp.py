"""The MCP endpoint of the public edge.

Every request needs a live access token of the edge's OAuth server, checked on each request,
so a revoked token stops at once. Tool calls go in-process to the router's own memory routes
as the token's connector principal: grants, limits, scanning, quarantine, and audit are the
same as for any other writer.
"""

from __future__ import annotations

import contextlib
import json
from collections.abc import AsyncIterator, Callable
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import quote

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import ToolAnnotations
from pydantic import Field
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

from .errors import HttpError
from .intake_shelf import SHELF_PATTERN, shelf_tags
from .oauth_server import OAuthServer
from .principal_gate import CONNECTOR_SESSION_SCOPE
from .principals import PrincipalResolver, PrincipalSession
from .public_edge import MCP_PATH, PublicEdgeSettings
from .rate_limit import Bucket, InMemoryRateLimiter

MAX_MCP_BODY_BYTES = 1_048_576
# The router app is called in-process; this name is never resolved.
_ROUTER_URL = "http://router.internal"
_REJECTED = Bucket("edge:mcp-unauthorized", 60, 60_000)
_READ, _WRITE = "memory.read", "memory.write"
_BANK = Annotated[str, Field(description="Bank ID, from list_banks", min_length=1)]


@dataclass(frozen=True, slots=True)
class _Caller:
    session: PrincipalSession
    scopes: frozenset[str]


_CALLER: ContextVar[_Caller | None] = ContextVar("edge_mcp_caller", default=None)


def _connector_router(router: ASGIApp) -> ASGIApp:
    """The router app, called as the connector of the current MCP request."""

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        caller = _CALLER.get()
        if caller is None:
            raise RuntimeError("a router call needs an authenticated MCP request")
        await router({**scope, CONNECTOR_SESSION_SCOPE: caller.session}, receive, send)

    return app


class EdgeMcp:
    def __init__(
        self,
        settings: PublicEdgeSettings,
        oauth: Callable[[], OAuthServer | None],
        resolver: Callable[[], PrincipalResolver | None],
        router: ASGIApp,
    ) -> None:
        self.settings = settings
        self.oauth = oauth
        self.resolver = resolver
        self.limiter = InMemoryRateLimiter()
        self.http = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=_connector_router(router)), base_url=_ROUTER_URL
        )
        self.server = MCPServer(name="memory-router", subscriptions=False)
        self._tools()
        # Bearer tokens protect the endpoint; Funnel sets the Host header, so the SDK's
        # DNS rebinding check, which is for unauthenticated local servers, stays off.
        self.app = self.server.streamable_http_app(
            streamable_http_path=MCP_PATH,
            json_response=True,
            stateless_http=True,
            max_request_body_size=MAX_MCP_BODY_BYTES,
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )

    @contextlib.asynccontextmanager
    async def running(self) -> AsyncIterator[None]:
        # The edge starts after the router, and the router clears its runtime before the edge
        # stops, so the webhook to drain at shutdown is the one of the start.
        oauth = self.oauth()
        async with self.server.session_manager.run():
            try:
                yield
            finally:
                await self.http.aclose()
                if oauth is not None and oauth.webhook is not None:
                    await oauth.webhook.aclose()

    def _challenge(self, error: str | None) -> dict[str, str]:
        metadata = f"{self.settings.issuer}/.well-known/oauth-protected-resource{MCP_PATH}"
        fields = [f'error="{error}"'] if error else []
        fields.append(f'resource_metadata="{metadata}"')
        return {"WWW-Authenticate": "Bearer " + ", ".join(fields)}

    async def _caller(self, request: Request) -> _Caller | Response:
        oauth, resolver = self.oauth(), self.resolver()
        if oauth is None or resolver is None:
            return JSONResponse({"error": "temporarily_unavailable"}, status_code=503)
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        access = await oauth.access(token) if scheme.lower() == "bearer" and token else None
        session = (
            resolver.connector_session(access.principal_id, access.family_id) if access else None
        )
        if access is None or session is None:
            try:
                await self.limiter.consume_many([_REJECTED])
            except HttpError:
                return JSONResponse({"error": "rate_limited"}, status_code=429)
            return JSONResponse(
                {"error": "invalid_token" if token else "unauthorized"},
                status_code=401,
                headers=self._challenge("invalid_token" if token else None),
            )
        return _Caller(session, frozenset(access.scope.split()))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope)
        # Stateless JSON responses only: no server-sent event streams on the public edge.
        if request.method != "POST":
            response: Response = JSONResponse(
                {"error": "method_not_allowed"}, status_code=405, headers={"Allow": "POST"}
            )
            await response(scope, receive, send)
            return
        caller = await self._caller(request)
        if isinstance(caller, Response):
            await caller(scope, receive, send)
            return
        token = _CALLER.set(caller)
        try:
            await self.app(scope, receive, send)
        finally:
            _CALLER.reset(token)

    async def _call(self, scope: str, method: str, path: str, body: object = None) -> str:
        caller = _CALLER.get()
        if caller is None or scope not in caller.scopes:
            raise ToolError(f"the access token does not grant {scope}")
        response = await self.http.request(method, path, json=body)
        if response.status_code >= 400:
            try:
                detail = response.json()
            except ValueError:
                detail = {}
            message = detail.get("message") if isinstance(detail, dict) else None
            raise ToolError(f"{response.status_code}: {message or response.reason_phrase}")
        return json.dumps(response.json(), ensure_ascii=False)

    def _tools(self) -> None:
        read = ToolAnnotations(read_only_hint=True, open_world_hint=False)
        write = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)

        @self.server.tool(
            description="List the memory banks this connection can use.", annotations=read
        )
        async def list_banks() -> str:
            return await self._call(_READ, "GET", "/v1/default/banks")

        @self.server.tool(
            description="Find memories in a bank that answer a question.", annotations=read
        )
        async def recall(
            bank: _BANK,
            query: Annotated[str, Field(description="What to look for", min_length=1)],
            shelf: Annotated[
                str | None,
                Field(
                    description="Search only this shelf of a library bank. "
                    "The provenance of a result names its shelf.",
                    pattern=SHELF_PATTERN,
                ),
            ] = None,
        ) -> str:
            path = f"/v1/default/banks/{quote(bank, safe='')}/memories/recall"
            body: dict[str, Any] = {"query": query}
            if shelf:
                body |= {"tags": shelf_tags(shelf), "tags_match": "any_strict"}
            return await self._call(_READ, "POST", path, body)

        @self.server.tool(
            description="Save a memory to a bank. The router scans it before it is stored.",
            annotations=write,
        )
        async def retain(
            bank: _BANK,
            content: Annotated[str, Field(description="The memory to save", min_length=1)],
            context: Annotated[str | None, Field(description="Where the memory comes from")] = None,
        ) -> str:
            item: dict[str, Any] = {"content": content}
            if context:
                item["context"] = context
            path = f"/v1/default/banks/{quote(bank, safe='')}/memories"
            return await self._call(_WRITE, "POST", path, {"items": [item]})
