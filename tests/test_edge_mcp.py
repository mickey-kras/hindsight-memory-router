from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from memory_router.db import create_database
from memory_router.edge_mcp import EdgeMcp
from memory_router.edge_webhook import EdgeWebhook
from memory_router.hardware_key import HardwareKeyService
from memory_router.oauth_server import OAuthServer
from memory_router.oauth_store import OAuthStore, PendingRequest
from memory_router.principal_gate import CONNECTOR_SESSION_SCOPE
from memory_router.principals import PrincipalResolver, PrincipalSession, parse_principal_registry
from memory_router.public_edge import MCP_PATH, PublicEdgeSettings, edge_app

ISSUER = "https://router.example.ts.net:8443"
EDGE = PublicEdgeSettings(
    ISSUER, "127.0.0.1", 8891, "https://router.example.ts.net", (("claude.example", "claude-ai"),)
)
REDIRECT = "https://claude.example/api/callback"
CHALLENGE = "c" * 43
ACCEPT = {"accept": "application/json, text/event-stream"}
REGISTRY = {
    "principals": {
        "claude-ai": {
            "source": "connector",
            "grants": [
                {"bank": "cloud", "scopes": ["bank.list", "memory.recall", "memory.retain"]},
                {"bank": "knowledge", "scopes": ["bank.list", "memory.recall"]},
            ],
        },
        "service": {
            "keys": [{"id": "service-1", "sha256": "0" * 64, "created_at": "2026-09-01T00:00:00Z"}],
            "grants": [{"bank": "cloud", "scopes": ["memory.recall"]}],
        },
    }
}


@dataclass
class Router:
    """Stands in for the router app and records what the edge sends it."""

    calls: list[tuple[str, str, Any, PrincipalSession]] = field(default_factory=list)
    status: int = 200
    reply: Any = field(default_factory=lambda: {"results": []})

    async def endpoint(self, request: Request) -> Response:
        body = json.loads(await request.body()) if request.method == "POST" else None
        session = request.scope[CONNECTOR_SESSION_SCOPE]
        self.calls.append((request.method, request.scope["raw_path"].decode(), body, session))
        if isinstance(self.reply, str):
            return Response(self.reply, status_code=self.status)
        return JSONResponse(self.reply, status_code=self.status)


@dataclass
class Edge:
    client: httpx.AsyncClient
    store: OAuthStore
    router: Router
    # The OAuth server that the runtime holds; the router clears it at shutdown.
    oauth: list[OAuthServer | None]

    async def token(self, scope: str = "memory.read memory.write") -> str:
        client_id = await self.store.register_client("Claude", (REDIRECT,))
        pending = PendingRequest(client_id, REDIRECT, CHALLENGE, scope, None)
        code = await self.store.approve(pending, "credential", "claude-ai")
        grant = await self.store.redeem_code(code, client_id, REDIRECT, CHALLENGE)
        assert grant is not None
        return (await self.store.issue(grant)).access_token

    async def rpc(
        self, token: str | None, method: str, params: dict[str, Any] | None = None, **headers: str
    ) -> httpx.Response:
        auth = {"authorization": f"Bearer {token}"} if token else {}
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            body["params"] = params
        return await self.client.post(MCP_PATH, json=body, headers={**ACCEPT, **auth, **headers})

    async def call(self, token: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        response = await self.rpc(token, "tools/call", {"name": name, "arguments": arguments})
        assert response.status_code == 200, response.text
        return dict(response.json()["result"])


@contextlib.asynccontextmanager
async def running(tmp_path: Path, webhook: EdgeWebhook | None = None) -> AsyncIterator[Edge]:
    """The session manager's task group must start and stop in the test's own task."""
    database = await create_database(f"sqlite:{tmp_path / 'edge.db'}")
    store = OAuthStore(database)
    await store.initialize()
    server = OAuthServer(EDGE, store, cast(HardwareKeyService, None), webhook=webhook)
    resolver = PrincipalResolver(parse_principal_registry(json.dumps(REGISTRY)))
    router = Router()
    router_app = Starlette(routes=[Route("/{path:path}", router.endpoint, methods=["GET", "POST"])])
    current: list[OAuthServer | None] = [server]
    mcp = EdgeMcp(EDGE, lambda: current[0], lambda: resolver, router_app)
    app = edge_app(EDGE, [Route(MCP_PATH, mcp)], mcp.running)
    try:
        async with (
            mcp.running(),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER) as client,
        ):
            yield Edge(client, store, router, current)
    finally:
        await database.close()


async def test_a_request_without_a_token_points_to_the_metadata(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        response = await edge.rpc(None, "tools/list")
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == (
            f'Bearer resource_metadata="{ISSUER}/.well-known/oauth-protected-resource/mcp"'
        )


async def test_an_unknown_token_is_invalid(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        response = await edge.rpc("mra_unknown", "tools/list")
        assert response.status_code == 401
        assert response.headers["www-authenticate"].startswith('Bearer error="invalid_token", ')
        assert edge.router.calls == []


async def test_failed_tokens_are_rate_limited(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        statuses = [(await edge.rpc("mra_unknown", "tools/list")).status_code for _ in range(61)]
        assert statuses[:60] == [401] * 60
        assert statuses[60] == 429


async def test_only_post_is_served(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        token = await edge.token()
        response = await edge.client.get(MCP_PATH, headers={"authorization": f"Bearer {token}"})
        assert response.status_code == 405
        assert response.headers["allow"] == "POST"


async def test_initialize_and_list_tools(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        token = await edge.token()
        params = {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "claude", "version": "1"},
        }
        initialized = await edge.rpc(token, "initialize", params)
        assert initialized.status_code == 200
        assert initialized.json()["result"]["serverInfo"]["name"] == "memory-router"
        assert "mcp-session-id" not in initialized.headers
        tools = (await edge.rpc(token, "tools/list")).json()["result"]["tools"]
        annotations = {tool["name"]: tool["annotations"] for tool in tools}
        assert set(annotations) == {"list_banks", "recall", "retain"}
        assert annotations["recall"]["readOnlyHint"] is True
        assert annotations["retain"]["readOnlyHint"] is False


async def test_recall_goes_to_the_router_as_the_connector(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        token = await edge.token()
        edge.router.reply = {"results": [{"text": "a memory"}]}
        result = await edge.call(token, "recall", {"bank": "cloud", "query": "what"})
        assert result["isError"] is False
        assert json.loads(result["content"][0]["text"]) == {"results": [{"text": "a memory"}]}
        [(method, path, body, session)] = edge.router.calls
        assert (method, path, body) == (
            "POST",
            "/v1/default/banks/cloud/memories/recall",
            {"query": "what"},
        )
        assert (session.principal_id, session.source) == ("claude-ai", "connector")


async def test_recall_can_search_one_shelf(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        token = await edge.token()
        edge.router.reply = {"results": []}
        query = {"bank": "cloud", "query": "what", "shelf": "game-dev"}
        assert (await edge.call(token, "recall", query))["isError"] is False
        assert edge.router.calls[0][2] == {
            "query": "what",
            "tags": ["shelf:game-dev"],
            "tags_match": "any_strict",
        }
        refused = await edge.call(token, "recall", {**query, "shelf": "a:b"})
        assert refused["isError"] is True
        assert len(edge.router.calls) == 1


async def test_retain_and_list_banks(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        token = await edge.token()
        await edge.call(token, "retain", {"bank": "a/b", "content": "note", "context": "chat"})
        await edge.call(token, "list_banks", {})
        assert [(call[0], call[1], call[2]) for call in edge.router.calls] == [
            (
                "POST",
                "/v1/default/banks/a%2Fb/memories",
                {"items": [{"content": "note", "context": "chat"}]},
            ),
            ("GET", "/v1/default/banks", None),
        ]


async def test_a_read_token_cannot_retain(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        token = await edge.token("memory.read")
        result = await edge.call(token, "retain", {"bank": "cloud", "content": "note"})
        assert result["isError"] is True
        assert "memory.write" in result["content"][0]["text"]
        assert edge.router.calls == []


async def test_router_errors_become_tool_errors(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        token = await edge.token()
        edge.router.status = 403
        edge.router.reply = {
            "error": "authorization_denied",
            "message": "principal lacks the grant",
        }
        result = await edge.call(token, "recall", {"bank": "dev", "query": "what"})
        assert result["isError"] is True
        assert "403: principal lacks the grant" in result["content"][0]["text"]


async def test_a_revoked_token_stops_at_the_next_request(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        token = await edge.token()
        assert (await edge.rpc(token, "tools/list")).status_code == 200
        await edge.store.revoke_all()
        assert (await edge.rpc(token, "tools/list")).status_code == 401


async def test_the_stateless_protocol_revision(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        token = await edge.token()
        meta = {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }
        params = {"name": "recall", "arguments": {"bank": "cloud", "query": "q"}, "_meta": meta}
        headers = {
            "mcp-protocol-version": "2026-07-28",
            "mcp-method": "tools/call",
            "mcp-name": "recall",
        }
        response = await edge.rpc(token, "tools/call", params, **headers)
        assert response.status_code == 200, response.text
        assert response.json()["result"]["isError"] is False
        assert edge.router.calls[0][3].principal_id == "claude-ai"


async def test_a_plain_text_router_error_keeps_its_status(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        token = await edge.token()
        edge.router.status, edge.router.reply = 500, "Internal Server Error"
        result = await edge.call(token, "list_banks", {})
        assert result["isError"] is True
        assert "500: Internal Server Error" in result["content"][0]["text"]


async def test_the_endpoint_waits_for_the_oauth_server(tmp_path: Path) -> None:
    mcp = EdgeMcp(EDGE, lambda: None, lambda: None, Starlette())
    app = edge_app(EDGE, [Route(MCP_PATH, mcp)])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER) as client:
        response = await client.post(MCP_PATH, json={}, headers=ACCEPT)
    assert response.status_code == 503


async def test_the_first_call_notifies_and_shutdown_waits_for_delivery(tmp_path: Path) -> None:
    received: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.05)
        received.append(json.loads(request.content))
        return httpx.Response(204)

    webhook = EdgeWebhook("https://hooks.example/edge", httpx.MockTransport(handler))
    async with running(tmp_path, webhook) as edge:
        token = await edge.token()
        for _ in range(2):
            assert (await edge.rpc(token, "tools/list")).status_code == 200
        edge.oauth[0] = None
    assert [body["event"] for body in received] == ["oauth_token_first_use"]
    assert received[0]["principal"] == "claude-ai"
