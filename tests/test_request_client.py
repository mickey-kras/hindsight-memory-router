from __future__ import annotations

from typing import Any

import httpx
import pytest

from memory_router.observability import RequestIdMiddleware
from memory_router.request_client import (
    bind_client,
    current_client,
    masked_path,
    network_class,
    release_client,
    user_agent_family,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, "none"),
        ("", "none"),
        ("curl/8.5.0", "curl/8.5.0"),
        ("hindsight-coding-agents/0.8.28 (linux; x64) node/22", "hindsight-coding-agents/0.8.28"),
        ("Mozilla/5.0 (X11; Linux x86_64)", "Mozilla/5.0"),
        ("python-httpx", "python-httpx"),
        ("\x00binary", "other"),
        ("/secret", "other"),
        ("a" * 200, "a" * 40),
    ],
)
def test_user_agent_family_is_the_leading_product_token(value: str | None, expected: str) -> None:
    assert user_agent_family(value) == expected


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("100.101.102.103", "tailnet"),
        ("fd7a:115c:a1e0::1", "tailnet"),
        ("172.18.0.5", "docker bridge"),
        ("::ffff:172.18.0.5", "docker bridge"),
        ("192.168.1.10", "private"),
        ("10.0.0.1", "private"),
        ("8.8.8.8", "other"),
        ("not-an-address", "other"),
        (None, "other"),
    ],
)
def test_network_class(host: str | None, expected: str) -> None:
    assert network_class(host) == expected


@pytest.mark.parametrize(
    ("path", "query", "expected"),
    [
        ("/v1/default/banks/private/stats", False, "/v1/default/banks/{id}/stats"),
        ("/v1/default/banks/private/private-token", True, "/v1/default/banks/{id}/{id}?..."),
        ("/admin/quarantine/q_1_abc", False, "/admin/quarantine/{id}"),
        ("/secret", False, "/{id}"),
        ("/", False, "/"),
        ("/" + "/".join(["banks"] * 12), False, "/" + "/".join(["banks"] * 10) + "/..."),
    ],
)
def test_masked_path_keeps_only_route_words(path: str, query: bool, expected: str) -> None:
    assert masked_path(path, query) == expected


def test_bind_client_reads_the_asgi_scope() -> None:
    scope = {
        "type": "http",
        "method": "get",
        "path": "/v1/default/banks/private/unknown",
        "query_string": b"token=secret",
        "headers": [(b"user-agent", b"curl/8.5.0")],
        "client": ("100.64.0.9", 4242),
    }
    token = bind_client(scope)
    try:
        client = current_client()
        assert client is not None
        assert (client.method, client.path, client.user_agent, client.network) == (
            "GET",
            "/v1/default/banks/{id}/{id}?...",
            "curl/8.5.0",
            "tailnet",
        )
    finally:
        release_client(token)
    assert current_client() is None


@pytest.mark.asyncio
async def test_request_middleware_binds_the_client_for_the_request() -> None:
    seen: list[str] = []

    async def inner(scope: dict[str, Any], receive: Any, send: Any) -> None:
        del scope, receive
        client = current_client()
        assert client is not None
        seen.append(f"{client.method} {client.path} {client.user_agent} {client.network}")
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    transport = httpx.ASGITransport(app=RequestIdMiddleware(inner))
    async with httpx.AsyncClient(transport=transport, base_url="http://router") as client:
        await client.get("/v1/default/banks/private/x?key=secret", headers={"user-agent": "t/1"})
    assert seen == ["GET /v1/default/banks/{id}/{id}?... t/1 loopback"]
    assert current_client() is None
