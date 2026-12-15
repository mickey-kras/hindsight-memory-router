from __future__ import annotations

import asyncio
from typing import Any, cast

import pytest
from starlette.testclient import TestClient

from memory_router import __main__ as main_module
from memory_router import config
from memory_router.public_edge import (
    PublicEdgeSettings,
    edge_app,
    edge_server,
    serve_with_edge,
)

RP_ID = "router.example.ts.net"
CONSENT = "https://router.example.ts.net"
ISSUER = "https://router.example.ts.net:8443"
EDGE = PublicEdgeSettings(ISSUER, "127.0.0.1", 8891, CONSENT, (("claude.example", "claude-ai"),))
_ENV = (
    "MEMORY_ROUTER_PUBLIC_EDGE_ENABLED",
    "MEMORY_ROUTER_PUBLIC_EDGE_URL",
    "MEMORY_ROUTER_PUBLIC_EDGE_HOST",
    "MEMORY_ROUTER_PUBLIC_EDGE_PORT",
    "MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN",
    "MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS",
    "MEMORY_ROUTER_PUBLIC_EDGE_WEBHOOK_URL",
    "MEMORY_ROUTER_ALLOW_ANONYMOUS",
    "MEMORY_ROUTER_PORT",
    "QUARANTINE_HARDWARE_KEY_MODE",
    "WEBAUTHN_RP_ID",
    "WEBAUTHN_ORIGINS",
)
_ENABLED = {
    "MEMORY_ROUTER_PUBLIC_EDGE_ENABLED": "true",
    "MEMORY_ROUTER_PUBLIC_EDGE_URL": ISSUER,
    "MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN": CONSENT,
    "MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS": "claude.example=claude-ai",
    "WEBAUTHN_RP_ID": RP_ID,
    "WEBAUTHN_ORIGINS": f"{CONSENT},https://router.example.ts.net:9996",
}


def _settings(monkeypatch: pytest.MonkeyPatch, **values: str) -> config.RouterSettings:
    for name in _ENV:
        monkeypatch.delenv(name, raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    return config.load_settings()


def test_edge_is_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    loaded = _settings(monkeypatch)
    assert loaded.public_edge_enabled is False
    assert config.public_edge_settings(loaded) is None


def test_enabled_edge_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    loaded = _settings(
        monkeypatch,
        **{**_ENABLED, "MEMORY_ROUTER_PUBLIC_EDGE_URL": "https://Router.Example.ts.net:8443/"},
    )
    assert config.public_edge_settings(loaded) == EDGE


@pytest.mark.parametrize("url", ["https://hooks.example/edge", "http://10.0.0.5:8080/hook"])
def test_edge_webhook_url(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    loaded = _settings(monkeypatch, **{**_ENABLED, "MEMORY_ROUTER_PUBLIC_EDGE_WEBHOOK_URL": url})
    edge = config.public_edge_settings(loaded)
    assert edge is not None
    assert edge.webhook_url == url


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"WEBAUTHN_RP_ID": "", "WEBAUTHN_ORIGINS": ""}, "requires WEBAUTHN_RP_ID"),
        ({"MEMORY_ROUTER_ALLOW_ANONYMOUS": "true"}, "MEMORY_ROUTER_ALLOW_ANONYMOUS=false"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_PORT": "8890"}, "must differ from MEMORY_ROUTER_PORT"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_URL": ""}, "MEMORY_ROUTER_PUBLIC_EDGE_URL must be"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_URL": "http://router.example.ts.net"}, "https origin"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_URL": f"{ISSUER}/mcp"}, "https origin"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_URL": f"{ISSUER}?a=b"}, "https origin"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_URL": "https://user@router.example.ts.net"}, "https origin"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_URL": "https://192.0.2.10"}, "https origin"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_URL": "https://router.example.ts.net:99999"}, "https origin"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN": ""}, "WEBAUTHN_ORIGINS"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS": ""}, "host=principal pairs"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS": "claude.example"}, "host=principal pairs"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS": "claude.example="}, "host=principal pairs"),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS": "192.0.2.1=a"}, "host=principal pairs"),
        (
            {"MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS": "claude.example=a,claude.example=b"},
            "host=principal pairs",
        ),
        (
            {"MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN": "https://other.router.example.ts.net"},
            "listed in WEBAUTHN_ORIGINS",
        ),
        (
            {
                "MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN": f"{CONSENT},https://router.example.ts.net:9996"
            },
            "one origin listed in WEBAUTHN_ORIGINS",
        ),
        ({"MEMORY_ROUTER_PUBLIC_EDGE_URL": CONSENT}, "tailnet-only origin"),
        (
            {"MEMORY_ROUTER_PUBLIC_EDGE_WEBHOOK_URL": "http://hooks.example/edge"},
            "MEMORY_ROUTER_PUBLIC_EDGE_WEBHOOK_URL must be an absolute URL",
        ),
        (
            {"MEMORY_ROUTER_PUBLIC_EDGE_WEBHOOK_URL": "https://user:pw@hooks.example/edge"},
            "without credentials",
        ),
    ],
)
def test_enabled_edge_fails_closed(
    monkeypatch: pytest.MonkeyPatch, override: dict[str, str], message: str
) -> None:
    values = {**_ENABLED, **override}
    value_2 = {name: value for name, value in values.items() if value}
    with pytest.raises(RuntimeError, match=message):
        _settings(monkeypatch, **value_2)


def test_edge_serves_only_oauth_metadata() -> None:
    client = TestClient(edge_app(EDGE))
    for path in (
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ):
        response = client.get(path)
        assert response.status_code == 200
        assert response.json() == {
            "resource": f"{ISSUER}/mcp",
            "authorization_servers": [ISSUER],
            "scopes_supported": ["memory.read", "memory.write"],
            "bearer_methods_supported": ["header"],
        }
    server = client.get("/.well-known/oauth-authorization-server").json()
    assert server["issuer"] == ISSUER
    assert server["authorization_endpoint"] == f"{ISSUER}/oauth/authorize"
    assert server["token_endpoint"] == f"{ISSUER}/oauth/token"
    assert server["code_challenge_methods_supported"] == ["S256"]
    assert server["token_endpoint_auth_methods_supported"] == ["none"]
    assert server["client_id_metadata_document_supported"] is False


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/health",
        "/health/ready",
        "/version",
        "/metrics",
        "/docs",
        "/openapi.json",
        "/admin/quarantine",
        "/admin/console/session",
        "/v1/default/banks/cloud/memories/recall",
        "/openclaw/recall",
        "/.well-known/openid-configuration",
    ],
)
def test_edge_hides_tailnet_routes(path: str) -> None:
    client = TestClient(edge_app(EDGE))
    for method in ("GET", "POST"):
        response = client.request(method, path)
        assert (response.status_code, response.json()) == (404, {"error": "not_found"})


def test_edge_sets_security_headers_on_every_response() -> None:
    client = TestClient(edge_app(EDGE))
    for response in (
        client.get("/.well-known/oauth-authorization-server"),
        client.get("/admin/quarantine"),
        client.post("/.well-known/oauth-authorization-server"),
    ):
        assert response.headers["strict-transport-security"] == "max-age=31536000"
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        assert response.headers["referrer-policy"] == "no-referrer"
        assert "set-cookie" not in response.headers
    assert client.post("/.well-known/oauth-authorization-server").json() == {
        "error": "method_not_allowed"
    }


class _FakeServer:
    def __init__(self, *, starts: bool = True, exits: bool = False) -> None:
        self.started = False
        self.should_exit = False
        self._starts = starts
        self._exits = exits

    async def serve(self) -> None:
        if self._exits:
            raise SystemExit(1)
        if not self._starts:
            return
        self.started = True
        while not self.should_exit:
            await asyncio.sleep(0.01)


async def _serve(main: _FakeServer, edge: _FakeServer) -> bool:
    return await serve_with_edge(cast(Any, main), cast(Any, edge))


async def test_edge_stops_with_the_router() -> None:
    main, edge = _FakeServer(), _FakeServer()
    task = asyncio.ensure_future(_serve(main, edge))
    while not edge.started:
        await asyncio.sleep(0.01)
    main.should_exit = True
    assert await task is True
    assert edge.should_exit is True


async def test_router_stops_when_the_edge_fails() -> None:
    main = _FakeServer()
    assert await _serve(main, _FakeServer(exits=True)) is False
    assert main.should_exit is True


async def test_edge_never_starts_without_the_router() -> None:
    edge = _FakeServer()
    assert await _serve(_FakeServer(starts=False), edge) is False
    assert edge.started is False


def test_edge_server_skips_process_signals() -> None:
    server = edge_server(EDGE, edge_app(EDGE))
    assert server.config.lifespan == "on"
    with server.capture_signals():
        pass


def test_main_runs_the_edge_when_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in _ENABLED.items():
        monkeypatch.setenv(name, value)
    calls: list[tuple[object, object]] = []

    async def fake_serve(main: object, edge: object) -> bool:
        calls.append((main, edge))
        return False

    monkeypatch.setattr(main_module, "serve_with_edge", fake_serve)
    monkeypatch.setattr(main_module.runtime, "configure", lambda _: None)
    with pytest.raises(SystemExit) as exited:
        main_module.main()
    assert exited.value.code == 3
    assert len(calls) == 1
