"""Public OAuth edge: the only routes that Tailscale Funnel exposes to the internet."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
from collections.abc import Callable, Generator, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from ipaddress import ip_address
from typing import TypedDict
from urllib.parse import urlsplit

import uvicorn
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .hardware_key_settings import parse_webauthn_origins
from .logging import log_event

MCP_PATH = "/mcp"
_DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DNS_NAME_RE = re.compile(rf"(?=.{{1,253}}$){_DNS_LABEL}(?:\.{_DNS_LABEL})+")
PUBLIC_CLIENT_AUTH_METHOD = "none"
SCOPES = ("memory.read", "memory.write")
_SECURITY_HEADERS = (
    (b"strict-transport-security", b"max-age=31536000"),
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"referrer-policy", b"no-referrer"),
)
logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class PublicEdgeSettings:
    # The https origin that Funnel serves; it is also the OAuth issuer.
    issuer: str
    host: str
    port: int
    # The tailnet-only origin of the consent page, one of WEBAUTHN_ORIGINS.
    consent_origin: str
    # The connector principal of each redirect host; a client acts as the principal of the
    # host that receives its authorization codes.
    principals: tuple[tuple[str, str], ...]
    # Hosts that may serve client ID metadata documents; empty turns the documents off.
    cimd_hosts: tuple[str, ...] = ()
    # Receives a JSON event on each connector approval and on the first use of its tokens.
    webhook_url: str = ""

    def principal_for(self, redirect_host: str | None) -> str | None:
        return dict(self.principals).get(redirect_host or "")

    @property
    def resource(self) -> str:
        return self.issuer + MCP_PATH


def issuer_origin(value: str) -> str:
    """An https origin on a DNS name, serialized the way browsers serialize origins."""
    error = ValueError(
        "MEMORY_ROUTER_PUBLIC_EDGE_URL must be an https origin on a DNS name, "
        "without path, query, or credentials"
    )
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError:
        raise error from None
    host = parsed.hostname
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or port == 0
    ):
        raise error
    if _is_ip(host):
        raise error
    origin = f"{parsed.scheme}://{host}"
    return origin if port in (None, 443) else f"{origin}:{port}"


def _is_ip(host: str) -> bool:
    try:
        ip_address(host)
    except ValueError:
        return False
    return True


def metadata_hosts(value: str) -> tuple[str, ...]:
    """Lowercase DNS names that may serve client ID metadata documents."""
    hosts = tuple(dict.fromkeys(entry.strip() for entry in value.split(",") if entry.strip()))
    for host in hosts:
        if not _DNS_NAME_RE.fullmatch(host) or _is_ip(host):
            raise ValueError(
                "MEMORY_ROUTER_PUBLIC_EDGE_CIMD_HOSTS must list lowercase DNS names, "
                "without scheme, port, or path"
            )
    return hosts


def connector_principals(value: str) -> tuple[tuple[str, str], ...]:
    """Pairs of redirect host and connector principal, from host=principal entries."""
    error = ValueError(
        "MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS must list host=principal pairs, "
        "for example claude.ai=claude-ai,chatgpt.com=chatgpt"
    )
    pairs: dict[str, str] = {}
    for entry in (item.strip() for item in value.split(",")):
        if not entry:
            continue
        host, separator, principal = (part.strip() for part in entry.partition("="))
        if (
            not separator
            or not _DNS_NAME_RE.fullmatch(host)
            or _is_ip(host)
            or not principal
            or host in pairs
        ):
            raise error
        pairs[host] = principal
    if not pairs:
        raise error
    return tuple(pairs.items())


def consent_origin(rp_id: str, value: str, allowed: tuple[str, ...]) -> str:
    """The consent origin must be a WebAuthn origin, so the owner key can sign there."""
    origin = parse_webauthn_origins(rp_id, value)
    if len(origin) != 1 or origin[0] not in allowed:
        raise ValueError(
            "MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN must be one origin listed in WEBAUTHN_ORIGINS"
        )
    return origin[0]


def _protected_resource(settings: PublicEdgeSettings) -> dict[str, object]:
    """RFC 9728 protected resource metadata of the MCP endpoint."""
    return {
        "resource": settings.resource,
        "authorization_servers": [settings.issuer],
        "scopes_supported": list(SCOPES),
        "bearer_methods_supported": ["header"],
    }


class _AuthorizationServerMetadata(TypedDict):
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    registration_endpoint: str
    revocation_endpoint: str
    scopes_supported: list[str]
    response_types_supported: list[str]
    response_modes_supported: list[str]
    grant_types_supported: list[str]
    code_challenge_methods_supported: list[str]
    token_endpoint_auth_methods_supported: list[str]
    revocation_endpoint_auth_methods_supported: list[str]
    client_id_metadata_document_supported: bool
    authorization_response_iss_parameter_supported: bool


def _authorization_server(settings: PublicEdgeSettings) -> _AuthorizationServerMetadata:
    """RFC 8414 authorization server metadata."""
    issuer = settings.issuer
    return _AuthorizationServerMetadata(
        issuer=issuer,
        authorization_endpoint=f"{issuer}/oauth/authorize",
        token_endpoint=f"{issuer}/oauth/token",
        registration_endpoint=f"{issuer}/oauth/register",
        revocation_endpoint=f"{issuer}/oauth/revoke",
        scopes_supported=list(SCOPES),
        response_types_supported=["code"],
        response_modes_supported=["query"],
        grant_types_supported=["authorization_code", "refresh_token"],
        code_challenge_methods_supported=["S256"],
        token_endpoint_auth_methods_supported=[PUBLIC_CLIENT_AUTH_METHOD],
        revocation_endpoint_auth_methods_supported=[PUBLIC_CLIENT_AUTH_METHOD],
        client_id_metadata_document_supported=bool(settings.cimd_hosts),
        authorization_response_iss_parameter_supported=True,
    )


class _SecurityHeaders:
    """Adds the edge's security headers to every response, errors included."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                names = {name for name, _ in _SECURITY_HEADERS}
                headers = [item for item in message.get("headers", []) if item[0] not in names]
                message["headers"] = [*headers, *_SECURITY_HEADERS]
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _http_error(_: Request, exc: Exception) -> JSONResponse:
    status = exc.status_code if isinstance(exc, HTTPException) else 500
    error = {404: "not_found", 405: "method_not_allowed"}.get(status, "server_error")
    return JSONResponse({"error": error}, status_code=status)


def edge_app(
    settings: PublicEdgeSettings,
    endpoints: Sequence[Route] = (),
    lifespan: Callable[[], AbstractAsyncContextManager[None]] | None = None,
) -> ASGIApp:
    """Only the listed routes exist here: admin, console, and facade routes stay tailnet-only."""
    resource = _protected_resource(settings)
    server = _authorization_server(settings)

    def protected_resource(_: Request) -> JSONResponse:
        return JSONResponse(resource)

    def authorization_server(_: Request) -> JSONResponse:
        return JSONResponse(server)

    routes = [
        Route("/.well-known/oauth-protected-resource", protected_resource, methods=["GET"]),
        Route(
            f"/.well-known/oauth-protected-resource{MCP_PATH}",
            protected_resource,
            methods=["GET"],
        ),
        Route("/.well-known/oauth-authorization-server", authorization_server, methods=["GET"]),
        *endpoints,
    ]
    handlers = {404: _http_error, 405: _http_error, Exception: _http_error}
    app = Starlette(
        routes=routes,
        exception_handlers=handlers,
        lifespan=(lambda _: lifespan()) if lifespan else None,
    )
    return _SecurityHeaders(app)


class _EdgeServer(uvicorn.Server):
    """The main server owns the process signals; the edge stops when the main server stops."""

    @contextlib.contextmanager
    def capture_signals(self) -> Generator[None, None, None]:
        yield


def edge_server(settings: PublicEdgeSettings, app: ASGIApp) -> uvicorn.Server:
    config = uvicorn.Config(
        app,
        host=settings.host,
        port=settings.port,
        lifespan="on",
        access_log=False,
        log_config=None,
        log_level="info",
    )
    return _EdgeServer(config)


async def serve_with_edge(main: uvicorn.Server, edge: uvicorn.Server) -> bool:
    """Start the edge after the router is ready; either one stopping stops both.

    Returns False when either server failed, so the process exits with an error.
    """
    main_task = asyncio.ensure_future(main.serve())
    main_task.add_done_callback(lambda _: setattr(edge, "should_exit", True))
    while not (main.started or main_task.done()):
        await asyncio.sleep(0.05)
    if not main.started:
        await main_task
        return False
    try:
        # uvicorn exits when it cannot bind the edge port; the router then stops too.
        with contextlib.suppress(SystemExit):
            await edge.serve()
    finally:
        main.should_exit = True
    await main_task
    if not edge.started:
        log_event(
            logger,
            "error",
            "application_start_failed",
            operation="startup",
            error_kind="unexpected",
            error=RuntimeError("the public edge did not start"),
            outcome="failed",
        )
    return edge.started
