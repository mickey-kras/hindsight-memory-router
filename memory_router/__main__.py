from __future__ import annotations

import asyncio
import logging
from typing import Any

import uvicorn
from starlette.routing import Route

from .app import app as router_app
from .app import runtime
from .config import load_settings, public_edge_settings
from .edge_mcp import EdgeMcp
from .logging import configure_logging, log_event
from .oauth_http import edge_routes
from .observability import RequestIdMiddleware
from .public_edge import MCP_PATH, edge_app, edge_server, serve_with_edge

app = RequestIdMiddleware(router_app)
logger = logging.getLogger(__name__)


def main() -> None:
    configure_logging()
    try:
        settings = load_settings()
    except RuntimeError as exc:
        log_event(
            logger,
            "error",
            "application_start_failed",
            operation="startup",
            error_kind="unexpected",
            error=exc,
            outcome="failed",
        )
        raise SystemExit(3) from None
    runtime.configure(settings)
    options: dict[str, Any] = {
        "host": settings.memory_router_host,
        "port": settings.memory_router_port,
        "access_log": False,
        "log_config": None,
        "log_level": "info",
    }
    edge = public_edge_settings(settings)
    if edge is None:
        uvicorn.run(app, **options)
        return
    main_server = uvicorn.Server(uvicorn.Config(app, **options))
    mcp = EdgeMcp(edge, lambda: runtime.oauth, lambda: runtime.principal_resolver, app)
    endpoints = [*edge_routes(lambda: runtime.oauth), Route(MCP_PATH, mcp)]
    edge_asgi = edge_app(edge, endpoints, mcp.running)
    if not asyncio.run(serve_with_edge(main_server, edge_server(edge, edge_asgi))):
        raise SystemExit(3)


if __name__ == "__main__":
    main()
