from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

from scripts.check_public_edge import SECURITY_HEADERS, TAILNET_ONLY, Reply, main, probe
from tests.test_edge_mcp import ISSUER, running


async def test_the_edge_passes_the_probe(tmp_path: Path) -> None:
    async with running(tmp_path) as edge:
        loop = asyncio.get_running_loop()

        def get(method: str, url: str) -> Reply:
            future = asyncio.run_coroutine_threadsafe(edge.client.request(method, url), loop)
            response: httpx.Response = future.result()
            return Reply(response.status_code, dict(response.headers), response.content)

        assert await asyncio.to_thread(probe, ISSUER, get) == []


def test_a_reachable_tailnet_route_fails_the_probe() -> None:
    def get(method: str, url: str) -> Reply:
        return Reply(200, dict(SECURITY_HEADERS), b"{}")

    failures = probe(ISSUER, get)
    for method, path in TAILNET_ONLY:
        assert f"{method} {path}: status 200, not 404" in failures
    assert "POST /mcp without a token: status 200, not 401" in failures


def test_a_missing_security_header_fails_the_probe() -> None:
    def get(method: str, url: str) -> Reply:
        return Reply(404, {}, b"")

    assert "GET /admin/connectors: header cache-control is not 'no-store'" in probe(ISSUER, get)


def test_the_edge_url_must_be_an_https_origin() -> None:
    assert main(["check", "http://router.example"]) == 2
    assert main(["check", "https://router.example/mcp"]) == 2
    assert main(["check"]) == 2
