from __future__ import annotations

import asyncio
from collections.abc import Callable

import httpx
import pytest

from memory_router import edge_webhook as edge_webhook_module
from memory_router.edge_webhook import EdgeWebhook, edge_webhook

URL = "https://hooks.example/edge?token=secret"


@pytest.mark.parametrize(
    ("handler", "fields"),
    [
        (lambda _: httpx.Response(500), {"error_kind": "http", "upstream_status": 500}),
        (lambda _: httpx.Response(302), {"error_kind": "http", "upstream_status": 302}),
    ],
)
async def test_a_refused_delivery_is_logged_without_the_url(
    handler: Callable[[httpx.Request], httpx.Response],
    fields: dict[str, object],
    caplog: pytest.LogCaptureFixture,
) -> None:
    webhook = EdgeWebhook(URL, httpx.MockTransport(handler))
    webhook.send("oauth_client_approved", {"client_id": "mrc_x"})
    await webhook.aclose()
    [record] = [r for r in caplog.records if r.getMessage() == "edge_webhook_failed"]
    assert {key: getattr(record, key) for key in fields} == fields
    assert "secret" not in str(record.__dict__)


async def test_a_network_error_is_logged_without_the_url(caplog: pytest.LogCaptureFixture) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url}")

    webhook = EdgeWebhook(URL, httpx.MockTransport(handler))
    webhook.send("oauth_token_first_use", {"client_id": "mrc_x"})
    await webhook.aclose()
    [record] = [r for r in caplog.records if r.getMessage() == "edge_webhook_failed"]
    assert record.__dict__["error_kind"] == "network"
    assert "secret" not in str(record.__dict__)


def test_an_empty_url_turns_the_webhook_off() -> None:
    assert edge_webhook("") is None
    webhook = edge_webhook(URL)
    assert webhook is not None
    assert webhook.url == URL


async def test_a_slow_receiver_ends_at_the_total_deadline(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def handler(_: httpx.Request) -> httpx.Response:
        await asyncio.sleep(10)
        return httpx.Response(204)

    monkeypatch.setattr(edge_webhook_module, "_TIMEOUT_SECONDS", 0.05)
    webhook = EdgeWebhook(URL, httpx.MockTransport(handler))
    webhook.send("oauth_client_approved", {"client_id": "mrc_x"})
    async with asyncio.timeout(2):
        await webhook.aclose()
    [record] = [r for r in caplog.records if r.getMessage() == "edge_webhook_failed"]
    assert record.__dict__["error_kind"] == "timeout"
