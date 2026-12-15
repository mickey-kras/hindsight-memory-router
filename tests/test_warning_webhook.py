from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from pytest_httpx import HTTPXMock

import memory_router.app as app_module
from memory_router.config import RouterSettings, _assert_warning_webhook
from memory_router.warning_webhook import (
    WarningWebhook,
    WarningWebhookError,
    notify_warnings,
    warning_webhook,
)
from tests.test_maintenance_phases import install_phases, stop_after_iterations

URL = "https://hooks.example/services/private-path-token"
NOW = "2026-10-01T00:00:00.000Z"


def _warnings(*, near_cap: bool = False, at_cap: bool = False, expiring: int = 0) -> dict[str, Any]:
    entry = {"bucket": "write", "principal_id": "alice", "pending_items": 8, "limit": 9}
    return {
        "pending_cap_warning_percent": 80,
        "principals_near_cap": [{**entry, "at_cap": at_cap}] if near_cap else [],
        "expiry_warning_days": 7,
        "expiring_items": expiring,
        "expiring_by_bucket": {"write": expiring, "read": 0, "security": 0},
    }


async def test_webhook_posts_when_a_warning_starts_or_changes(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(url=URL, status_code=204, is_reusable=True)
    webhook = WarningWebhook(URL)

    assert await webhook.notify(_warnings(), NOW) is False
    assert await webhook.notify(_warnings(near_cap=True), NOW) is True
    # The same condition is not sent again; a change is.
    assert await webhook.notify(_warnings(near_cap=True), NOW) is False
    assert await webhook.notify(_warnings(near_cap=True, at_cap=True), NOW) is True
    assert await webhook.notify(_warnings(near_cap=True, at_cap=True, expiring=2), NOW) is True
    # A warning that ended and comes back is a new delivery.
    assert await webhook.notify(_warnings(), NOW) is False
    assert await webhook.notify(_warnings(expiring=2), NOW) is True

    requests = httpx_mock.get_requests()
    assert len(requests) == 4
    first = json.loads(requests[0].content)
    assert first == {
        "event": "quarantine_warning",
        "at": NOW,
        "warnings": _warnings(near_cap=True),
    }


async def test_unknown_writer_reserve_entry_has_no_principal(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(url=URL, status_code=200)
    reserve = {"bucket": "write", "unknown_writer": True, "pending_items": 1, "limit": 1}
    warnings = {**_warnings(), "principals_near_cap": [{**reserve, "at_cap": True}]}
    assert await WarningWebhook(URL).notify(warnings, NOW) is True


@pytest.mark.parametrize("failure", ["status", "transport"])
async def test_failed_delivery_is_retried_and_the_error_hides_the_url(
    httpx_mock: HTTPXMock, failure: str
) -> None:
    if failure == "status":
        httpx_mock.add_response(url=URL, status_code=500)
    else:
        httpx_mock.add_exception(httpx.ConnectError(f"cannot reach {URL}"))
    httpx_mock.add_response(url=URL, status_code=200)
    webhook = WarningWebhook(URL)
    warnings_value = _warnings(expiring=1)
    with pytest.raises(WarningWebhookError) as error:
        await webhook.notify(warnings_value, NOW)
    assert "private-path-token" not in str(error.value)
    assert error.value.__cause__ is None
    # The failed delivery was not recorded, so the next sweep sends it.
    assert await webhook.notify(_warnings(expiring=1), NOW) is True


async def test_no_webhook_without_a_url() -> None:
    assert warning_webhook("") is None
    admin = SimpleNamespace(warnings=AsyncMock())
    await notify_warnings(None, admin, NOW)
    admin.warnings.assert_not_awaited()


@pytest.mark.parametrize(
    "url",
    [
        "",
        "https://hooks.example/services/x?token=y",
        "http://127.0.0.1:9000/hook",
        "http://alerts:9000/hook",
    ],
)
def test_webhook_url_setting_accepts(url: str) -> None:
    _assert_warning_webhook(RouterSettings(QUARANTINE_WARNING_WEBHOOK_URL=url))


@pytest.mark.parametrize(
    "url",
    [
        "hooks.example/x",
        "ftp://hooks.example/x",
        "http://hooks.example/x",
        "https://user:secret@hooks.example/x",
        "https://hooks.example/a b",
        "https:///x",
    ],
)
def test_webhook_url_setting_refuses(url: str) -> None:
    router_settings = RouterSettings(QUARANTINE_WARNING_WEBHOOK_URL=url)
    with pytest.raises(RuntimeError, match="QUARANTINE_WARNING_WEBHOOK_URL") as error:
        _assert_warning_webhook(router_settings)
    assert "secret" not in str(error.value)


async def test_sweeper_sends_the_warnings_and_reports_a_failed_delivery(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    calls: list[str] = []
    runtime, _, failures = install_phases(monkeypatch, calls)
    runtime.admin = SimpleNamespace(warnings=AsyncMock(return_value=_warnings(expiring=1)))
    runtime.warning_webhook = SimpleNamespace(notify=AsyncMock())
    stop_after_iterations(monkeypatch, 1)
    with pytest.raises(asyncio.CancelledError):
        await runtime._sweep_loop(5, 1)
    runtime.warning_webhook.notify.assert_awaited_once()
    assert runtime.warning_webhook.notify.await_args.args[0] == _warnings(expiring=1)
    failures.assert_not_called()

    runtime.warning_webhook.notify.side_effect = WarningWebhookError("status 500")
    stop_after_iterations(monkeypatch, 1)
    with pytest.raises(asyncio.CancelledError):
        await runtime._sweep_loop(5, 1)
    failures.assert_called_once_with()
    records = [record for record in caplog.records if record.msg == "quarantine_sweeper_failed"]
    assert [record.maintenance_phase for record in records] == ["warning-webhook"]
    assert isinstance(runtime, app_module.Runtime)
