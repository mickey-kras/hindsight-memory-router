"""Optional webhook for the quarantine warnings: a principal near its cap, or items near expiry."""

from __future__ import annotations

from typing import Any

import httpx

from .canonical import canonical_json

_TIMEOUT_SECONDS = 5.0


def _state(warnings: dict[str, Any]) -> str | None:
    """The conditions a delivery reports, or None when no warning is active."""
    near_cap = sorted(
        [str(entry["bucket"]), str(entry.get("principal_id", "")), bool(entry["at_cap"])]
        for entry in warnings["principals_near_cap"]
    )
    if not near_cap and not warnings["expiring_items"]:
        return None
    return canonical_json({"near_cap": near_cap, "expiring": warnings["expiring_by_bucket"]})


class WarningWebhookError(RuntimeError):
    """A delivery failed. The message has the cause and never the URL."""


class WarningWebhook:
    """Posts the warnings when they start or change. The memory is for one router process."""

    def __init__(self, url: str) -> None:
        self.url = url
        self._delivered: str | None = None

    async def notify(self, warnings: dict[str, Any], at: str) -> bool:
        state = _state(warnings)
        if state is None or state == self._delivered:
            # A warning that ended is forgotten, so its return is a new delivery.
            self._delivered = state
            return False
        body = {"event": "quarantine_warning", "at": at, "warnings": warnings}
        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS) as client:
                status = (await client.post(self.url, json=body)).status_code
        except httpx.HTTPError as exc:
            # The URL can hold a secret, so the error does not carry the httpx message.
            raise WarningWebhookError(type(exc).__name__) from None
        if not 200 <= status < 300:
            raise WarningWebhookError(f"status {status}")
        self._delivered = state
        return True


def warning_webhook(url: str) -> WarningWebhook | None:
    return WarningWebhook(url) if url else None


async def notify_warnings(webhook: WarningWebhook | None, admin: Any, at: str) -> None:
    if webhook is not None and admin is not None:
        await webhook.notify(await admin.warnings(at), at)
