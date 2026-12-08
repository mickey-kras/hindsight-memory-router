"""Optional webhook that tells the owner about a new connector approval and its first token use."""

from __future__ import annotations

import asyncio
import logging

import httpx

from .logging import log_event
from .timestamps import iso_now

_LOG = logging.getLogger("memory_router.edge_webhook")
_TIMEOUT_SECONDS = 5.0


class EdgeWebhook:
    """Posts each event in the background, so a slow receiver never delays a connector."""

    def __init__(self, url: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.url = url
        # Tests replace the transport; production uses the default one.
        self.transport = transport
        self._tasks: set[asyncio.Task[None]] = set()

    def send(self, event: str, details: dict[str, str]) -> None:
        task = asyncio.create_task(self._post({"event": event, "at": iso_now(), **details}))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def aclose(self) -> None:
        """Wait for the deliveries in flight; each one ends within the total timeout."""
        await asyncio.gather(*self._tasks)

    async def _post(self, body: dict[str, str]) -> None:
        try:
            # The httpx timeout limits each network operation; this one limits the whole delivery.
            async with (
                asyncio.timeout(_TIMEOUT_SECONDS),
                httpx.AsyncClient(timeout=_TIMEOUT_SECONDS, transport=self.transport) as c,
            ):
                status = (await c.post(self.url, json=body)).status_code
        except TimeoutError as exc:
            log_event(_LOG, "warning", "edge_webhook_failed", error_kind="timeout", error=exc)
            return
        except httpx.HTTPError as exc:
            # The URL can hold a secret, so the log has the error type and never the URL.
            log_event(_LOG, "warning", "edge_webhook_failed", error_kind="network", error=exc)
            return
        if not 200 <= status < 300:
            log_event(
                _LOG, "warning", "edge_webhook_failed", error_kind="http", upstream_status=status
            )


def edge_webhook(url: str) -> EdgeWebhook | None:
    return EdgeWebhook(url) if url else None
