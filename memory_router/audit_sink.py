"""Copy each audit event to an HTTP sink off the router host (#1027).

insert_event writes a copy of each event to audit_outbox in the same
transaction, so only committed events leave. This loop posts the copies
in order and deletes them after a 2xx answer. Delivery is at least once:
a receiver drops repeats by event_id.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import httpx

from .config import RouterSettings, secret_value
from .db import Database, Tx
from .lifecycle import stop_task
from .logging import log_event

_LOG = logging.getLogger("memory_router.audit_sink")
BATCH_SIZE = 100
INTERVAL_SECONDS = 5.0
MAX_INTERVAL_SECONDS = 300.0
_TIMEOUT_SECONDS = 10.0
_SELECT = "SELECT event_id, event FROM audit_outbox ORDER BY occurred_at, event_id LIMIT ?"


async def queue_audit_event(
    tx: Tx, event_id: str, quarantine_id: str, at: str, event_type: str, details: dict[str, Any]
) -> None:
    event = {
        "event_id": event_id,
        "quarantine_id": quarantine_id,
        "occurred_at": at,
        "event_type": event_type,
        "details": details,
    }
    await tx.execute(
        "INSERT INTO audit_outbox(event_id,occurred_at,event) VALUES(?,?,?)",
        (event_id, at, json.dumps(event, separators=(",", ":"))),
    )


class AuditSink:
    def __init__(
        self,
        db: Database,
        url: str,
        token: str | None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.db = db
        self.url = url
        self.headers = {"Content-Type": "application/json"}
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        self.transport = transport
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        self.db.audit_outbox = True
        self._task = asyncio.create_task(self._run())

    async def aclose(self) -> None:
        if self._task is not None:
            await stop_task(self._task)

    async def _run(self) -> None:
        delay = INTERVAL_SECONDS
        async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS, transport=self.transport) as client:
            while True:
                try:
                    while await self.ship(client):
                        # A full batch went out: yield to other tasks before the next one.
                        await asyncio.sleep(0)
                    delay = INTERVAL_SECONDS
                except Exception as exc:
                    _log_failure(exc)
                    delay = min(delay * 2, MAX_INTERVAL_SECONDS)
                await asyncio.sleep(delay)

    async def ship(self, client: httpx.AsyncClient) -> bool:
        """Send one batch. True when a full batch went out, so more can wait."""
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(_SELECT, (BATCH_SIZE,))
        if not rows:
            return False
        body = '{"events":[' + ",".join(str(row["event"]) for row in rows) + "]}"
        async with asyncio.timeout(_TIMEOUT_SECONDS):
            response = await client.post(self.url, content=body, headers=self.headers)
        response.raise_for_status()
        async with self.db.transaction() as tx:
            for row in rows:
                await tx.execute("DELETE FROM audit_outbox WHERE event_id=?", (row["event_id"],))
        return len(rows) == BATCH_SIZE


def _log_failure(exc: Exception) -> None:
    """Log without the URL or the response body: either can hold a secret."""
    fields: dict[str, object] = {"error_kind": "storage"}
    if isinstance(exc, TimeoutError):
        fields["error_kind"] = "timeout"
    elif isinstance(exc, httpx.HTTPStatusError):
        fields.update(error_kind="http", upstream_status=exc.response.status_code)
    elif isinstance(exc, httpx.HTTPError):
        fields["error_kind"] = "network"
    log_event(_LOG, "warning", "audit_sink_failed", error=exc, **fields)


def start_audit_sink(settings: RouterSettings, db: Database) -> AuditSink | None:
    if not settings.audit_sink_url:
        return None
    sink = AuditSink(db, settings.audit_sink_url, secret_value(settings.audit_sink_token))
    sink.start()
    return sink
