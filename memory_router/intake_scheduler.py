"""The in-service scheduler of pull sources (#1028).

Each replica runs this loop. A source runs only on the replica that claims its
lease in the database, so one run per source happens at a time. The next run
is the next cron time plus a random jitter; a failed run backs off
exponentially, but never past the next cron time.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import secrets
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from croniter import croniter
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from . import metrics
from .db import Database
from .intake_config import PullSource
from .intake_pipeline import IntakePipeline
from .intake_retain import PULL_PREFIX
from .intake_sync import SourceSync, SyncResult
from .intake_web import TIMEOUT
from .logging import log_event
from .timestamps import iso_format, parse_iso

TICK_SECONDS = 30.0
LEASE = timedelta(hours=1)
# A run ends before its lease does, so no other replica starts the same source meanwhile.
RUN_SECONDS = 50 * 60
BACKOFF = timedelta(minutes=5)
_LOG = logging.getLogger("memory_router.intake")


def next_run(source: PullSource, at: datetime, failures: int) -> datetime:
    scheduled: datetime = croniter(source.schedule, at).get_next(datetime)
    scheduled += timedelta(seconds=secrets.randbelow(source.jitter_seconds + 1))
    if failures == 0:
        return scheduled
    return min(at + BACKOFF * (1 << min(failures - 1, 16)), scheduled)


class PullScheduler:
    def __init__(
        self,
        sources: list[PullSource],
        db: Database,
        intake_key: X25519PublicKey,
        pipeline: IntakePipeline,
    ) -> None:
        self.sources = {source.id: source for source in sources}
        self.db = db
        self.intake_key = intake_key
        self.pipeline = pipeline
        self._wake = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._client: httpx.AsyncClient | None = None

    def start(self) -> None:
        # The fetcher follows redirects itself, only to allowed origins.
        self._client = httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False)
        self._task = asyncio.create_task(self._loop())

    async def aclose(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _loop(self) -> None:
        while True:
            try:
                await self.run_due()
            except Exception as exc:  # noqa: BLE001 - the loop logs and retries on the next tick
                log_event(_LOG, "warning", "intake_sync_failed", reason="scheduler", error=exc)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), TICK_SECONDS)
            self._wake.clear()

    async def run_due(self) -> None:
        for source in self.sources.values():
            if (claim := await self._claim(source.id)) is not None:
                await self._run(source, *claim)

    async def sync_now(self, source_id: str) -> bool:
        """Make the source due now; False for an unknown source."""
        if source_id not in self.sources:
            return False
        await self._ensure(source_id)
        async with self.db.transaction() as tx:
            await tx.execute(
                "UPDATE intake_pull_sources SET next_run_at=? WHERE source_id=?",
                (iso_format(datetime.now(UTC)), source_id),
            )
        self._wake.set()
        return True

    async def status(self) -> list[dict[str, Any]]:
        async with self.db.transaction() as tx:
            rows = {
                str(row["source_id"]): row
                for row in await tx.fetchall("SELECT * FROM intake_pull_sources")
            }
            held = {
                str(row["source_id"]): int(row["held"])
                for row in await tx.fetchall(
                    "SELECT source_id, COUNT(*) AS held FROM intake_documents "
                    "WHERE status='pending_review' AND document_id LIKE ? "
                    "GROUP BY source_id",
                    (f"{PULL_PREFIX}%",),
                )
            }
        return [
            _status(source, rows.get(source.id), held.get(source.id, 0))
            for source in self.sources.values()
        ]

    async def _ensure(self, source_id: str) -> None:
        async with self.db.transaction() as tx:
            await tx.execute(
                "INSERT INTO intake_pull_sources(source_id, next_run_at, failures) VALUES(?,?,0) "
                "ON CONFLICT(source_id) DO NOTHING",
                (source_id, iso_format(datetime.now(UTC))),
            )

    async def _claim(self, source_id: str) -> tuple[int | None, int] | None:
        """The lease of a due source: its last listed count and its failure count."""
        await self._ensure(source_id)
        now = datetime.now(UTC)
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "UPDATE intake_pull_sources SET lease_until=? WHERE source_id=? "
                "AND (lease_until IS NULL OR lease_until<?) AND next_run_at<=? "
                "RETURNING listed, failures",
                (iso_format(now + LEASE), source_id, iso_format(now), iso_format(now)),
            )
        if row is None:
            return None
        return (None if row["listed"] is None else int(row["listed"])), int(row["failures"])

    async def _run(self, source: PullSource, listed: int | None, failures: int) -> None:
        if self._client is None:
            raise RuntimeError("the pull scheduler runs a source before start()")
        sync = SourceSync(source, self.db, self.intake_key, self.pipeline, self._client)
        try:
            async with asyncio.timeout(RUN_SECONDS):
                result = await sync.run(listed)
        except TimeoutError:
            result = SyncResult(error="the run took longer than 50 minutes")
        except Exception:
            result = SyncResult(error="the run stopped unexpectedly")
            await self._record(source, result, listed, failures)
            raise
        await self._record(source, result, listed, failures)
        counts = result.counts
        if counts.added or counts.updated:
            self.pipeline.wake()

    async def _record(
        self, source: PullSource, result: SyncResult, listed: int | None, failures: int
    ) -> None:
        now = datetime.now(UTC)
        failed = result.outcome == "failed"
        failures = failures + 1 if failed else 0
        if result.error is None:
            # A failed or shrunken listing keeps the last count, so the guard holds next run.
            listed = result.counts.listed
        async with self.db.transaction() as tx:
            await tx.execute(
                "UPDATE intake_pull_sources SET lease_until=NULL, next_run_at=?, last_run_at=?, "
                "last_outcome=?, last_error=?, last_counts=?, listed=?, failures=? "
                "WHERE source_id=?",
                (
                    iso_format(next_run(source, now, failures)),
                    iso_format(now),
                    result.outcome,
                    result.error,
                    result.summary(),
                    listed,
                    failures,
                    source.id,
                ),
            )
        metrics.record_intake_sync(source.id, result.outcome, asdict(result.counts))
        if result.outcome == "ok":
            log_event(_LOG, "info", "intake_sync_completed", source=source.id, outcome="ok")
        else:
            log_event(
                _LOG, "warning", "intake_sync_failed", source=source.id, outcome=result.outcome
            )


def _status(source: PullSource, row: dict[str, Any] | None, held: int) -> dict[str, Any]:
    row = row or {}
    counts = json.loads(row["last_counts"]) if row.get("last_counts") else None
    running = bool(row.get("lease_until")) and parse_iso(str(row["lease_until"])) > datetime.now(
        UTC
    )
    return {
        "source_id": source.id,
        "adapter": source.adapter,
        "bank": source.bank,
        "schedule": source.schedule,
        "running": running,
        "next_run_at": row.get("next_run_at"),
        "last_run_at": row.get("last_run_at"),
        "last_outcome": row.get("last_outcome"),
        "last_error": row.get("last_error"),
        "last_counts": counts,
        "held": held,
    }
