from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from memory_router import app as app_module
from memory_router import audit_sink as audit_sink_module
from memory_router.audit_sink import AuditSink, start_audit_sink
from memory_router.config import RouterSettings, _assert_warning_webhook
from memory_router.db import SqliteDatabase, initialize_schema
from memory_router.repository import QuarantineRepository, insert_event
from tests.test_crypto_db import keypair

URL = "https://audit.example/ingest?key=secret"
TOKEN = "sink-token"  # noqa: S105 - test credential.


@pytest.fixture
async def database(tmp_path: Path) -> AsyncIterator[SqliteDatabase]:
    db = SqliteDatabase(str(tmp_path / "audit.db"))
    await db.initialize()
    await initialize_schema(db)
    try:
        yield db
    finally:
        await db.close()


async def _record(db: SqliteDatabase, count: int, event_type: str = "approved") -> None:
    async with db.transaction() as tx:
        for index in range(count):
            at = f"2026-12-08T10:00:{index:02d}.000Z"
            await insert_event(tx, f"q{index}", event_type, at, {"n": index}, actor="owner")


async def _outbox(db: SqliteDatabase) -> list[str]:
    async with db.transaction() as tx:
        rows = await tx.fetchall("SELECT event_id FROM audit_outbox")
    return [str(row["event_id"]) for row in rows]


def _sink(
    db: SqliteDatabase, handler: Callable[[httpx.Request], httpx.Response]
) -> tuple[AuditSink, httpx.AsyncClient]:
    transport = httpx.MockTransport(handler)
    return AuditSink(db, URL, TOKEN, transport), httpx.AsyncClient(transport=transport)


async def _insert_and_roll_back(database: SqliteDatabase) -> None:
    async with database.transaction() as tx:
        await insert_event(tx, "q9", "approved", "2026-12-08T11:00:00.000Z")
        raise RuntimeError("roll back")


async def test_events_queue_only_while_the_sink_runs(database: SqliteDatabase) -> None:
    await _record(database, 1)
    assert await _outbox(database) == []

    database.audit_outbox = True
    await _record(database, 2)
    with pytest.raises(RuntimeError):
        await _insert_and_roll_back(database)
    assert len(await _outbox(database)) == 2


async def test_the_sink_posts_events_in_order_and_deletes_them(
    database: SqliteDatabase, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit_sink_module, "BATCH_SIZE", 2)
    database.audit_outbox = True
    await _record(database, 3)
    bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        assert request.headers["content-type"] == "application/json"
        bodies.append(json.loads(request.content))
        return httpx.Response(202)

    sink, client = _sink(database, handler)
    async with client:
        assert await sink.ship(client) is True
        assert await sink.ship(client) is False
        assert await sink.ship(client) is False
    events = [event for body in bodies for event in body["events"]]
    assert len(bodies) == 2
    assert [event["quarantine_id"] for event in events] == ["q0", "q1", "q2"]
    assert events[0]["event_type"] == "approved"
    assert events[0]["details"] == {"n": 0, "actor": "owner"}
    assert await _outbox(database) == []


def _unreachable(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError(f"cannot reach {request.url}")


@pytest.mark.parametrize(
    ("handler", "fields"),
    [
        (lambda _: httpx.Response(503), {"error_kind": "http", "upstream_status": 503}),
        (_unreachable, {"error_kind": "network"}),
    ],
)
async def test_a_failed_delivery_keeps_the_events_and_logs_no_url(
    database: SqliteDatabase,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    handler: Callable[[httpx.Request], httpx.Response],
    fields: dict[str, object],
) -> None:
    monkeypatch.setattr(audit_sink_module, "INTERVAL_SECONDS", 0.01)
    database.audit_outbox = True
    await _record(database, 1)
    sink = AuditSink(database, URL, None, httpx.MockTransport(handler))
    sink.start()
    while not [r for r in caplog.records if r.getMessage() == "audit_sink_failed"]:
        await asyncio.sleep(0.01)
    await sink.aclose()
    record = next(r for r in caplog.records if r.getMessage() == "audit_sink_failed")
    assert {key: getattr(record, key) for key in fields} == fields
    assert "secret" not in str(record.__dict__)
    assert len(await _outbox(database)) == 1


async def test_a_slow_receiver_ends_at_the_deadline(
    database: SqliteDatabase, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def handler(_: httpx.Request) -> httpx.Response:
        await asyncio.sleep(10)
        return httpx.Response(204)

    monkeypatch.setattr(audit_sink_module, "_TIMEOUT_SECONDS", 0.05)
    database.audit_outbox = True
    await _record(database, 1)
    sink = AuditSink(database, URL, None, httpx.MockTransport(handler))
    sink.start()
    while not [r for r in caplog.records if r.getMessage() == "audit_sink_failed"]:
        await asyncio.sleep(0.01)
    await sink.aclose()
    record = next(r for r in caplog.records if r.getMessage() == "audit_sink_failed")
    assert record.__dict__["error_kind"] == "timeout"


async def test_the_loop_drains_the_outbox(
    database: SqliteDatabase, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit_sink_module, "BATCH_SIZE", 2)
    monkeypatch.setattr(audit_sink_module, "INTERVAL_SECONDS", 0.01)
    sink = AuditSink(database, URL, None, httpx.MockTransport(lambda _: httpx.Response(200)))
    sink.start()
    await _record(database, 5)
    while await _outbox(database):
        await asyncio.sleep(0.01)
    await sink.aclose()


async def test_the_sink_starts_only_with_a_url(database: SqliteDatabase) -> None:
    assert start_audit_sink(RouterSettings(), database) is None
    assert database.audit_outbox is False
    settings = RouterSettings(
        MEMORY_ROUTER_AUDIT_SINK_URL=URL, MEMORY_ROUTER_AUDIT_SINK_TOKEN=TOKEN
    )
    sink = start_audit_sink(settings, database)
    assert sink is not None
    assert database.audit_outbox is True
    assert sink.headers["Authorization"] == f"Bearer {TOKEN}"
    await sink.aclose()


@pytest.mark.parametrize(
    "url", ["http://audit.example/ingest", "https://user:pass@audit.example/", "ftp://x/"]
)
def test_an_unsafe_sink_url_stops_startup(url: str) -> None:
    router_settings = RouterSettings(MEMORY_ROUTER_AUDIT_SINK_URL=url)
    with pytest.raises(RuntimeError, match="MEMORY_ROUTER_AUDIT_SINK_URL"):
        _assert_warning_webhook(router_settings)


async def test_startup_recovery_events_reach_the_outbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    queued: list[bool] = []

    async def recover(repository: QuarantineRepository, *_: object) -> None:
        queued.append(repository.db.audit_outbox)

    monkeypatch.setattr(app_module, "recover_interrupted", recover)
    settings = RouterSettings(
        QUARANTINE_DATABASE_URL=f"sqlite:{tmp_path / 'quarantine.db'}",
        QUARANTINE_PUBLIC_KEY=keypair()[0],
        QUARANTINE_SWEEP_INTERVAL_SECONDS=0,
        MEMORY_ROUTER_AUDIT_SINK_URL=URL,
    )
    runtime = app_module.Runtime(settings)
    await runtime.start()
    try:
        assert queued == [True]
        assert runtime.audit_sink is not None
    finally:
        await runtime.stop()
    assert runtime.audit_sink is None
