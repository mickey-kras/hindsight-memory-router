from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import get_args
from unittest.mock import AsyncMock

import httpx
import pytest
from pytest_httpx import HTTPXMock

from memory_router import __main__ as main_module
from memory_router import app as app_module
from memory_router import db as db_module
from memory_router.db import SqliteDatabase, initialize_schema
from memory_router.envelope import QuarantineReason
from memory_router.errors import HttpError
from memory_router.hindsight import HindsightGateway, HindsightGatewayError
from memory_router.maintenance import (
    cleanup,
    cleanup_params,
    preview_cleanup,
    prune_events_before,
    sweep_expired,
)
from memory_router.repository import QuarantineRepository
from memory_router.timestamps import parse_iso
from tests.fakes import (
    TxContext,
)


@pytest.mark.asyncio
async def test_hindsight_gateway_success_and_error_paths(httpx_mock: HTTPXMock) -> None:
    with pytest.raises(RuntimeError):
        HindsightGateway("http://x", None, 0)
    gateway = HindsightGateway("http://x/", "key", 100)

    healthy = {"status": "healthy", "database": "connected"}
    httpx_mock.add_response(url="http://x/health", json=healthy)
    assert await gateway.health() == healthy
    request = httpx_mock.get_request(url="http://x/health")
    assert request is not None
    assert request.headers["authorization"] == "Bearer key"

    version = {
        "api_version": "0.9.0",
        "features": {
            "observations": True,
            "mcp": True,
            "worker": True,
            "bank_config_api": True,
            "bank_llm_health": True,
            "file_upload_api": True,
            "document_export_api": True,
            "document_import_api": True,
            "audit_log": True,
            "llm_trace": True,
            "store_document_text": True,
        },
    }
    httpx_mock.add_response(url="http://x/version", json=version)
    assert await gateway.version() == {
        "api_version": "0.9.0",
        "features": {
            "observations": True,
            "mcp": False,
            "worker": True,
            "bank_config_api": True,
            "bank_llm_health": False,
            "file_upload_api": False,
            "document_export_api": False,
            "document_import_api": False,
            "audit_log": True,
            "llm_trace": True,
            "store_document_text": True,
        },
    }

    httpx_mock.add_response(url="http://x/v1/default/banks/a%2Fb/memories", json={"ok": True})
    await gateway.retain("a/b", {"items": []})
    request = httpx_mock.get_request(url="http://x/v1/default/banks/a%2Fb/memories")
    assert request is not None
    assert request.url.path.endswith("/a/b/memories")
    assert "%2F" in str(request.url)

    recall_url = "http://x/v1/default/banks/main/memories/recall"
    httpx_mock.add_response(url=recall_url, json={"results": [{"id": "1", "text": "x"}]})
    assert (await gateway.recall("main", {"query": "x"}))["results"][0]["text"] == "x"

    httpx_mock.add_response(url=recall_url, json={"bad": True})
    with pytest.raises(HindsightGatewayError) as invalid_schema:
        await gateway.recall("main", {"query": "x"})
    assert invalid_schema.value.code == "hindsight_invalid_response"

    httpx_mock.add_response(url="http://x/health", status_code=500, json={})
    with pytest.raises(HindsightGatewayError) as http_error:
        await gateway.health()
    assert http_error.value.upstream_status == 500

    httpx_mock.add_exception(httpx.ReadTimeout("late"), url="http://x/health")
    with pytest.raises(HindsightGatewayError) as timeout:
        await gateway.health()
    assert timeout.value.status == 504

    httpx_mock.add_exception(httpx.ConnectError("down"), url="http://x/health")
    with pytest.raises(HindsightGatewayError) as network:
        await gateway.health()
    assert network.value.code == "hindsight_unavailable"

    httpx_mock.add_response(url="http://x/health", content=b"")
    with pytest.raises(HindsightGatewayError) as empty_health:
        await gateway.health()
    assert empty_health.value.code == "hindsight_invalid_response"

    httpx_mock.add_response(
        url="http://x/health", content=b"not-json", headers={"content-type": "application/json"}
    )
    with pytest.raises(HindsightGatewayError) as malformed:
        await gateway.health()
    assert malformed.value.code == "hindsight_invalid_response"

    invalidate_url = "http://x/v1/default/banks/a%2Fb/memories/m%2F1"
    httpx_mock.add_response(url=invalidate_url, json={"ok": True})
    await gateway.invalidate_memory("a/b", "m/1", "reason")
    request = httpx_mock.get_request(url=invalidate_url)
    assert request is not None
    assert "%2F" in str(request.url)

    await gateway.close()


def test_hindsight_error_details_variants() -> None:
    for kind, status in (
        ("timeout", 504),
        ("http", 502),
        ("invalid-response", 502),
        ("network", 502),
    ):
        err = HindsightGatewayError(
            kind, upstream_status=503, operation="x", method="GET", timeout_ms=1
        )  # type: ignore[arg-type]
        assert err.status == status
        assert err.details()["upstream_status"] == 503


class Tx:
    audit_outbox = False

    def select_for_update(self, sql: str) -> str:
        return sql + " FOR UPDATE" if self.dialect == "postgres" else sql

    def __init__(
        self,
        *,
        dialect: str = "sqlite",
        one: dict[str, object] | None = None,
        many: list[dict[str, object]] | None = None,
    ) -> None:
        self.dialect = dialect
        self.one = one
        self.many = list(many or [])
        self.calls: list[tuple[str, object]] = []

    async def fetchone(self, sql: str, params: object = None) -> dict[str, object] | None:
        self.calls.append((sql, params))
        return self.one

    async def fetchall(self, sql: str, params: object = None) -> list[dict[str, object]]:
        self.calls.append((sql, params))
        return self.many

    async def execute(self, sql: str, params: object = None) -> None:
        self.calls.append((sql, params))


class Repo:
    def __init__(self, tx: Tx) -> None:
        self.db = SimpleNamespace(transaction=lambda: TxContext(tx))


def test_cleanup_params_validation() -> None:
    where, params = cleanup_params("pending", ["auth_failed"], "2020-01-01T00:00:00Z")
    assert where == "status IN ('pending','postponed') AND reason IN (?) AND created_at < ?"
    assert params == ["auth_failed", "2020-01-01T00:00:00.000Z"]

    where, params = cleanup_params("all", None, None)
    assert where == (
        "(status NOT IN ('review_in_progress','review_side_effect_started',"
        "'review_side_effect_completed','reviewed_allowed','reviewed_blocked') OR (kind='blocked_content' AND status='reviewed_allowed'))"
    )
    assert params == []

    with pytest.raises(HttpError) as invalid_scope:
        cleanup_params("bad", None, None)
    assert invalid_scope.value.status == 400

    with pytest.raises(HttpError) as invalid_reasons:
        cleanup_params("all", "a", None)  # type: ignore[arg-type]
    assert invalid_reasons.value.status == 400

    with pytest.raises(HttpError) as invalid_reason_item:
        cleanup_params("all", ["a", 1], None)  # type: ignore[list-item]
    assert invalid_reason_item.value.status == 400

    reasons = list(get_args(QuarantineReason))[:7]
    where, params = cleanup_params("all", reasons, None)
    assert where == (
        "(status NOT IN ('review_in_progress','review_side_effect_started',"
        "'review_side_effect_completed','reviewed_allowed','reviewed_blocked') OR (kind='blocked_content' AND status='reviewed_allowed')) "
        "AND reason IN (?,?,?,?,?,?,?)"
    )
    assert params == reasons


@pytest.mark.asyncio
async def test_maintenance_preview_cleanup_and_prune() -> None:
    tx = Tx(one={"count": 2, "encrypted_bytes": 9})
    assert await preview_cleanup(Repo(tx), "pending", None, None) == {
        "count": 2,
        "encrypted_bytes": 9,
    }

    rows = [
        {"quarantine_id": "a", "encrypted_bytes": 4},
        {"quarantine_id": "b", "encrypted_bytes": 5},
    ]
    tx = Tx(many=rows)
    assert await cleanup(Repo(tx), "all", ["auth_failed"], None, 2, "now") == {
        "count": 2,
        "encrypted_bytes": 9,
    }
    assert any("DELETE FROM quarantine_items" in sql for sql, _ in tx.calls)
    repo_2 = Repo(Tx(many=rows))
    with pytest.raises(Exception) as changed:
        await cleanup(repo_2, "all", None, None, 1, "now")
    assert getattr(changed.value, "code", None) == "quarantine_cleanup_changed"

    events = [{"event_id": "1"}, {"event_id": "2"}]
    assert await prune_events_before(Repo(Tx(many=events)), "old", "now") == 2
    assert await prune_events_before(Repo(Tx(many=[])), "old", "now") == 0


@pytest.fixture
async def sweep_repository() -> AsyncIterator[QuarantineRepository]:
    database = SqliteDatabase(":memory:")
    await database.initialize()
    try:
        await initialize_schema(database)
        yield QuarantineRepository(database)
    finally:
        await database.close()


@pytest.mark.asyncio
async def test_sweep_expired_deletes_only_expired_reviewable_items_and_audits_each(
    sweep_repository: QuarantineRepository,
) -> None:
    at = "2026-01-02T00:00:00.000Z"
    past = "2026-01-01T00:00:00.000Z"
    future = "2026-01-03T00:00:00.000Z"
    expired = {
        "pending_expired": past,
        "postponed_expired": past,
        "pending_boundary": at,
        "postponed_boundary": at,
    }
    survivors: list[tuple[str, str, str | None]] = [
        ("pending_future", "pending", future),
        ("postponed_future", "postponed", future),
        ("pending_no_expiry", "pending", None),
        ("postponed_no_expiry", "postponed", None),
        ("review_in_progress", "review_in_progress", past),
        ("review_side_effect_started", "review_side_effect_started", past),
        ("review_side_effect_completed", "review_side_effect_completed", past),
        ("reviewed_allowed", "reviewed_allowed", past),
        ("reviewed_blocked", "reviewed_blocked", past),
    ]
    rows = [
        ("pending_expired", "pending", past),
        ("postponed_expired", "postponed", past),
        ("pending_boundary", "pending", at),
        ("postponed_boundary", "postponed", at),
        *survivors,
    ]
    async with sweep_repository.db.transaction() as tx:
        for quarantine_id, status, expires_at in rows:
            await tx.execute(
                "INSERT INTO quarantine_items "
                "(quarantine_id, created_at, updated_at, kind, reason, sha256, status, expires_at) "
                "VALUES (?, ?, ?, 'retain_request', 'suspicious_content', 'abc', ?, ?)",
                (quarantine_id, past, past, status, expires_at),
            )

    assert await sweep_expired(sweep_repository, at) == len(expired)
    async with sweep_repository.db.transaction() as tx:
        remaining = await tx.fetchall(
            "SELECT quarantine_id, status, expires_at FROM quarantine_items ORDER BY quarantine_id"
        )
        events = await tx.fetchall(
            "SELECT quarantine_id, occurred_at, event_type, details "
            "FROM quarantine_events ORDER BY quarantine_id"
        )

    assert remaining == [
        {"quarantine_id": quarantine_id, "status": status, "expires_at": expires_at}
        for quarantine_id, status, expires_at in sorted(survivors)
    ]
    assert [{**event, "details": json.loads(event["details"])} for event in events] == [
        {
            "quarantine_id": quarantine_id,
            "occurred_at": at,
            "event_type": "cleanup",
            "details": {"reason": "expired", "expires_at": expires_at},
        }
        for quarantine_id, expires_at in sorted(expired.items())
    ]

    assert await sweep_expired(sweep_repository, at) == 0
    async with sweep_repository.db.transaction() as tx:
        assert (
            await tx.fetchall(
                "SELECT quarantine_id, occurred_at, event_type, details "
                "FROM quarantine_events ORDER BY quarantine_id"
            )
            == events
        )


@pytest.mark.asyncio
async def test_sweep_expired_locks_selected_postgres_rows() -> None:
    tx = Tx(dialect="postgres", many=[{"quarantine_id": "a", "expires_at": "old"}])

    assert await sweep_expired(Repo(tx), "now") == 1

    query, params = tx.calls[0]
    assert query.endswith(" FOR UPDATE")
    assert params == ("now", 1000)


@pytest.mark.asyncio
async def test_prune_events_exports_rows_before_deleting(tmp_path: Path) -> None:
    rows = [
        {
            "event_id": "1",
            "quarantine_id": "q1",
            "occurred_at": "2026-01-01T00:00:00Z",
            "event_type": "quarantined",
            "details": '{"kind":"retain_request"}',
        },
        {
            "event_id": "2",
            "quarantine_id": "q1",
            "occurred_at": "2026-01-02T00:00:00Z",
            "event_type": "cleanup",
            "details": "{}",
        },
    ]
    export_path = tmp_path / "events.jsonl"
    tx = Tx(many=rows)
    assert await prune_events_before(Repo(tx), "old", "now", str(export_path)) == 2
    exported = [json.loads(line) for line in export_path.read_text(encoding="utf-8").splitlines()]
    assert exported == rows
    assert sum("DELETE FROM quarantine_events" in sql for sql, _ in tx.calls) == 2

    failing_tx = Tx(many=rows)
    missing = tmp_path / "missing" / "events.jsonl"
    repo_3 = Repo(failing_tx)
    str_value = str(missing)
    with pytest.raises(OSError):
        await prune_events_before(repo_3, "old", "now", str_value)
    assert not any("DELETE FROM quarantine_events" in sql for sql, _ in failing_tx.calls)


def test_app_scope_and_now() -> None:
    assert app_module._scope("GET", "/x") == "read"
    assert app_module._scope("POST", "/admin/quarantine/cleanup") == "cleanup"
    assert app_module._scope("POST", "/x") == "review"
    assert app_module.iso_now().endswith("Z")


def test_parse_iso_accepts_z_suffix_and_numeric_offsets() -> None:
    expected = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    assert parse_iso("2026-01-01T00:00:00.000Z") == expected
    assert parse_iso("2026-01-01T02:00:00.000+02:00") == expected


def test_main_runs_uvicorn(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MEMORY_ROUTER_PORT", "8891")
    monkeypatch.setenv("MEMORY_ROUTER_HOST", "192.0.2.10")
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def fake_run(*args: object, **kwargs: object) -> None:
        calls.append((args, kwargs))

    monkeypatch.setattr(main_module.uvicorn, "run", fake_run)
    main_module.main()
    assert calls == [
        (
            (main_module.app,),
            {
                "host": "192.0.2.10",
                "port": 8891,
                "access_log": False,
                "log_config": None,
                "log_level": "info",
            },
        )
    ]


def test_main_preserves_structured_startup_failure_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    failure = RuntimeError("configuration secret")
    events: list[tuple[tuple[object, ...], dict[str, object]]] = []
    monkeypatch.setattr(main_module, "configure_logging", lambda: None)
    monkeypatch.setattr(main_module, "load_settings", lambda: (_ for _ in ()).throw(failure))
    monkeypatch.setattr(
        main_module,
        "log_event",
        lambda *args, **kwargs: events.append((args, kwargs)),
    )

    with pytest.raises(SystemExit) as exited:
        main_module.main()

    assert exited.value.code == 3
    assert events == [
        (
            (main_module.logger, "error", "application_start_failed"),
            {
                "operation": "startup",
                "error_kind": "unexpected",
                "error": failure,
                "outcome": "failed",
            },
        )
    ]


def test_runtime_configure_validates_and_applies_request_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MEMORY_ROUTER_MAX_BODY_BYTES", "2048")
    monkeypatch.setenv("MEMORY_ROUTER_ALLOW_ANONYMOUS", "true")
    settings = app_module.load_settings()
    runtime = app_module.Runtime()

    runtime.configure(settings)

    assert runtime.max_body_bytes == 2048
    assert runtime.allow_anonymous is True

    invalid = settings.model_copy()
    invalid.memory_router_max_body_bytes = 0
    with pytest.raises(RuntimeError, match="MEMORY_ROUTER_MAX_BODY_BYTES must be >= 1"):
        runtime.configure(invalid)


def test_scanner_concurrency_defaults_to_four(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MEMORY_ROUTER_SCANNER_CONCURRENCY", raising=False)

    runtime = app_module.Runtime(app_module.load_settings())

    assert runtime.scanner_concurrency == 4


@pytest.mark.parametrize("value", ["1", "4", "16"])
def test_scanner_concurrency_accepts_supported_range(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("MEMORY_ROUTER_SCANNER_CONCURRENCY", value)

    runtime = app_module.Runtime(app_module.load_settings())

    assert runtime.scanner_concurrency == int(value)


@pytest.mark.parametrize("value", ["0", "17", "-1", "1.5", "four", "true"])
def test_scanner_concurrency_rejects_invalid_values_at_startup(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("MEMORY_ROUTER_SCANNER_CONCURRENCY", value)

    with pytest.raises(RuntimeError, match="MEMORY_ROUTER_SCANNER_CONCURRENCY must be"):
        app_module.load_settings()


@pytest.mark.asyncio
async def test_runtime_start_uses_dedicated_postgres_rate_limit_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QUARANTINE_DATABASE_URL", "postgresql://db")
    monkeypatch.setenv("QUARANTINE_SWEEP_INTERVAL_SECONDS", "0")
    monkeypatch.setenv("MEMORY_ROUTER_DEPLOYMENT_MODE", "cluster")
    monkeypatch.setenv("MEMORY_ROUTER_EXTERNAL_ADMIN_RATE_LIMIT", "true")
    monkeypatch.setattr(app_module, "assert_no_private_key_environment", lambda: None)
    monkeypatch.setattr(app_module, "assert_auth_environment", lambda _: None)

    primary_db = SimpleNamespace(dialect="postgres", close=AsyncMock())
    create_database = AsyncMock(return_value=primary_db)
    validate_storage = AsyncMock()
    recover_interrupted = AsyncMock()
    repository = SimpleNamespace(close=AsyncMock())
    monkeypatch.setattr(db_module, "create_database", create_database)
    monkeypatch.setattr(app_module, "validate_storage", validate_storage)
    monkeypatch.setattr(app_module, "recover_interrupted", recover_interrupted)
    monkeypatch.setattr(app_module, "start_hardware_key_mode", AsyncMock(return_value=None))
    monkeypatch.setattr(app_module, "start_oauth", AsyncMock(return_value=None))
    monkeypatch.setattr(app_module, "QuarantineRepository", lambda database: repository)

    rate_db = SimpleNamespace(initialize=AsyncMock(), close=AsyncMock())
    postgres_database_calls: list[tuple[str, int]] = []

    def postgres_database(database_url: str, *, max_size: int = 5) -> object:
        postgres_database_calls.append((database_url, max_size))
        return rate_db

    rate_limiter = SimpleNamespace(initialize=AsyncMock())
    monkeypatch.setattr(db_module, "PostgresDatabase", postgres_database)
    monkeypatch.setattr(db_module, "PostgresRateLimiter", lambda database: rate_limiter)
    concurrency_limiter = SimpleNamespace(initialize=AsyncMock())
    monkeypatch.setattr(
        db_module, "PostgresConcurrencyLimiter", lambda database: concurrency_limiter
    )

    store = SimpleNamespace(capacity=None)
    hindsight = SimpleNamespace(close=AsyncMock())
    registry = SimpleNamespace(writers={})
    hindsight_limits = object()
    policy = object()
    admin = object()
    auditor = object()
    hindsight_limiter_calls: list[object] = []

    monkeypatch.setattr(app_module, "QuarantineStore", lambda *args: store)
    monkeypatch.setattr(app_module, "HindsightGateway", lambda *args: hindsight)
    monkeypatch.setattr(app_module, "load_registry", lambda path: registry)

    def make_hindsight_limits(config: object, limiter: object) -> object:
        hindsight_limiter_calls.append(limiter)
        return hindsight_limits

    monkeypatch.setattr(app_module, "HindsightLimits", make_hindsight_limits)
    monkeypatch.setattr(app_module, "RouterPolicy", lambda *args: policy)
    monkeypatch.setattr(app_module, "QuarantineAdminService", lambda *args: admin)
    monkeypatch.setattr(app_module, "AuthFailureAuditor", lambda value: auditor)

    runtime = app_module.Runtime()
    await runtime.start()

    create_database.assert_awaited_once_with("postgresql://db")
    validate_storage.assert_awaited_once_with(primary_db, "postgresql://db")
    recover_interrupted.assert_awaited_once()
    assert postgres_database_calls == [("postgresql://db", 5)]
    rate_db.initialize.assert_awaited_once()
    rate_limiter.initialize.assert_awaited_once()
    concurrency_limiter.initialize.assert_awaited_once()
    assert runtime.database is primary_db
    assert runtime.rate_limit_database is rate_db
    assert runtime.quarantine_limiter is rate_limiter
    assert runtime.admin_limiter is rate_limiter
    assert runtime.auth_limiter is rate_limiter
    assert runtime.principal_limiter is rate_limiter
    assert runtime.principal_concurrency_limiter is concurrency_limiter
    assert hindsight_limiter_calls == [rate_limiter]
    assert runtime.hindsight is hindsight
    assert runtime.policy is policy
    assert runtime.admin is admin
    assert runtime.auditor is auditor
    assert runtime.sweeper is None

    await runtime.stop()
    hindsight.close.assert_awaited_once()
    rate_db.close.assert_awaited_once()
    repository.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_runtime_stop_cancels_sweeper_and_closes_resources() -> None:
    runtime = app_module.Runtime()
    blocker = asyncio.Event()

    async def wait_forever() -> None:
        await blocker.wait()

    runtime.sweeper = sweeper = asyncio.create_task(wait_forever())
    runtime.hindsight = hindsight = SimpleNamespace(close=AsyncMock())
    runtime.repository = repository = SimpleNamespace(close=AsyncMock())

    await runtime.stop()

    assert sweeper.cancelled()
    hindsight.close.assert_awaited_once()
    repository.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_runtime_stop_propagates_external_cancellation() -> None:
    runtime = app_module.Runtime()
    cleanup_started = asyncio.Event()
    cleanup_release = asyncio.Event()

    async def sweep() -> None:
        try:
            await asyncio.Event().wait()
        finally:
            cleanup_started.set()
            await cleanup_release.wait()

    runtime.sweeper = asyncio.create_task(sweep())
    stop_task = asyncio.create_task(runtime.stop())
    await cleanup_started.wait()

    stop_task.cancel()
    cleanup_release.set()
    with pytest.raises(asyncio.CancelledError):
        await stop_task


@pytest.mark.asyncio
async def test_runtime_stop_and_sweep(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    rt = app_module.Runtime()
    rt.hindsight = hindsight = SimpleNamespace(close=AsyncMock())
    rt.repository = repository = SimpleNamespace(close=AsyncMock())
    await rt.stop()
    hindsight.close.assert_awaited_once()
    repository.close.assert_awaited_once()

    repo = SimpleNamespace()
    rt.repository = repo
    sleep_calls = 0

    async def fake_sleep(_: int) -> None:
        nonlocal sleep_calls
        sleep_calls += 1
        if sleep_calls > 1:
            raise RuntimeError("stop")

    monkeypatch.setattr(app_module.asyncio, "sleep", fake_sleep)
    at = "2026-01-02T00:00:00.000Z"
    recover = AsyncMock()
    sweep = AsyncMock(side_effect=RuntimeError("boom"))
    monkeypatch.setattr(app_module, "iso_now", lambda: at)
    monkeypatch.setattr(app_module, "recover_interrupted", recover)
    monkeypatch.setattr(app_module, "sweep_expired", sweep)
    with pytest.raises(RuntimeError, match="stop"):
        await rt._sweep_loop(1, 0)
    recover.assert_awaited_once_with(repo, at, rt.review_stale_seconds)
    sweep.assert_awaited_once_with(repo, at)
    assert "quarantine_sweeper_failed" in caplog.text


@pytest.mark.asyncio
async def test_postgres_runtime_shares_admin_and_auth_failure_limits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QUARANTINE_DATABASE_URL", "postgresql://db")
    monkeypatch.setenv("QUARANTINE_SWEEP_INTERVAL_SECONDS", "0")
    monkeypatch.setenv("MEMORY_ROUTER_DEPLOYMENT_MODE", "cluster")
    monkeypatch.setenv("MEMORY_ROUTER_EXTERNAL_ADMIN_RATE_LIMIT", "true")
    monkeypatch.setattr(app_module, "assert_no_private_key_environment", lambda: None)
    monkeypatch.setattr(app_module, "assert_auth_environment", lambda _: None)

    primary_db = SimpleNamespace(dialect="postgres", close=AsyncMock())
    monkeypatch.setattr(db_module, "create_database", AsyncMock(return_value=primary_db))
    monkeypatch.setattr(app_module, "validate_storage", AsyncMock())
    monkeypatch.setattr(app_module, "recover_interrupted", AsyncMock())
    monkeypatch.setattr(app_module, "start_hardware_key_mode", AsyncMock(return_value=None))
    monkeypatch.setattr(app_module, "start_oauth", AsyncMock(return_value=None))
    repository = SimpleNamespace(close=AsyncMock())
    monkeypatch.setattr(app_module, "QuarantineRepository", lambda _: repository)

    rate_db = SimpleNamespace(initialize=AsyncMock(), close=AsyncMock())
    monkeypatch.setattr(db_module, "PostgresDatabase", lambda *args, **kwargs: rate_db)
    shared_limiter = SimpleNamespace(initialize=AsyncMock())
    monkeypatch.setattr(db_module, "PostgresRateLimiter", lambda _: shared_limiter)
    concurrency_limiter = SimpleNamespace(initialize=AsyncMock())
    monkeypatch.setattr(db_module, "PostgresConcurrencyLimiter", lambda _: concurrency_limiter)

    store = SimpleNamespace(capacity=None)
    hindsight = SimpleNamespace(close=AsyncMock())
    registry = SimpleNamespace(writers={})
    monkeypatch.setattr(app_module, "QuarantineStore", lambda *args: store)
    monkeypatch.setattr(app_module, "HindsightGateway", lambda *args: hindsight)
    monkeypatch.setattr(app_module, "load_registry", lambda _: registry)
    monkeypatch.setattr(app_module, "HindsightLimits", lambda *args: object())
    monkeypatch.setattr(app_module, "RouterPolicy", lambda *args: object())
    monkeypatch.setattr(app_module, "QuarantineAdminService", lambda *args: object())
    monkeypatch.setattr(app_module, "AuthFailureAuditor", lambda _: object())

    runtime = app_module.Runtime()
    await runtime.start()
    assert runtime.quarantine_limiter is shared_limiter
    assert runtime.admin_limiter is shared_limiter
    assert runtime.auth_limiter is shared_limiter
    assert runtime.principal_limiter is shared_limiter
    assert runtime.principal_concurrency_limiter is concurrency_limiter
    await runtime.stop()
