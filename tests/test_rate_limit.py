from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, call

import pytest

from memory_router import rate_limit
from memory_router.errors import HttpError
from memory_router.rate_limit import (
    Bucket,
    ConcurrencyLeaseLost,
    ConcurrencyLeaseRefreshFailed,
    Distinct,
    InMemoryConcurrencyLimiter,
    InMemoryRateLimiter,
    PostgresConcurrencyLimiter,
    PostgresRateLimiter,
    _PostgresSession,
)
from tests.fakes import (
    FakeDatabase,
    FakeRateLimitTx,
)


@pytest.mark.asyncio
async def test_postgres_max_window_cache_updates_only_after_commit() -> None:
    tx = FakeRateLimitTx()
    limiter = PostgresRateLimiter(SimpleNamespace())
    cache = limiter.max_window_cache

    first = _PostgresSession(tx, max_window_cache=cache)
    await first.consume_many([Bucket("first", 10, 10_000)], at_ms=100_000)
    assert tx.state_reads == 1
    assert cache[0] == 0
    assert first.observed_max_window == 60_000
    assert not any("INSERT INTO quarantine_rate_limit_state" in sql for sql, _ in tx.executed)

    limiter._commit_session(first)
    assert cache[0] == 60_000

    second = _PostgresSession(tx, max_window_cache=cache)
    await second.consume_many([Bucket("second", 10, 10_000)], at_ms=100_001)
    assert tx.state_reads == 1

    rolled_back = _PostgresSession(tx, max_window_cache=cache)
    await rolled_back.consume_many([Bucket("larger", 10, 120_000)], at_ms=100_002)
    assert tx.state_reads == 2
    assert cache[0] == 60_000
    assert rolled_back.observed_max_window == 120_000

    retried = _PostgresSession(tx, max_window_cache=cache)
    await retried.consume_many([Bucket("larger-retry", 10, 120_000)], at_ms=100_003)
    assert tx.state_reads == 3
    assert cache[0] == 60_000
    state_writes = [
        sql for sql, _ in tx.executed if "INSERT INTO quarantine_rate_limit_state" in sql
    ]
    assert len(state_writes) == 2

    limiter._commit_session(retried)
    assert cache[0] == 120_000


@pytest.mark.asyncio
async def test_transaction_consumer_records_windows_without_uncommitted_shared_cache() -> None:
    tx = FakeRateLimitTx()
    limiter = PostgresRateLimiter(SimpleNamespace())
    consumer = limiter.consumer_for_transaction(tx)
    await consumer.consume_many([Bucket("recreation", 10, 120_000)], at_ms=100_000)
    assert limiter.max_window_cache == [0]
    assert any("INSERT INTO quarantine_rate_limit_state" in sql for sql, _ in tx.executed)
    assert any("INSERT INTO quarantine_rate_limit_events" in sql for sql, _ in tx.executed)


async def _result(value: str) -> str:
    return value


@pytest.mark.asyncio
async def test_postgres_concurrency_limiter_acquires_and_releases() -> None:
    tx = FakeRateLimitTx()
    limiter = PostgresConcurrencyLimiter(FakeDatabase(tx), lease_ms=30_000)
    await limiter.initialize()

    assert await limiter.run("agent:retain", 2, lambda: _result("ok")) == "ok"

    sql = [statement for statement, _ in tx.executed]
    assert any("CREATE TABLE IF NOT EXISTS principal_concurrency_leases" in s for s in sql)
    assert any("pg_advisory_xact_lock" in s for s in sql)
    assert any("INSERT INTO principal_concurrency_leases" in s for s in sql)
    assert any(
        "DELETE FROM principal_concurrency_leases WHERE bucket=? AND lease_id=?" in s for s in sql
    )
    assert sql.index(
        "DELETE FROM principal_concurrency_leases WHERE bucket=? AND expires_at_ms<=?"
    ) < next(index for index, value in enumerate(sql) if "COUNT(*)" in value)


@pytest.mark.asyncio
async def test_postgres_concurrency_limiter_rejects_full_bucket() -> None:
    class FullTx(FakeRateLimitTx):
        async def fetchone(self, sql: str, params: object = None) -> dict[str, int] | None:
            if "clock_timestamp" in sql:
                return {"now_ms": 100}
            if "COUNT(*)" in sql:
                return {"count": 1}
            return None

    operation = AsyncMock(return_value="never")
    postgres_concurrency_limiter = PostgresConcurrencyLimiter(FakeDatabase(FullTx()))
    with pytest.raises(HttpError) as throttled:
        await postgres_concurrency_limiter.run("agent:retain", 1, operation)
    assert throttled.value.code == "principal_concurrency_limited"
    assert throttled.value.headers == {"retry-after": "1"}
    operation.assert_not_awaited()


async def test_postgres_queued_read_waits_for_peer_lease_release() -> None:
    waiting = asyncio.Event()

    class LeaseTx(FakeRateLimitTx):
        occupied = False

        async def fetchone(self, sql: str, params: object = None) -> dict[str, int] | None:
            if "COUNT(*)" not in sql:
                return await super().fetchone(sql, params)
            if self.occupied:
                waiting.set()
            return {"count": int(self.occupied)}

        async def execute(self, sql: str, params: object = None) -> None:
            await super().execute(sql, params)
            if sql.startswith("INSERT INTO principal_concurrency_leases"):
                assert not self.occupied
                self.occupied = True
            elif sql.endswith("AND lease_id=?"):
                self.occupied = False

    tx = LeaseTx()
    holder = PostgresConcurrencyLimiter(FakeDatabase(tx))
    peer = PostgresConcurrencyLimiter(FakeDatabase(tx))
    entered, release = asyncio.Event(), asyncio.Event()

    async def hold() -> None:
        entered.set()
        await release.wait()

    operation = AsyncMock(return_value="admitted")
    async with asyncio.timeout(2), asyncio.TaskGroup() as tasks:
        tasks.create_task(holder.run("agent:config", 1, hold))
        await entered.wait()
        queued = tasks.create_task(peer.run("agent:config", 1, operation, wait=True))
        await waiting.wait()
        operation.assert_not_awaited()
        release.set()
    assert queued.result() == "admitted"
    operation.assert_awaited_once()
    assert not tx.occupied


async def test_postgres_concurrent_reads_bound_initial_lease_acquisitions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rate_limit, "_PRINCIPAL_QUEUE_PER_BUCKET", 2)
    monkeypatch.setattr(rate_limit, "_PRINCIPAL_QUEUE_TOTAL", 3)
    acquisitions: asyncio.Queue[object] = asyncio.Queue()
    release = asyncio.Event()

    class SlowTx(FakeRateLimitTx):
        async def fetchone(self, sql: str, params: object = None) -> dict[str, int] | None:
            if "COUNT(*)" in sql:
                acquisitions.put_nowait(params)
                await release.wait()
            return await super().fetchone(sql, params)

    limiter = PostgresConcurrencyLimiter(FakeDatabase(SlowTx()))
    operation = AsyncMock(return_value="admitted")
    async with asyncio.timeout(2), asyncio.TaskGroup() as tasks:
        first = tasks.create_task(limiter.run("agent:config", 2, operation, wait=True))
        assert await acquisitions.get() == ("agent:config",)
        second = tasks.create_task(limiter.run("agent:config", 2, operation, wait=True))
        await asyncio.sleep(0)
        assert acquisitions.empty()

        with pytest.raises(HttpError) as bucket_full:
            await limiter.run("agent:config", 2, operation, wait=True)
        assert bucket_full.value.code == "principal_concurrency_limited"

        independent = tasks.create_task(limiter.run("other:config", 2, operation, wait=True))
        assert await acquisitions.get() == ("other:config",)
        with pytest.raises(HttpError) as queue_full:
            await limiter.run("third:config", 2, operation, wait=True)
        assert queue_full.value.code == "principal_concurrency_limited"
        operation.assert_not_awaited()
        release.set()

    assert [task.result() for task in (first, second, independent)] == ["admitted"] * 3
    assert acquisitions.get_nowait() == ("agent:config",)
    assert acquisitions.empty()
    assert limiter._queue.count == 0
    assert limiter._queue.buckets == {}


async def test_postgres_read_releases_lease_acquired_after_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rate_limit, "_PRINCIPAL_QUEUE_TIMEOUT", 0.05)

    class SlowTx(FakeRateLimitTx):
        async def fetchone(self, sql: str, params: object = None) -> dict[str, int] | None:
            if "COUNT(*)" in sql:
                try:
                    await asyncio.Future[None]()
                except asyncio.CancelledError:
                    # Simulate a database result returned as the cancellation arrives.
                    pass
            return await super().fetchone(sql, params)

    tx = SlowTx()
    limiter = PostgresConcurrencyLimiter(FakeDatabase(tx))
    operation = AsyncMock()
    async with asyncio.timeout(2):
        with pytest.raises(HttpError) as busy:
            await limiter.run("agent:config", 1, operation, wait=True)
    assert busy.value.code == "principal_concurrency_limited"
    assert busy.value.headers == {"retry-after": "1"}

    operation.assert_not_awaited()
    lease = next(params for sql, params in tx.executed if sql.startswith("INSERT INTO"))
    assert isinstance(lease, tuple)
    assert (
        "DELETE FROM principal_concurrency_leases WHERE bucket=? AND lease_id=?",
        lease[:2],
    ) in tx.executed


async def test_postgres_read_deadline_cancels_acquisition_and_cleans_up_uncertain_lease(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rate_limit, "_PRINCIPAL_QUEUE_TIMEOUT", 0.05)

    class StalledTx(FakeRateLimitTx):
        async def execute(self, sql: str, params: object = None) -> None:
            await super().execute(sql, params)
            if sql.startswith("INSERT INTO principal_concurrency_leases"):
                await asyncio.Future[None]()

    tx = StalledTx()
    limiter = PostgresConcurrencyLimiter(FakeDatabase(tx))
    operation = AsyncMock()
    async with asyncio.timeout(2):
        with pytest.raises(HttpError) as busy:
            await limiter.run("agent:config", 1, operation, wait=True)
    assert busy.value.code == "principal_concurrency_limited"
    assert busy.value.headers == {"retry-after": "1"}
    operation.assert_not_awaited()
    lease = next(params for sql, params in tx.executed if sql.startswith("INSERT INTO"))
    assert isinstance(lease, tuple)
    assert (
        "DELETE FROM principal_concurrency_leases WHERE bucket=? AND lease_id=?",
        lease[:2],
    ) in tx.executed
    assert not limiter._queue.buckets


async def test_postgres_cancellation_during_queued_acquisition_releases_waiter() -> None:
    retrying = asyncio.Event()

    class BusyTx(FakeRateLimitTx):
        attempts = 0

        async def fetchone(self, sql: str, params: object = None) -> dict[str, int] | None:
            if "COUNT(*)" not in sql:
                return await super().fetchone(sql, params)
            self.attempts += 1
            if self.attempts > 1:
                retrying.set()
                await asyncio.Future[None]()
            return {"count": 1}

    tx = BusyTx()
    limiter = PostgresConcurrencyLimiter(FakeDatabase(tx))
    operation = AsyncMock()
    task = asyncio.create_task(limiter.run("agent:config", 1, operation, wait=True))
    try:
        async with asyncio.timeout(2):
            await retrying.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    operation.assert_not_awaited()
    assert limiter._queue.count == 0
    assert limiter._queue.buckets == {}
    assert not any(
        sql.startswith("INSERT INTO principal_concurrency_leases") for sql, _ in tx.executed
    )


@pytest.mark.asyncio
async def test_postgres_concurrency_refresh_requires_live_owned_lease() -> None:
    class RefreshTx(FakeRateLimitTx):
        async def fetchone(self, sql: str, params: object = None) -> dict[str, int] | None:
            self.executed.append((sql, params))
            if "clock_timestamp" in sql:
                return {"now_ms": 100}
            if "UPDATE principal_concurrency_leases" in sql:
                return {"lease_id": 1}
            return None

    tx = RefreshTx()
    limiter = PostgresConcurrencyLimiter(FakeDatabase(tx))
    await limiter._refresh("agent:retain", "lease-1")

    assert any(
        "expires_at_ms>? RETURNING lease_id" in sql
        and params == (30_100, "agent:retain", "lease-1", 100)
        for sql, params in tx.executed
    )


@pytest.mark.asyncio
async def test_postgres_concurrency_refresh_rejects_lost_lease() -> None:
    class LostTx(FakeRateLimitTx):
        async def fetchone(self, sql: str, params: object = None) -> dict[str, int] | None:
            if "clock_timestamp" in sql:
                return {"now_ms": 100}
            return None

    postgres_concurrency_limiter_2 = PostgresConcurrencyLimiter(FakeDatabase(LostTx()))
    with pytest.raises(ConcurrencyLeaseLost):
        await postgres_concurrency_limiter_2._refresh("agent:retain", "lease-1")


@pytest.mark.asyncio
async def test_postgres_concurrency_heartbeat_retries_transient_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleep = AsyncMock()
    limiter = PostgresConcurrencyLimiter(SimpleNamespace(), sleep=sleep)
    refresh = AsyncMock(side_effect=[OSError("temporary"), None, ConcurrencyLeaseLost("lost")])
    monkeypatch.setattr(limiter, "_refresh", refresh)
    with pytest.raises(ConcurrencyLeaseLost):
        await limiter._heartbeat("agent:retain", "lease-1")

    assert refresh.await_count == 3
    assert sleep.await_count == 3
    assert sleep.await_args_list == [call(10.0), call(1.0), call(10.0)]


@pytest.mark.asyncio
async def test_postgres_concurrency_heartbeat_fails_before_expiry_margin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    times = iter((0.0, 21.0))
    limiter = PostgresConcurrencyLimiter(
        SimpleNamespace(), clock=lambda: next(times), sleep=AsyncMock()
    )
    refresh = AsyncMock(side_effect=OSError("database down"))
    monkeypatch.setattr(limiter, "_refresh", refresh)

    with pytest.raises(ConcurrencyLeaseRefreshFailed):
        await limiter._heartbeat("agent:retain", "lease-1")


@pytest.mark.asyncio
async def test_postgres_concurrency_release_failure_does_not_mask_result(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    limiter = PostgresConcurrencyLimiter(FakeDatabase(FakeRateLimitTx()))
    release = AsyncMock(side_effect=OSError("database down"))
    monkeypatch.setattr(limiter, "_release", release)

    assert await limiter.run("agent:retain", 2, lambda: _result("ok")) == "ok"
    release.assert_awaited_once()
    record = next(
        record for record in caplog.records if record.msg == "principal_concurrency_release_failed"
    )
    assert record.operation == "release-concurrency-lease"
    assert record.error_kind == "storage"
    assert record.outcome == "degraded"
    assert record.error_fingerprint
    assert not any(record.msg == "logging_contract_violation" for record in caplog.records)


def test_postgres_concurrency_rejects_unsafe_lease_duration() -> None:
    simple_namespace = SimpleNamespace()
    with pytest.raises(ValueError, match="at least 3000"):
        PostgresConcurrencyLimiter(simple_namespace, lease_ms=0)


@pytest.mark.asyncio
async def test_in_memory_concurrency_rejects_overlap_and_releases_after_cancellation() -> None:
    limiter = InMemoryConcurrencyLimiter()
    entered = asyncio.Event()
    release = asyncio.Event()

    async def block() -> None:
        entered.set()
        await release.wait()

    task = asyncio.create_task(limiter.run("agent:retain", 1, block))
    await entered.wait()
    rejected = AsyncMock()
    try:
        with pytest.raises(HttpError) as throttled:
            await limiter.run("agent:retain", 1, rejected)
        assert throttled.value.code == "principal_concurrency_limited"
        rejected.assert_not_awaited()
        assert (
            await limiter.run("other:retain", 1, AsyncMock(return_value="independent"))
            == "independent"
        )
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert await limiter.run("agent:retain", 1, AsyncMock(return_value="released")) == "released"
    assert limiter.active == {}


@pytest.mark.asyncio
async def test_in_memory_concurrency_releases_after_operation_failure() -> None:
    limiter = InMemoryConcurrencyLimiter()
    async_mock = AsyncMock(side_effect=ValueError("operation failed"))
    with pytest.raises(ValueError, match="operation failed"):
        await limiter.run("agent:retain", 1, async_mock)
    assert await limiter.run("agent:retain", 1, AsyncMock(return_value="recovered")) == "recovered"


async def test_queued_principal_admission_stays_bounded_and_reclaims_cancelled_slots(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rate_limit, "_PRINCIPAL_QUEUE_PER_BUCKET", 2)
    monkeypatch.setattr(rate_limit, "_PRINCIPAL_QUEUE_TOTAL", 2)
    # Exercise cancellation without racing the separate deadline test on a busy runner.
    monkeypatch.setattr(rate_limit, "_PRINCIPAL_QUEUE_TIMEOUT", 30.0)
    limiter = InMemoryConcurrencyLimiter()
    limiter.active = {"agent:config": 1, "other:config": 1}
    operation = AsyncMock(return_value="admitted")
    first = asyncio.create_task(limiter.run("agent:config", 1, operation, wait=True))
    second = asyncio.create_task(limiter.run("agent:config", 1, operation, wait=True))
    try:
        await asyncio.sleep(0)
        assert limiter._queue.count == 2
        with pytest.raises(HttpError, match="too many concurrent requests"):
            await limiter.run("other:config", 1, operation, wait=True)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        del limiter.active["other:config"]
        assert await limiter.run("other:config", 1, operation, wait=True) == "admitted"
        del limiter.active["agent:config"]
        assert await asyncio.wait_for(second, timeout=5) == "admitted"
        assert operation.await_count == 2
    finally:
        first.cancel()
        second.cancel()
        await asyncio.gather(first, second, return_exceptions=True)
    assert limiter._queue.count == 0
    assert limiter._queue.buckets == {}


@pytest.mark.asyncio
async def test_queued_principal_timeout_releases_waiter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rate_limit, "_PRINCIPAL_QUEUE_TIMEOUT", 0.1)
    limiter = InMemoryConcurrencyLimiter()
    limiter.active = {"agent:config": 1}
    operation = AsyncMock()
    with pytest.raises(HttpError) as busy:
        await limiter.run("agent:config", 1, operation, wait=True)
    assert busy.value.status == 429
    assert busy.value.code == "principal_concurrency_limited"
    assert busy.value.headers == {"retry-after": "1"}
    operation.assert_not_awaited()
    assert limiter._queue.count == 0
    assert limiter._queue.buckets == {}


@pytest.mark.asyncio
async def test_postgres_global_sweep_uses_database_max_window() -> None:
    tx = FakeRateLimitTx()
    session = _PostgresSession(tx, global_sweep=True, max_window_cache=[1_000])
    await session.consume_many([Bucket("hot", 2, 1_000)], at_ms=100_000)

    global_deletes = [
        params
        for sql, params in tx.executed
        if sql == "DELETE FROM quarantine_rate_limit_events WHERE occurred_at_ms<=?"
    ]
    assert global_deletes == [(40_000,)]


@pytest.mark.asyncio
async def test_postgres_periodic_sweep_prunes_cold_rate_limit_keys() -> None:
    tx = FakeRateLimitTx()
    await _PostgresSession(tx, global_sweep=True).consume_many(
        [Bucket("hot", 2, 10_000)], at_ms=100_000
    )
    sql = [statement for statement, _ in tx.executed]
    assert "DELETE FROM quarantine_rate_limit_events WHERE occurred_at_ms<=?" in sql
    assert "DELETE FROM quarantine_rate_limit_identities WHERE occurred_at_ms<=?" in sql


@pytest.mark.asyncio
async def test_in_memory_limiter_periodically_prunes_untouched_keys() -> None:
    limiter = InMemoryRateLimiter()
    await limiter.consume_many([Bucket("stale", 1, 10)], at_ms=0)
    for index in range(1, 128):
        await limiter.consume_many([Bucket(f"live-{index}", 1, 10_000)], at_ms=100)
    assert "stale" not in limiter.events
    assert "stale" not in limiter.event_windows


@pytest.mark.asyncio
async def test_postgres_batches_normalized_buckets_after_sorted_locks_and_database_clock() -> None:
    tx = FakeRateLimitTx()
    await _PostgresSession(tx, max_window_cache=[60_000]).consume_many(
        [
            Bucket("z", 2, 20),
            Bucket("a", 1, 10),
            Bucket("z", 3, 30),
            Bucket("disabled", 0, 10),
            Bucket("no-window", 1, 0),
        ]
    )

    assert len(tx.executed) == 6
    assert [params for _, params in tx.executed[:2]] == [("rate-limit:a",), ("rate-limit:z",)]
    assert all("pg_advisory_xact_lock" in sql for sql, _ in tx.executed[:2])
    assert "clock_timestamp" in tx.executed[2][0]
    delete_sql, delete_params = tx.executed[3]
    assert "unnest(?::text[],?::bigint[])" in delete_sql
    assert "events.occurred_at_ms<=expired.cutoff" in delete_sql
    assert delete_params == (["a", "z"], [90, 70])
    count_sql, count_params = tx.executed[4]
    assert "bucket=ANY(?::text[]) GROUP BY bucket" in count_sql
    assert count_params == (["a", "z"],)
    insert_sql, insert_params = tx.executed[5]
    assert "unnest(?::text[])" in insert_sql
    assert insert_params == (100, ["a", "z"])


@pytest.mark.asyncio
@pytest.mark.parametrize("full_bucket", ["a", "z"])
async def test_postgres_any_full_bucket_prevents_all_event_inserts(full_bucket: str) -> None:
    class FullBucketTx(FakeRateLimitTx):
        async def fetchall(self, sql: str, params: object = None) -> list[dict[str, object]]:
            await super().fetchall(sql, params)
            return [{"bucket": full_bucket, "count": 2}]

    tx = FullBucketTx()
    postgres_session_value = _PostgresSession(tx)
    value_2 = [Bucket("z", 2, 20), Bucket("a", 2, 10)]
    with pytest.raises(HttpError) as throttled:
        await postgres_session_value.consume_many(value_2, at_ms=100)
    assert throttled.value.code == "quarantine_rate_limited"
    assert not any("INSERT INTO" in sql for sql, _ in tx.executed)


@pytest.mark.asyncio
async def test_postgres_distinct_rejection_prevents_batched_bucket_charging() -> None:
    class FullDistinctTx(FakeRateLimitTx):
        async def fetchone(self, sql: str, params: object = None) -> dict[str, int] | None:
            if "COUNT(*)" in sql:
                return {"count": 1}
            return await super().fetchone(sql, params)

    tx = FullDistinctTx()
    postgres_session_value_2 = _PostgresSession(tx)
    value_3 = [Bucket("a", 2, 10), Bucket("z", 2, 20)]
    value_4 = [Distinct("scope", "new", 1, 10)]
    with pytest.raises(HttpError):
        await postgres_session_value_2.consume_many_distinct(
            value_3,
            value_4,
            at_ms=100,
        )
    assert not any("INSERT INTO" in sql for sql, _ in tx.executed)


@pytest.mark.asyncio
async def test_postgres_distinct_only_does_not_issue_empty_bucket_batches() -> None:
    tx = FakeRateLimitTx()
    await _PostgresSession(tx).consume_many_distinct([], [Distinct("s", "a", 1, 10)], at_ms=100)
    assert not any("quarantine_rate_limit_events" in sql for sql, _ in tx.executed)
