from __future__ import annotations

from typing import Any

import pytest

from memory_router import metrics
from memory_router.admin import QuarantineAdminService
from memory_router.config import RouterSettings
from memory_router.metrics_http import _metrics_response
from memory_router.repository import QuarantineRepository
from memory_router.review_repository import remove
from tests.test_capacity_buckets import blocked_read, make_store, repository, retain

__all__ = ["repository"]

NOW = "2026-10-01T00:00:00.000Z"


def _at(timestamp: str, item: dict[str, Any]) -> dict[str, Any]:
    return {**item, "timestamp": timestamp}


def _admin(
    repository: QuarantineRepository, store: Any, *, expiry_warning_days: int = 7
) -> QuarantineAdminService:
    return QuarantineAdminService(
        repository,
        None,
        None,
        None,
        capacity=store.capacity,
        expiry_warning_days=expiry_warning_days,
    )


@pytest.mark.asyncio
async def test_stats_warn_before_a_principal_reaches_its_pending_limit(
    repository: QuarantineRepository,
) -> None:
    store = make_store(repository, max_pending_items=20, retain_principals=2, read_principals=1)
    limit = store.capacity.max_pending_items_per_writer
    assert limit == 9
    for index in range(7):
        await store.put(retain("alice", f"a{index}"))
    await store.put(retain("bob", "b"))
    admin = _admin(repository, store)

    stats = await admin.stats()
    # Seven of nine is below 80 percent. The existing fields stay as they were.
    assert stats["warnings"]["pending_cap_warning_percent"] == 80
    assert stats["warnings"]["principals_near_cap"] == []
    assert {entry["pending_items"] for entry in stats["capacity"]["principals"]} == {7, 1}

    await store.put(retain("alice", "a7"))
    assert (await admin.warnings())["principals_near_cap"] == [
        {
            "bucket": "write",
            "principal_id": "alice",
            "pending_items": 8,
            "limit": 9,
            "at_cap": False,
        }
    ]
    await store.put(retain("alice", "a8"))
    assert (await admin.warnings())["principals_near_cap"][0]["at_cap"] is True


@pytest.mark.asyncio
async def test_warnings_cover_reads_and_the_unknown_writer_reserve(
    repository: QuarantineRepository,
) -> None:
    store = make_store(repository, max_pending_items=10, retain_principals=1, read_principals=5)
    assert store.capacity.unknown_writer_reserve == 1
    assert store.capacity.max_pending_reads_per_principal == 2
    await store.put(retain("stranger", "x", reason="unknown_writer"))
    await store.put(blocked_read("bob", "q1"))
    await store.put(blocked_read("bob", "q2"))

    assert (await _admin(repository, store).warnings())["principals_near_cap"] == [
        {"bucket": "read", "principal_id": "bob", "pending_items": 2, "limit": 2, "at_cap": True},
        {"bucket": "write", "unknown_writer": True, "pending_items": 1, "limit": 1, "at_cap": True},
    ]


@pytest.mark.asyncio
async def test_warnings_count_pending_items_that_expire_soon(
    repository: QuarantineRepository,
) -> None:
    store = make_store(repository, max_pending_items=100, item_ttl_days=30)
    # Expiry is the capture time plus 30 days.
    await store.put(_at("2026-09-03T00:00:00.000Z", retain("alice", "two days left")))
    await store.put(_at("2026-09-07T12:00:00.000Z", retain("alice", "six and a half days left")))
    await store.put(_at("2026-09-08T00:00:01.000Z", retain("alice", "just outside the window")))
    await store.put(_at("2026-08-31T00:00:00.000Z", retain("alice", "already expired")))
    await store.put(_at("2026-09-05T00:00:00.000Z", blocked_read("bob", "four days left")))
    admin = _admin(repository, store)

    warnings = await admin.warnings(NOW)
    assert warnings["expiry_warning_days"] == 7
    assert warnings["expiring_items"] == 3
    assert warnings["expiring_by_bucket"] == {"write": 2, "read": 1, "security": 0}
    assert warnings["next_expiry_at"] == "2026-10-03T00:00:00.000Z"

    wider = await _admin(repository, store, expiry_warning_days=10).warnings(NOW)
    assert wider["expiring_by_bucket"] == {"write": 3, "read": 1, "security": 0}

    disabled = await _admin(repository, store, expiry_warning_days=0).warnings(NOW)
    assert disabled["expiring_items"] == 0
    assert "next_expiry_at" not in disabled


@pytest.mark.asyncio
async def test_warnings_ignore_items_without_expiry_and_reviewed_items(
    repository: QuarantineRepository,
) -> None:
    store = make_store(repository, max_pending_items=100)
    stored = await store.put(retain("alice", "no ttl"))
    admin = _admin(repository, store)
    assert (await admin.warnings(NOW))["expiring_items"] == 0

    expiring = make_store(repository, max_pending_items=100, item_ttl_days=30)
    held = await expiring.put(_at("2026-09-03T00:00:00.000Z", retain("alice", "rejected later")))
    assert (await admin.warnings(NOW))["expiring_items"] == 1
    await remove(repository, held["quarantine_id"], "rejected", NOW)
    assert (await admin.warnings(NOW))["expiring_items"] == 0
    assert stored["quarantine_id"] != held["quarantine_id"]


@pytest.mark.asyncio
async def test_stats_report_warnings_without_capacity_limits(
    repository: QuarantineRepository,
) -> None:
    admin = QuarantineAdminService(repository, None, None, None)
    stats = await admin.stats()
    assert "capacity" not in stats
    assert stats["warnings"] == {
        "pending_cap_warning_percent": 80,
        "principals_near_cap": [],
        "expiry_warning_days": 7,
        "expiring_items": 0,
        "expiring_by_bucket": {"write": 0, "read": 0, "security": 0},
    }


@pytest.mark.asyncio
async def test_metrics_expose_warning_gauges_without_principal_labels(
    repository: QuarantineRepository,
) -> None:
    metrics.reset()
    store = make_store(
        repository, max_pending_items=10, retain_principals=1, read_principals=5, item_ttl_days=30
    )
    for query in ("q1", "q2"):
        await store.put(_at("2026-09-05T00:00:00.000Z", blocked_read("bob-the-principal", query)))
    admin = _admin(repository, store)

    async def warnings() -> dict[str, Any]:
        return await admin.warnings(NOW)

    try:
        body = (await _metrics_response(repository, warnings)).body.decode()
        assert "# TYPE memory_router_quarantine_principals_near_pending_cap gauge" in body
        assert 'memory_router_quarantine_principals_near_pending_cap{bucket="read"} 1' in body
        assert 'memory_router_quarantine_principals_near_pending_cap{bucket="write"} 0' in body
        assert "# TYPE memory_router_quarantine_items_expiring_soon gauge" in body
        assert 'memory_router_quarantine_items_expiring_soon{bucket="read"} 2' in body
        assert 'memory_router_quarantine_items_expiring_soon{bucket="security"} 0' in body
        assert "bob-the-principal" not in body

        # The gauges follow the queue down again at the next scrape.
        for row in await repository.list_reviewable(10, 0, NOW):
            await remove(repository, row["quarantine_id"], "rejected", NOW)
        body = (await _metrics_response(repository, warnings)).body.decode()
        assert 'memory_router_quarantine_principals_near_pending_cap{bucket="read"} 0' in body
        assert 'memory_router_quarantine_items_expiring_soon{bucket="read"} 0' in body

        # A scrape without the warning source keeps the earlier behavior.
        metrics.reset()
        body = (await _metrics_response(repository)).body.decode()
        assert "memory_router_quarantine_items_expiring_soon{" not in body
    finally:
        metrics.reset()


def test_expiry_warning_days_setting() -> None:
    field = RouterSettings.model_fields["quarantine_expiry_warning_days"]
    assert field.default == 7
    assert field.validation_alias == "QUARANTINE_EXPIRY_WARNING_DAYS"
