from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest

from memory_router.admin import AdminActor, QuarantineAdminService
from memory_router.db import SqliteDatabase, SqliteTx, create_database, initialize_schema
from memory_router.errors import HttpError
from memory_router.repository import (
    Capacity,
    QuarantineRepository,
    QueueFilter,
    _expired,
    _same_scope,
    _summary,
    stored,
)
from tests.fakes import (
    QID,
    FakeDatabase,
)


def item(
    qid: str,
    *,
    writer: str | None = "main",
    reason: str = "suspicious_content",
    status: str = "pending",
    dedupe: str | None = None,
    bank: str | None = None,
    memory: str | None = None,
    expires: str | None = None,
) -> dict[str, object]:
    return {
        "quarantine_id": qid,
        "created_at": "2026-01-01T00:00:00.000Z",
        "updated_at": "2026-01-01T00:00:00.000Z",
        "kind": "retain_request",
        "reason": reason,
        "writer_id": writer,
        "source": "http",
        "source_bank": bank,
        "source_memory_id": memory,
        "source_content_sha256": None,
        "dedupe_key": dedupe,
        "sha256": "abc",
        "encrypted": {"v": 1, "data": qid},
        "status": status,
        "postpone_count": 0,
        "requarantine_count": 0,
        "expires_at": expires,
    }


@pytest.fixture
async def repository(tmp_path: Path) -> QuarantineRepository:
    db = SqliteDatabase(str(tmp_path / "q.db"))
    await db.initialize()
    await initialize_schema(db)
    repo = QuarantineRepository(db)
    yield repo
    await repo.close()


def test_stored_summary_scope_and_expiry_helpers() -> None:
    assert stored(None) is None
    row = {
        "encrypted_envelope": '{"v":1}',
        "postpone_count": None,
        "requarantine_count": "2",
        "quarantine_id": "q",
        "status": "pending",
    }
    converted = stored(row)
    assert converted
    assert converted["encrypted"] == {"v": 1}
    assert converted["postpone_count"] == 0
    assert converted["requarantine_count"] == 2
    assert _summary({"quarantine_id": "q", "status": "pending", "reason": None}) == {
        "quarantine_id": "q",
        "status": "pending",
    }
    assert _expired({"status": "pending", "expires_at": "a"}, "b")
    assert not _expired({"status": "reviewed_allowed", "expires_at": "a"}, "b")
    assert _same_scope({"kind": "security_event"}, {"kind": "security_event"})
    assert _same_scope(
        {"kind": "x", "reason": "unknown_writer"}, {"kind": "y", "reason": "unknown_writer"}
    )
    assert not _same_scope({"reason": "unknown_writer"}, {"reason": "other"})
    assert _same_scope({"writer_id": "a"}, {"writer_id": "a"})
    assert not _same_scope({"writer_id": "a"}, {"writer_id": "b"})
    assert _same_scope({"kind": "x"}, {"kind": "x"})


@pytest.mark.asyncio
async def test_repository_store_get_refresh_list_stats_and_memory_lookup(
    repository: QuarantineRepository,
) -> None:
    capacity = Capacity(10, 10, 100_000)
    first = item("q1", dedupe="d1")
    await repository.store(first, capacity, mode="request", at="2026-01-01T00:00:00.000Z")
    loaded = await repository.get("q1")
    assert loaded
    assert loaded["encrypted"]["data"] == "q1"
    assert await repository.get("missing") is None
    assert len(await repository.list_reviewable(10, 0, "2026-01-01T00:00:01.000Z")) == 1
    stats = await repository.stats("2026-01-01T00:00:01.000Z")
    assert stats["total_items"] == 1
    assert stats["pending_items"] == 1
    assert stats["event_count"] == 1

    refreshed = item("ignored", dedupe="d1")
    refreshed["sha256"] = "new"
    refreshed["encrypted"] = {"v": 2}
    await repository.store(refreshed, capacity, mode="request", at="2026-01-01T00:00:01.000Z")
    loaded = await repository.get("q1")
    assert loaded
    assert loaded["requarantine_count"] == 1
    assert loaded["sha256"] == "new"

    memory_item = item("m1", bank="main", memory="mem1")
    await repository.store(memory_item, capacity, mode="memory", at="2026-01-01T00:00:02.000Z")
    assert (await repository.find_memory_state("main", "mem1"))["quarantine_id"] == "m1"  # type: ignore[index]

    id_item = item("id1")
    await repository.store(id_item, capacity, mode="id", at="2026-01-01T00:00:03.000Z")
    id_item["encrypted"] = {"v": 3}
    await repository.store(id_item, capacity, mode="id", at="2026-01-01T00:00:04.000Z")
    assert (await repository.get("id1"))["requarantine_count"] == 1  # type: ignore[index]
    await repository.ping()


@pytest.mark.asyncio
async def test_list_reviewable_has_stable_tiebreaker_and_complete_summary(
    repository: QuarantineRepository,
) -> None:
    capacity = Capacity(10, 10, 100_000)
    for qid in ("q_b", "q_a"):
        value = {
            **item(
                qid,
                dedupe=f"dedupe-{qid}",
                bank=f"source-{qid}",
                memory=f"memory-{qid}",
                expires="2027-01-01T00:00:00.000Z",
                status="postponed",
            ),
            "source_content_sha256": "private-source-hash",
            "bank_id": "bank-a",
            "postpone_count": 2,
            "requarantine_count": 3,
        }
        await repository.store(value, capacity, mode="id", at="2026-01-01T00:00:00.000Z")

    rows = await repository.list_reviewable(10, 0, "2026-01-02T00:00:00.000Z")
    assert [row["quarantine_id"] for row in rows] == ["q_a", "q_b"]
    assert rows[0] == {
        "quarantine_id": "q_a",
        "created_at": "2026-01-01T00:00:00.000Z",
        "updated_at": "2026-01-01T00:00:00.000Z",
        "kind": "retain_request",
        "reason": "suspicious_content",
        "writer_id": "main",
        "source": "http",
        "source_bank": "source-q_a",
        "source_memory_id": "memory-q_a",
        "dedupe_key": "dedupe-q_a",
        "sha256": "abc",
        "status": "postponed",
        "postpone_count": 2,
        "requarantine_count": 3,
        "occurrences": ["2026-01-01T00:00:00.000Z"],
        "encrypted_bytes": len(b'{"v":1,"data":"q_a"}'),
        "expires_at": "2027-01-01T00:00:00.000Z",
        "bank_id": "bank-a",
    }
    assert await repository.list_reviewable(1, 1, "2026-01-02T00:00:00.000Z") == rows[1:]


@pytest.mark.asyncio
async def test_queue_does_not_parse_poisoned_envelopes(
    repository: QuarantineRepository, monkeypatch: pytest.MonkeyPatch
) -> None:
    at = "2026-01-01T00:00:00.000Z"
    await repository.store(item(QID), Capacity(10, 10, 100_000), mode="id", at=at)
    async with repository.db.transaction() as tx:
        await tx.execute(
            "UPDATE quarantine_items SET encrypted_envelope=? WHERE quarantine_id=?",
            ("not-json", QID),
        )

    service = QuarantineAdminService(repository, None, None, None)
    with monkeypatch.context() as patch:

        def fail_decode(_: str) -> Any:
            pytest.fail("queue decoded an encrypted envelope")

        patch.setattr("memory_router.repository.json.loads", fail_decode)
        queue = await service.list_queue(10, 0)
        assert queue["total"] == 1
        assert queue["items"][0]["quarantine_id"] == QID
        assert queue["items"][0]["postpone_count"] == 0
        assert queue["items"][0]["requarantine_count"] == 0
        assert "encrypted" not in queue["items"][0]
        assert await service.list_queue(10, 0, QueueFilter(writer_id="main")) == queue

    with pytest.raises(json.JSONDecodeError):
        await service.read_item(QID)


@pytest.mark.asyncio
async def test_queue_fetches_only_summary_columns(
    repository: QuarantineRepository, monkeypatch: pytest.MonkeyPatch
) -> None:
    at = "2026-01-01T00:00:00.000Z"
    await repository.store(item(QID), Capacity(10, 10, 100_000), mode="id", at=at)
    fetchall = SqliteTx.fetchall
    fetched: list[dict[str, Any]] = []

    async def capture_fetchall(
        tx: SqliteTx, sql: str, params: Iterable[Any] = ()
    ) -> list[dict[str, Any]]:
        projection = sql.split(" FROM ", 1)[0]
        assert "*" not in projection
        assert "encrypted_envelope" not in projection
        assert "source_content_sha256" not in projection
        rows = await fetchall(tx, sql, params)
        fetched.extend(rows)
        rows[0]["postpone_count"] = None
        rows[0]["requarantine_count"] = "2"
        return rows

    monkeypatch.setattr(SqliteTx, "fetchall", capture_fetchall)
    rows = await repository.list_reviewable(10, 0, at)
    assert len(fetched) == 1
    assert set(fetched[0]) == set(rows[0]) | {
        "source_bank",
        "source_memory_id",
        "dedupe_key",
        "expires_at",
        "bank_id",
        "audit_summary",
        "reevaluation",
    }
    assert "encrypted" not in fetched[0]
    assert rows[0]["postpone_count"] == 0
    assert rows[0]["requarantine_count"] == 2


@pytest.mark.asyncio
async def test_queue_filter_scope_status_expiry_and_pagination_parity(
    repository: QuarantineRepository,
) -> None:
    at = "2026-01-01T00:00:00.000Z"
    capacity = Capacity(20, 20, 100_000)
    for qid, bank_id, writer, kind, status, expires in (
        ("a", "bank-a", "main", "retain_request", "pending", None),
        ("b", "bank-b", "main", "recall_request", "postponed", None),
        ("c", "bank-a", "other", "recalled_memory", "review_side_effect_started", None),
        ("d", None, None, "security_event", "pending", None),
        ("expired", "bank-a", "main", "retain_request", "pending", at),
        ("expired-stuck", "bank-a", "main", "retain_request", "review_side_effect_started", at),
        ("reviewing", "bank-a", "main", "retain_request", "review_in_progress", None),
        ("completed", "bank-a", "main", "retain_request", "review_side_effect_completed", at),
        ("allowed", "bank-a", "main", "retain_request", "reviewed_allowed", None),
        ("blocked", "bank-a", "main", "retain_request", "reviewed_blocked", None),
    ):
        value = {
            **item(qid, writer=writer, status=status, expires=expires),
            "bank_id": bank_id,
            "kind": kind,
        }
        await repository.store(value, capacity, mode="id", at=at)

    stats = await repository.stats(at)
    assert stats["review_side_effect_started_items"] == 2
    assert stats["review_side_effect_completed_items"] == 1
    assert stats["expired_items"] == 1
    from memory_router.metrics_http import _metrics_response

    response = await _metrics_response(repository)
    assert "memory_router_review_side_effect_started_items 2" in response.body.decode()

    for filter_, expected in (
        (QueueFilter(), ["a", "b", "c", "completed", "d", "expired-stuck"]),
        (QueueFilter(bank_id="bank-a"), ["a", "c", "completed", "expired-stuck"]),
        (QueueFilter(bank_ids=("bank-a", "bank-b")), ["a", "b", "c", "completed", "expired-stuck"]),
        (QueueFilter(bank_ids=()), []),
        (QueueFilter(writer_id="main"), ["a", "b", "completed", "expired-stuck"]),
        (QueueFilter(principal_id="main"), ["a", "b", "completed", "expired-stuck"]),
        (QueueFilter(kind="recall_request"), ["b"]),
        (QueueFilter(status="pending"), ["a", "d"]),
        (QueueFilter(status="postponed"), ["b"]),
        (QueueFilter(status="review_side_effect_started"), ["c", "expired-stuck"]),
        (QueueFilter(status="review_side_effect_completed"), ["completed"]),
        (QueueFilter(status="reviewed_allowed"), []),
        (QueueFilter(bank_ids=("bank-a",), principal_id="main", status="pending"), ["a"]),
        (QueueFilter(bank_id="bank-b", bank_ids=("bank-a",)), []),
    ):
        rows = await repository.list_reviewable(20, 0, at, filter_)
        assert [row["quarantine_id"] for row in rows] == expected
        assert await repository.count_reviewable(at, filter_) == len(expected)
        page = await repository.list_reviewable(1, 1, at, filter_)
        assert page == rows[1:2]


@pytest.mark.asyncio
async def test_reviewed_request_dedupe_does_not_reopen(repository: QuarantineRepository) -> None:
    capacity = Capacity(10, 10, 100_000)
    original = item("q", dedupe="d")
    await repository.store(original, capacity, mode="request", at="now")
    async with repository.db.transaction() as tx:
        await tx.execute(
            "UPDATE quarantine_items SET status='reviewed_allowed' WHERE quarantine_id='q'"
        )
    replacement = item("new", dedupe="d")
    replacement["sha256"] = "changed"
    await repository.store(replacement, capacity, mode="request", at="later")
    loaded = await repository.get("q")
    assert loaded
    assert loaded["status"] == "reviewed_allowed"
    assert loaded["sha256"] == "abc"


@pytest.mark.asyncio
async def test_capacity_global_bytes_writer_and_expired_replacement(
    repository: QuarantineRepository,
) -> None:
    roomy = Capacity(10, 10, 100_000)
    await repository.store(item("a", writer="w"), roomy, mode="id", at="2026-01-01T00:00:00.000Z")
    item_value = item("b", writer="x")
    capacity_2 = Capacity(1, 10, 100_000)
    with pytest.raises(HttpError) as global_cap:
        await repository.store(
            item_value,
            capacity_2,
            mode="id",
            at="2026-01-01T00:00:01.000Z",
        )
    assert global_cap.value.code == "quarantine_capacity_exceeded"
    item_value_2 = item("b", writer="w")
    capacity_3 = Capacity(10, 1, 100_000)
    with pytest.raises(HttpError) as writer_cap:
        await repository.store(
            item_value_2,
            capacity_3,
            mode="id",
            at="2026-01-01T00:00:01.000Z",
        )
    assert writer_cap.value.code == "quarantine_writer_capacity_exceeded"
    item_value_3 = item("b", writer="x")
    capacity_4 = Capacity(10, 10, 1)
    with pytest.raises(HttpError) as bytes_cap:
        await repository.store(
            item_value_3,
            capacity_4,
            mode="id",
            at="2026-01-01T00:00:01.000Z",
        )
    assert bytes_cap.value.code == "quarantine_capacity_exceeded"

    expired = item("expired", writer="expired-w", expires="2025-01-01T00:00:00.000Z")
    await repository.store(expired, roomy, mode="id", at="2024-01-01T00:00:00.000Z")
    await repository.store(
        expired, Capacity(2, 1, 100_000), mode="id", at="2026-01-01T00:00:00.000Z"
    )


@pytest.mark.asyncio
async def test_unknown_writer_rows_do_not_consume_registered_writer_scope(
    repository: QuarantineRepository,
) -> None:
    at = "2026-01-01T00:00:00.000Z"
    capacity = Capacity(10, 1, 100_000)
    await repository.store(
        item("unknown", writer="w", reason="unknown_writer"), capacity, mode="id", at=at
    )
    await repository.store(item("known", writer="w"), capacity, mode="id", at=at)
    loaded = await repository.get("known")
    assert loaded
    assert loaded["reason"] == "suspicious_content"


@pytest.mark.asyncio
async def test_invented_writers_share_one_unknown_writer_capacity_scope(
    repository: QuarantineRepository,
) -> None:
    at = "2026-01-01T00:00:00.000Z"
    capacity = Capacity(10, 1, 100_000)
    await repository.store(
        item("unknown-a", writer="invented-a", reason="unknown_writer"), capacity, mode="id", at=at
    )
    item_value_4 = item("unknown-b", writer="invented-b", reason="unknown_writer")
    with pytest.raises(HttpError) as writer_cap:
        await repository.store(
            item_value_4,
            capacity,
            mode="id",
            at=at,
        )
    assert writer_cap.value.code == "quarantine_writer_capacity_exceeded"


@pytest.mark.asyncio
async def test_encrypted_bytes_use_unescaped_utf8(repository: QuarantineRepository) -> None:
    value = item("unicode")
    value["encrypted"] = {"v": 1, "data": "é"}
    await repository.store(
        value, Capacity(10, 10, 100_000), mode="id", at="2026-01-01T00:00:00.000Z"
    )
    loaded = await repository.get("unicode")
    assert loaded is not None
    expected = len(
        json.dumps(value["encrypted"], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    assert loaded["encrypted_bytes"] == expected


@pytest.mark.asyncio
async def test_stats_classifies_statuses_and_expiry(repository: QuarantineRepository) -> None:
    cap = Capacity(20, 20, 100_000)
    for qid, status, expires in (
        ("p", "postponed", None),
        ("e", "pending", "2020-01-01T00:00:00.000Z"),
        ("a", "reviewed_allowed", None),
        ("b", "reviewed_blocked", None),
    ):
        value = item(qid, writer=qid, expires=expires)
        await repository.store(value, cap, mode="id", at="2019-01-01T00:00:00.000Z")
        async with repository.db.transaction() as tx:
            await tx.execute(
                "UPDATE quarantine_items SET status=? WHERE quarantine_id=?", (status, qid)
            )
    stats = await repository.stats("2026-01-01T00:00:00.000Z")
    assert stats["postponed_items"] == 1
    assert stats["expired_items"] == 1
    assert stats["reviewed_allowed_items"] == 1
    assert stats["reviewed_blocked_items"] == 1


@pytest.mark.asyncio
async def test_queue_lists_and_counts_side_effect_started_items(
    repository: QuarantineRepository,
) -> None:
    cap = Capacity(20, 20, 100_000)
    await repository.store(item("p"), cap, mode="id", at="2026-01-01T00:00:00.000Z")
    stuck = item("stuck")
    await repository.store(stuck, cap, mode="id", at="2026-01-01T00:00:01.000Z")
    async with repository.db.transaction() as tx:
        await tx.execute(
            "UPDATE quarantine_items SET status='review_side_effect_started' WHERE quarantine_id='stuck'"
        )

    rows = await repository.list_reviewable(10, 0, "2026-01-01T00:00:02.000Z")
    assert [row["quarantine_id"] for row in rows] == ["p", "stuck"]
    assert rows[1]["status"] == "review_side_effect_started"
    assert rows[1]["sha256"] == stuck["sha256"]
    assert "updated_at" in rows[1]

    stats = await repository.stats("2026-01-01T00:00:02.000Z")
    assert stats["review_side_effect_started_items"] == 1
    assert stats["pending_items"] == 1


class FakeStoreTx(SqliteTx):
    dialect = "sqlite"

    def __init__(self, existing: dict[str, object]) -> None:
        self.existing = existing
        self.fetches = 0
        self.executed: list[tuple[str, object]] = []

    async def fetchone(self, sql: str, params: object = None) -> dict[str, object] | None:
        self.fetches += 1
        if self.fetches == 1:
            return dict(self.existing)
        if "pending_count" in sql:
            return {"pending_count": 0, "encrypted_bytes": 0}
        if "COUNT(*) count" in sql:
            return {"count": 0}
        return None

    async def execute(self, sql: str, params: object = None) -> None:
        self.executed.append((sql, params))


@pytest.mark.asyncio
async def test_expired_existing_item_is_reopened_with_fresh_lifetime() -> None:
    existing = {
        "quarantine_id": QID,
        "status": "postponed",
        "kind": "retain_request",
        "reason": "suspicious_content",
        "writer_id": "main",
        "dedupe_key": "d",
        "encrypted_envelope": "{}",
        "encrypted_bytes": 2,
        "postpone_count": 2,
        "requarantine_count": 1,
        "expires_at": "2020-01-01T00:00:00.000Z",
    }
    tx = FakeStoreTx(existing)
    repository = QuarantineRepository(FakeDatabase(tx))  # type: ignore[arg-type]
    item = {
        "quarantine_id": QID,
        "created_at": "2030-01-01T00:00:00.000Z",
        "updated_at": "2030-01-01T00:00:00.000Z",
        "kind": "retain_request",
        "reason": "suspicious_content",
        "writer_id": "main",
        "source": "http",
        "source_bank": None,
        "source_memory_id": None,
        "source_content_sha256": None,
        "dedupe_key": "d",
        "sha256": "a" * 64,
        "encrypted": {"v": 1},
        "status": "pending",
        "postpone_count": 0,
        "expires_at": "2030-02-01T00:00:00.000Z",
    }
    await repository.store(
        item,
        Capacity(10, 10, 1_000_000),
        mode="request",
        at="2030-01-01T00:00:00.000Z",
    )
    update = next(sql for sql, _ in tx.executed if sql.startswith("UPDATE quarantine_items"))
    assert "created_at=?" in update
    assert "status='pending'" in update
    assert "expires_at=?" in update


def test_cleanup_all_deliberately_preserves_reviewed_decisions() -> None:
    from memory_router.maintenance import cleanup_params

    where, _ = cleanup_params("all", None, None)
    assert where == (
        "(status NOT IN ('review_in_progress','review_side_effect_started',"
        "'review_side_effect_completed','reviewed_allowed','reviewed_blocked') OR (kind='blocked_content' AND status='reviewed_allowed'))"
    )


@pytest.mark.asyncio
async def test_queue_filters_narrow_listing_and_count(repository: QuarantineRepository) -> None:
    at = "2026-01-01T00:00:00.000Z"
    capacity = Capacity(10, 0, 100_000)
    first = {**item("q_f1", writer="main"), "bank_id": "bank-a"}
    second = {**item("q_f2", writer="main"), "bank_id": "bank-b"}
    third = item("q_f3", writer=None, reason="unknown_writer")
    for value in (first, second, third):
        await repository.store(value, capacity, mode="id", at=at)

    rows = await repository.list_reviewable(10, 0, at)
    assert [row["quarantine_id"] for row in rows] == ["q_f1", "q_f2", "q_f3"]
    assert rows[0]["bank_id"] == "bank-a"
    assert "bank_id" not in rows[2]

    by_bank = QueueFilter(bank_id="bank-a")
    rows = await repository.list_reviewable(10, 0, at, by_bank)
    assert [row["quarantine_id"] for row in rows] == ["q_f1"]
    assert await repository.count_reviewable(at, by_bank) == 1
    by_banks = QueueFilter(bank_ids=("bank-a", "bank-b"))
    assert await repository.count_reviewable(at, by_banks) == 2
    assert await repository.count_reviewable(at, QueueFilter(writer_id="main")) == 2
    assert await repository.count_reviewable(at, QueueFilter(principal_id="main")) == 2
    assert await repository.count_reviewable(at, QueueFilter(kind="recall_request")) == 0
    assert await repository.count_reviewable(at, QueueFilter(status="postponed")) == 0
    assert await repository.count_reviewable(at, QueueFilter(status="pending")) == 3
    assert await repository.count_reviewable(at, QueueFilter(bank_ids=())) == 0


@pytest.mark.asyncio
async def test_bank_stats_count_only_rows_with_a_real_bank(
    repository: QuarantineRepository,
) -> None:
    at = "2026-01-01T00:00:00.000Z"
    capacity = Capacity(10, 0, 100_000)
    await repository.store({**item("q_s1"), "bank_id": "bank-b"}, capacity, mode="id", at=at)
    await repository.store({**item("q_s2"), "bank_id": "bank-a"}, capacity, mode="id", at=at)
    await repository.store({**item("q_s3"), "bank_id": "bank-a"}, capacity, mode="id", at=at)
    await repository.store(
        item("q_s4", writer=None, reason="unknown_writer"), capacity, mode="id", at=at
    )

    banks = await repository.bank_stats(at)
    assert [entry["bank_id"] for entry in banks] == ["bank-a", "bank-b"]
    bank_a = banks[0]
    assert bank_a["total_items"] == 2
    assert bank_a["pending_items"] == 2
    assert bank_a["postponed_items"] == 0
    assert bank_a["encrypted_bytes"] > 0
    scoped = await repository.bank_stats(at, ("bank-b",))
    assert [entry["bank_id"] for entry in scoped] == ["bank-b"]
    assert await repository.bank_stats(at, ()) == []


@pytest.mark.asyncio
async def test_per_bank_capacity_limits_only_that_bank(repository: QuarantineRepository) -> None:
    at = "2026-01-01T00:00:00.000Z"
    capacity = Capacity(10, 0, 100_000, 1)
    await repository.store({**item("q_b1"), "bank_id": "bank-a"}, capacity, mode="id", at=at)
    value_2 = {**item("q_b2"), "bank_id": "bank-a"}
    with pytest.raises(HttpError) as exhausted:
        await repository.store(value_2, capacity, mode="id", at=at)
    assert exhausted.value.status == 507
    assert exhausted.value.code == "quarantine_bank_capacity_exceeded"
    await repository.store({**item("q_b3"), "bank_id": "bank-b"}, capacity, mode="id", at=at)
    await repository.store(item("q_b4"), capacity, mode="id", at=at)
    unlimited = Capacity(10, 0, 100_000)
    await repository.store({**item("q_b5"), "bank_id": "bank-a"}, unlimited, mode="id", at=at)


@pytest.mark.asyncio
async def test_bank_id_migration_backfills_recalled_memory_only(tmp_path: Path) -> None:
    database_path = tmp_path / "legacy.db"
    connection = sqlite3.connect(database_path)
    connection.executescript(
        """
        CREATE TABLE quarantine_items (
          quarantine_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
          kind TEXT NOT NULL, reason TEXT NOT NULL, writer_id TEXT, source TEXT,
          source_bank TEXT, source_memory_id TEXT, source_content_sha256 TEXT, dedupe_key TEXT,
          sha256 TEXT NOT NULL, encrypted_envelope TEXT, encrypted_bytes INTEGER NOT NULL DEFAULT 0,
          status TEXT NOT NULL, postpone_count INTEGER NOT NULL DEFAULT 0,
          requarantine_count INTEGER NOT NULL DEFAULT 0, expires_at TEXT
        );
        CREATE TABLE quarantine_events (
          event_id TEXT PRIMARY KEY, quarantine_id TEXT NOT NULL, occurred_at TEXT NOT NULL,
          event_type TEXT NOT NULL, details TEXT NOT NULL
        );
        """
    )
    for row in (
        ("q_legacy_mem", "recalled_memory", "recalled_suspicious_memory", "main", "bank-a", "m1"),
        ("q_legacy_retain", "retain_request", "suspicious_content", "main", None, None),
    ):
        connection.execute(
            "INSERT INTO quarantine_items VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                row[0],
                "2026-01-01T00:00:00.000Z",
                "2026-01-01T00:00:00.000Z",
                row[1],
                row[2],
                row[3],
                "openclaw",
                row[4],
                row[5],
                None,
                None,
                "a" * 64,
                json.dumps({"version": 1}),
                13,
                "pending",
                0,
                0,
                None,
            ),
        )
    connection.commit()
    connection.close()

    database = await create_database(f"sqlite:{database_path}")
    try:
        repository = QuarantineRepository(database)
        recalled = await repository.get("q_legacy_mem")
        assert recalled
        assert recalled["bank_id"] == "bank-a"
        retain = await repository.get("q_legacy_retain")
        assert retain
        assert retain["bank_id"] is None
    finally:
        await database.close()


@pytest.mark.asyncio
async def test_admin_detail_omits_absent_metadata_from_real_storage(
    repository: QuarantineRepository,
) -> None:
    stored_item = item(QID, writer="unknown", reason="unknown_writer")
    await repository.store(
        stored_item, Capacity(10, 10, 100_000), mode="request", at="2026-01-01T00:00:00.000Z"
    )
    service = QuarantineAdminService(repository, None, None, None)
    result = await service.read_item(QID)
    assert set(result["record"]).isdisjoint(
        {
            "source_bank",
            "source_memory_id",
            "source_content_sha256",
            "expires_at",
            "bank_id",
            "dedupe_key",
        }
    )
    assert result["record"]["postpone_count"] == 0
    assert result["encrypted"] == stored_item["encrypted"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("cutoff", "selected"),
    [
        ("2026-07-01T01:00:00+02:00", ["before"]),
        ("2026-06-30T23:00:00Z", ["before"]),
        ("2026-06-30T18:00:00-05:00", ["before"]),
        ("2026-06-30T23:00:00.000000000Z", ["before"]),
        ("2026-06-30T23:00:00.000000001Z", ["before", "boundary"]),
        ("2026-07-01T01:00:00.000001+02:00", ["before", "boundary"]),
        ("2026-07-01T00:30:00.1Z", ["before", "boundary", "later", "millisecond"]),
        ("2026-07-01T00:30:00.100000Z", ["before", "boundary", "later", "millisecond"]),
        ("2026-07-01T00:30:00.100000001Z", ["before", "boundary", "later", "millisecond", "tenth"]),
    ],
)
async def test_cleanup_cutoff_instant_ordering(
    repository: QuarantineRepository, cutoff: str, selected: list[str]
) -> None:
    times = {
        "before": "2026-06-30T22:59:59.999Z",
        "boundary": "2026-06-30T23:00:00.000Z",
        "later": "2026-07-01T00:30:00.000Z",
        "millisecond": "2026-07-01T00:30:00.001Z",
        "tenth": "2026-07-01T00:30:00.100Z",
    }
    for qid, created_at in times.items():
        await repository.store(
            {**item(qid), "created_at": created_at},
            Capacity(20, 20, 100_000),
            mode="id",
            at=created_at,
        )
    service = QuarantineAdminService(repository, None, None, None)
    actor = AdminActor(token_scope="cleanup")  # noqa: S106 - scope, not a secret
    preview = await service.cleanup({"older_than": cutoff}, actor)
    assert preview["count"] == len(selected)
    result = await service.cleanup(
        {"older_than": cutoff, "dry_run": False, "expected_count": preview["count"]}, actor
    )
    assert result == {
        "dry_run": False,
        "count": preview["count"],
        "encrypted_bytes": preview["encrypted_bytes"],
    }
    for qid in times:
        assert (await repository.get(qid) is None) == (qid in selected)
