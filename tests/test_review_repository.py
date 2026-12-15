from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from memory_router.db import SqliteDatabase, initialize_schema
from memory_router.errors import HttpError
from memory_router.repository import Capacity, QuarantineRepository
from memory_router.review_repository import (
    claim_review,
    complete_side_effect,
    confirm_side_effect_applied,
    confirm_side_effect_not_applied,
    finish_approve_memory,
    finish_approve_retain,
    finish_reject_memory,
    interrupt_review,
    mark_memory_reviewed,
    postpone,
    recover_interrupted,
    remove,
    require_in_progress,
    require_reviewable,
)
from tests.fakes import (
    QID,
    FakeDatabase,
    FakeReviewTx,
    TxContext,
)


def value(qid: str, *, kind: str = "retain_request", status: str = "pending") -> dict[str, object]:
    return {
        "quarantine_id": qid,
        "created_at": "2026-01-01T00:00:00.000Z",
        "updated_at": "2026-01-01T00:00:00.000Z",
        "kind": kind,
        "reason": "suspicious_content",
        "writer_id": "main",
        "source": "http",
        "source_bank": "main" if kind == "recalled_memory" else None,
        "source_memory_id": "m1" if kind == "recalled_memory" else None,
        "source_content_sha256": "content" if kind == "recalled_memory" else None,
        "dedupe_key": None,
        "sha256": "hash",
        "encrypted": {"v": 1},
        "status": status,
        "postpone_count": 0,
        "requarantine_count": 0,
        "expires_at": None,
    }


@pytest.fixture
async def repo(tmp_path: Path) -> QuarantineRepository:
    db = SqliteDatabase(str(tmp_path / "q.db"))
    await db.initialize()
    await initialize_schema(db)
    repository = QuarantineRepository(db)
    yield repository
    await repository.close()


async def add(repo: QuarantineRepository, item: dict[str, object]) -> None:
    await repo.store(item, Capacity(50, 50, 1_000_000), mode="id", at="2026-01-01T00:00:00.000Z")
    if item["status"] != "pending":
        async with repo.db.transaction() as tx:
            await tx.execute(
                "UPDATE quarantine_items SET status=? WHERE quarantine_id=?",
                (item["status"], item["quarantine_id"]),
            )


@pytest.mark.asyncio
async def test_postpone_mark_memory_and_remove(repo: QuarantineRepository) -> None:
    await add(repo, value("p"))
    result = await postpone(repo, "p", "2026-01-01T00:00:01.000Z")
    assert result["status"] == "postponed"
    assert result["postpone_count"] == 1

    await add(repo, value("m", kind="recalled_memory"))
    await mark_memory_reviewed(repo, "m", "reviewed_allowed", "2026-01-01T00:00:02.000Z")
    reviewed = await repo.get("m")
    assert reviewed
    assert reviewed["status"] == "reviewed_allowed"
    assert reviewed["encrypted"] is None

    await add(repo, value("wrong"))
    with pytest.raises(HttpError) as invalid:
        await mark_memory_reviewed(repo, "wrong", "reviewed_allowed", "now")
    assert invalid.value.code == "invalid_review_action"

    await add(repo, value("r"))
    await remove(repo, "r", "rejected", "now")
    assert await repo.get("r") is None
    with pytest.raises(HttpError):
        await remove(repo, "missing", "rejected", "now")


@pytest.mark.asyncio
async def test_claim_interrupt_finish_approve_and_finish_reject(repo: QuarantineRepository) -> None:
    await add(repo, value("a"))
    claimed = await claim_review(repo, "a", "retain_request", "claim")
    assert claimed["status"] == "pending"
    assert (await repo.get("a"))["status"] == "review_in_progress"  # type: ignore[index]
    await interrupt_review(repo, claimed, "claim", RuntimeError("down"))
    assert (await repo.get("a"))["status"] == "pending"  # type: ignore[index]

    claimed = await claim_review(repo, "a", "retain_request", "failed", side_effect=True)
    assert (await repo.get("a"))["status"] == "review_side_effect_started"  # type: ignore[index]
    await interrupt_review(repo, claimed, "failed", RuntimeError("upstream"))
    assert (await repo.get("a"))["status"] == "pending"  # type: ignore[index]

    await claim_review(repo, "a", "retain_request", "claim2", side_effect=True)
    await complete_side_effect(repo, "a", "claim2", expected_sha256="hash")
    assert (await repo.get("a"))["status"] == "review_side_effect_completed"  # type: ignore[index]
    await finish_approve_retain(repo, "a", "claim2", {"x": 1})
    assert await repo.get("a") is None

    allowed = value("allowed", kind="recalled_memory")
    allowed["source_memory_id"] = "m2"
    await add(repo, allowed)
    await claim_review(repo, "allowed", "recalled_memory", "claim")
    await finish_approve_memory(repo, "allowed", "claim", expected_sha256="hash")
    assert (await repo.get("allowed"))["status"] == "reviewed_allowed"  # type: ignore[index]

    await add(repo, value("m", kind="recalled_memory"))
    await claim_review(repo, "m", "recalled_memory", "claim", side_effect=True)
    await complete_side_effect(repo, "m", "claim", expected_sha256="hash")
    assert (await repo.get("m"))["status"] == "review_side_effect_completed"  # type: ignore[index]
    await finish_reject_memory(repo, "m", "claim")
    assert (await repo.get("m"))["status"] == "reviewed_blocked"  # type: ignore[index]


async def events(repo: QuarantineRepository, qid: str) -> list[tuple[str, dict[str, object]]]:
    async with repo.db.transaction() as tx:
        rows = await tx.fetchall(
            "SELECT event_type,details FROM quarantine_events WHERE quarantine_id=? ORDER BY occurred_at",
            (qid,),
        )
    return [(str(row["event_type"]), json.loads(str(row["details"]))) for row in rows]


@pytest.mark.asyncio
async def test_confirmed_not_applied_restores_postponed_with_prior_state_audit(
    repo: QuarantineRepository,
) -> None:
    await add(repo, value("a"))
    await claim_review(repo, "a", "retain_request", "claim", side_effect=True)

    await confirm_side_effect_not_applied(
        repo, "a", "reconciled", expected_sha256="hash", expected_updated_at="claim"
    )

    item = await repo.get("a")
    assert item
    assert item["status"] == "postponed"
    assert item["updated_at"] == "reconciled"
    assert (
        "review_reconciled",
        {
            "action": "confirmed_not_applied",
            "previous_status": "review_side_effect_started",
        },
    ) in await events(repo, "a")


@pytest.mark.asyncio
async def test_confirmed_applied_finalizes_through_existing_finish_paths(
    repo: QuarantineRepository,
) -> None:
    await add(repo, value("a"))
    await claim_review(repo, "a", "retain_request", "claim", side_effect=True)
    await confirm_side_effect_applied(
        repo,
        "a",
        "reconciled",
        expected_sha256="hash",
        expected_updated_at="claim",
    )
    assert (await repo.get("a"))["status"] == "review_side_effect_completed"  # type: ignore[index]
    await finish_approve_retain(repo, "a", "reconciled", {"writer_id": "main"})
    assert await repo.get("a") is None
    assert [event for event, _ in await events(repo, "a")] == [
        "quarantined",
        "review_side_effect_started",
        "review_reconciled",
        "approved",
    ]

    await add(repo, value("m", kind="recalled_memory"))
    await claim_review(repo, "m", "recalled_memory", "claim", side_effect=True)
    await confirm_side_effect_applied(
        repo,
        "m",
        "reconciled",
        expected_sha256="hash",
        expected_updated_at="claim",
    )
    await finish_reject_memory(repo, "m", "reconciled")
    assert (await repo.get("m"))["status"] == "reviewed_blocked"  # type: ignore[index]


@pytest.mark.asyncio
async def test_confirm_side_effect_rejects_stale_snapshot_and_wrong_state(
    repo: QuarantineRepository,
) -> None:
    await add(repo, value("a"))
    await claim_review(repo, "a", "retain_request", "claim", side_effect=True)

    for expected in (
        {"expected_sha256": "changed", "expected_updated_at": "claim"},
        {"expected_sha256": "hash", "expected_updated_at": "changed"},
    ):
        with pytest.raises(HttpError) as changed:
            await confirm_side_effect_not_applied(repo, "a", "reconciled", **expected)  # type: ignore[arg-type]
        assert changed.value.code == "quarantine_review_changed"
        assert (await repo.get("a"))["status"] == "review_side_effect_started"  # type: ignore[index]

    with pytest.raises(HttpError) as missing:
        await confirm_side_effect_applied(
            repo,
            "missing",
            "reconciled",
            expected_sha256="hash",
            expected_updated_at="claim",
        )
    assert missing.value.status == 404

    await add(repo, value("p"))
    with pytest.raises(HttpError) as invalid:
        await confirm_side_effect_not_applied(
            repo, "p", "reconciled", expected_sha256="hash", expected_updated_at="claim"
        )
    assert invalid.value.code == "invalid_review_action"


@pytest.mark.asyncio
async def test_confirm_side_effect_rechecks_snapshot_under_row_lock() -> None:
    tx = FakeReviewTx(
        {
            "quarantine_id": QID,
            "status": "review_side_effect_started",
            "kind": "retain_request",
            "sha256": "hash",
            "updated_at": "claim",
            "expires_at": None,
        },
        dialect="postgres",
    )
    repository = QuarantineRepository(FakeDatabase(tx))  # type: ignore[arg-type]

    with pytest.raises(HttpError) as changed:
        await confirm_side_effect_applied(
            repository,
            QID,
            "reconciled",
            expected_sha256="hash",
            expected_updated_at="changed",
        )
    assert changed.value.code == "quarantine_review_changed"
    assert not any(sql.startswith("UPDATE quarantine_items") for sql, _ in tx.executed)


@pytest.mark.asyncio
async def test_review_guards_and_noop_interrupt(repo: QuarantineRepository) -> None:
    with pytest.raises(HttpError) as missing:
        await claim_review(repo, "missing", "retain_request", "now")
    assert missing.value.status == 404
    await add(repo, value("x", status="reviewed_allowed"))
    with pytest.raises(HttpError) as finalized:
        await claim_review(repo, "x", "retain_request", "now")
    assert finalized.value.code == "quarantine_already_finalized"

    await add(repo, value("k"))
    with pytest.raises(HttpError) as kind:
        await claim_review(repo, "k", "recalled_memory", "now")
    assert kind.value.code == "invalid_review_action"

    async with repo.db.transaction() as tx:
        with pytest.raises(HttpError):
            await require_reviewable(tx, "missing", "now")
        with pytest.raises(HttpError):
            await require_in_progress(tx, "k", "now")

    claimed = await claim_review(repo, "k", "retain_request", "claim")
    async with repo.db.transaction() as tx:
        await tx.execute("UPDATE quarantine_items SET updated_at='other' WHERE quarantine_id='k'")
    await interrupt_review(repo, claimed, "claim", RuntimeError())
    assert (await repo.get("k"))["status"] == "review_in_progress"  # type: ignore[index]


@pytest.mark.asyncio
async def test_recover_interrupted_only_stale(repo: QuarantineRepository) -> None:
    await add(repo, value("old"))
    await claim_review(repo, "old", "retain_request", "2026-01-01T00:00:00.000Z")
    await add(repo, value("new"))
    await claim_review(repo, "new", "retain_request", "2026-01-01T00:09:30.000Z")
    await recover_interrupted(repo, "2026-01-01T00:10:00.000Z", stale_seconds=300)
    assert (await repo.get("old"))["status"] == "postponed"  # type: ignore[index]
    assert (await repo.get("new"))["status"] == "review_in_progress"  # type: ignore[index]


@pytest.mark.asyncio
async def test_claim_review_recovers_stale_claim_on_demand(repo: QuarantineRepository) -> None:
    await add(repo, value("stale"))
    await claim_review(repo, "stale", "retain_request", "2026-01-01T00:00:00.000Z")
    claimed = await claim_review(
        repo,
        "stale",
        "retain_request",
        "2026-01-01T00:10:00.000Z",
        stale_seconds=300,
    )
    assert claimed["status"] == "postponed"
    current = await repo.get("stale")
    assert current
    assert current["status"] == "review_in_progress"
    assert current["updated_at"] == "2026-01-01T00:10:00.000Z"


@pytest.mark.asyncio
async def test_claim_review_rejects_changed_verified_snapshot(repo: QuarantineRepository) -> None:
    await add(repo, value("snapshot", kind="recalled_memory"))
    original = await repo.get("snapshot")
    assert original is not None
    async with repo.db.transaction() as tx:
        await tx.execute(
            "UPDATE quarantine_items SET sha256=?,updated_at=? WHERE quarantine_id=?",
            ("changed", "2026-01-01T00:00:01.000Z", "snapshot"),
        )
    expected_sha256 = str(original["sha256"])
    expected_updated_at = str(original["updated_at"])
    with pytest.raises(HttpError) as changed:
        await claim_review(
            repo,
            "snapshot",
            "recalled_memory",
            "2026-01-01T00:00:02.000Z",
            expected_sha256=expected_sha256,
            expected_updated_at=expected_updated_at,
        )
    assert changed.value.code == "quarantine_review_changed"


@pytest.mark.asyncio
async def test_postpone_cap_is_rechecked_under_transaction_lock() -> None:
    tx = FakeReviewTx(
        {
            "quarantine_id": QID,
            "status": "postponed",
            "kind": "retain_request",
            "updated_at": "2030-01-01T00:00:00.000Z",
            "expires_at": "2030-02-01T00:00:00.000Z",
            "postpone_count": 3,
        },
        dialect="postgres",
    )
    repository = SimpleNamespace(db=SimpleNamespace(transaction=lambda: TxContext(tx)))

    with pytest.raises(HttpError) as exc:
        await postpone(
            repository,
            QID,
            "2030-01-02T00:00:00.000Z",
            max_postpones=3,
        )
    assert exc.value.code == "postpone_limit_reached"
    assert not any(sql.startswith("UPDATE quarantine_items") for sql, _ in tx.executed)


@pytest.mark.asyncio
async def test_reject_recovers_stale_request_claim_on_demand() -> None:
    tx = FakeReviewTx(
        {
            "quarantine_id": QID,
            "status": "review_in_progress",
            "kind": "retain_request",
            "updated_at": "2020-01-01T00:00:00.000Z",
            "expires_at": "2040-01-01T00:00:00.000Z",
            "encrypted_envelope": None,
        }
    )
    repository = QuarantineRepository(FakeDatabase(tx))  # type: ignore[arg-type]

    await remove(
        repository,
        QID,
        "rejected",
        "2030-01-01T00:00:00.000Z",
        stale_seconds=60,
    )
    assert tx.row is None
    assert any("status='postponed'" in sql for sql, _ in tx.executed)
    assert any(sql.startswith("DELETE FROM quarantine_items") for sql, _ in tx.executed)


@pytest.mark.asyncio
async def test_stale_expired_claim_is_deleted_before_expired_error() -> None:
    tx = FakeReviewTx(
        {
            "quarantine_id": QID,
            "status": "review_in_progress",
            "kind": "retain_request",
            "updated_at": "2020-01-01T00:00:00.000Z",
            "expires_at": "2020-01-02T00:00:00.000Z",
            "encrypted_envelope": None,
        }
    )
    repository = QuarantineRepository(FakeDatabase(tx))  # type: ignore[arg-type]

    with pytest.raises(HttpError) as exc:
        await claim_review(
            repository,
            QID,
            "retain_request",
            "2030-01-01T00:00:00.000Z",
            stale_seconds=60,
        )
    assert exc.value.code == "quarantine_expired"
    assert tx.row is None
    assert any(sql.startswith("DELETE FROM quarantine_items") for sql, _ in tx.executed)


@pytest.mark.asyncio
async def test_side_effect_claim_is_not_stale_recovered() -> None:
    tx = FakeReviewTx(
        {
            "quarantine_id": QID,
            "status": "pending",
            "kind": "retain_request",
            "sha256": "a" * 64,
            "updated_at": "2026-08-09T00:00:00.000Z",
            "expires_at": "2040-01-01T00:00:00.000Z",
            "encrypted_envelope": None,
        }
    )
    repository = QuarantineRepository(FakeDatabase(tx))  # type: ignore[arg-type]

    await claim_review(
        repository,
        QID,
        "retain_request",
        "2026-08-10T00:00:00.000Z",
        60,
        True,
        expected_sha256="a" * 64,
        expected_updated_at="2026-08-09T00:00:00.000Z",
    )
    assert tx.row is not None
    assert tx.row["status"] == "review_side_effect_started"

    with pytest.raises(HttpError) as retry:
        await claim_review(
            repository,
            QID,
            "retain_request",
            "2030-01-01T00:00:00.000Z",
            60,
            True,
        )
    assert retry.value.code == "quarantine_already_finalized"
    assert tx.row is not None
    assert tx.row["status"] == "review_side_effect_started"


@pytest.mark.asyncio
async def test_stale_claim_is_not_recovered_by_claim_review() -> None:
    tx = FakeReviewTx(
        {
            "quarantine_id": QID,
            "status": "review_in_progress",
            "kind": "retain_request",
            "updated_at": "2020-01-01T00:00:00.000Z",
            "encrypted_envelope": None,
        }
    )
    repository = QuarantineRepository(FakeDatabase(tx))  # type: ignore[arg-type]
    with pytest.raises(HttpError) as exc:
        await claim_review(repository, QID, "retain_request", "2030-01-01T00:00:00.000Z")
    assert exc.value.code == "quarantine_already_finalized"
    assert not any("status='postponed'" in sql for sql, _ in tx.executed)


@pytest.mark.asyncio
async def test_review_mutators_recheck_expiry_inside_transaction() -> None:
    row = {
        "quarantine_id": QID,
        "status": "pending",
        "kind": "recalled_memory",
        "updated_at": "2020-01-01T00:00:00.000Z",
        "expires_at": "2020-01-02T00:00:00.000Z",
        "postpone_count": 0,
        "encrypted_envelope": None,
    }
    for action in (
        lambda repo: claim_review(repo, QID, "recalled_memory", "2030-01-01T00:00:00.000Z"),
        lambda repo: postpone(repo, QID, "2030-01-01T00:00:00.000Z"),
        lambda repo: mark_memory_reviewed(
            repo, QID, "reviewed_allowed", "2030-01-01T00:00:00.000Z"
        ),
        lambda repo: remove(repo, QID, "rejected", "2030-01-01T00:00:00.000Z"),
    ):
        tx = FakeReviewTx(row)
        repository = QuarantineRepository(FakeDatabase(tx))  # type: ignore[arg-type]
        with pytest.raises(HttpError) as exc:
            await action(repository)
        assert exc.value.code == "quarantine_expired"
        assert tx.executed == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["retain_request", "recalled_memory"])
async def test_fresh_admin_resumes_committed_side_effect_without_replay(
    repo: QuarantineRepository, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    from unittest.mock import AsyncMock, Mock

    from memory_router import admin
    from memory_router.admin import AdminActor, QuarantineAdminService
    from memory_router.repository import QueueFilter
    from tests.fakes import QID, registry
    from tests.test_admin import exact_item

    payload = (
        {"action": "retain", "writer_id": "main", "body": {"items": [{"content": "hello"}]}}
        if kind == "retain_request"
        else {"action": "recalled_memory", "bank_id": "main", "result": {"id": "m1"}}
    )
    item, decrypted = exact_item(
        kind,
        payload,
        source_bank="main",
        source_memory_id="m1",
        expires_at="2099-01-01T00:00:00.000Z",
    )
    await add(repo, item)
    upstream = SimpleNamespace(retain=AsyncMock(), invalidate_memory=AsyncMock())
    limits = SimpleNamespace(assert_retain_bounds=Mock(), consume_retain=AsyncMock())
    actor = AdminActor(token_scope="review")  # noqa: S106 - scope label, not a secret

    def client() -> QuarantineAdminService:
        return QuarantineAdminService(repo, upstream, registry(), limits)

    finish_name = "finish_approve_retain" if kind == "retain_request" else "finish_reject_memory"
    finish = getattr(admin, finish_name)
    monkeypatch.setattr(
        admin, finish_name, AsyncMock(side_effect=RuntimeError("crash after commit"))
    )

    async def review() -> None:
        if kind == "retain_request":
            await client().approve(QID, {"decrypted": decrypted}, actor)
        else:
            await client().reject(QID, actor)

    with pytest.raises(RuntimeError, match="crash after commit"):
        await review()
    monkeypatch.setattr(admin, finish_name, finish)
    # TTL only expires pending/postponed items, including after a server restart.
    async with repo.db.transaction() as tx:
        await tx.execute("UPDATE quarantine_items SET expires_at=?", ("2000-01-01T00:00:00.000Z",))
    fresh = client()
    queue = await fresh.list_queue(10, 0)
    assert queue["total"] == 1
    assert queue["items"][0]["status"] == "review_side_effect_completed"
    filtered = await fresh.list_queue(10, 0, QueueFilter(status="review_side_effect_completed"))
    assert filtered == queue
    read = await fresh.read_item(QID)
    assert read["encrypted"] == item["encrypted"]
    assert (await fresh.stats())["review_side_effect_completed_items"] == 1
    # Checkpoints cannot be postponed, deleted, or reconciled as uncertain.
    with pytest.raises(HttpError):
        await fresh.postpone(QID, actor)
    with pytest.raises(HttpError):
        await fresh.reconcile(
            QID,
            {
                "action": "confirmed_not_applied",
                "expected_sha256": read["record"]["sha256"],
                "expected_updated_at": read["record"]["updated_at"],
            },
            actor,
        )
    if kind == "retain_request":
        with pytest.raises(HttpError):
            await fresh.reject(QID, actor)
        with pytest.raises(HttpError):
            await fresh.approve(QID, {"decrypted": {**decrypted, "payload": {}}}, actor)
        await fresh.approve(QID, {"decrypted": decrypted}, actor)
        assert await repo.get(QID) is None
        upstream.retain.assert_awaited_once()
        upstream.invalidate_memory.assert_not_awaited()
        limits.consume_retain.assert_awaited_once()
    else:
        with pytest.raises(HttpError):
            await fresh.approve(QID, {"decrypted": decrypted}, actor)
        await fresh.reject(QID, actor)
        assert (await repo.get(QID))["status"] == "reviewed_blocked"
        upstream.invalidate_memory.assert_awaited_once()
        upstream.retain.assert_not_awaited()
