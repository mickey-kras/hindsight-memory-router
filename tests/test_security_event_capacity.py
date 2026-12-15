from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from memory_router.auth import AuthFailureAuditor
from memory_router.db import create_database
from memory_router.errors import HttpError
from memory_router.openclaw import OpenClawFacade
from memory_router.policy import RouterPolicy
from memory_router.quarantine_store import QuarantineLimits, QuarantineStore
from memory_router.rate_limit import InMemoryRateLimiter
from memory_router.repository import QuarantineRepository
from tests.test_quarantine_store import public_key

AT = "2026-09-22T00:00:00.000Z"


def event(key: str, writer: str | None = "alice", bank: str | None = "alpha") -> dict[str, Any]:
    return {
        "timestamp": AT,
        "kind": "security_event",
        "reason": "denied_endpoint",
        "writerId": writer,
        "bankId": bank,
        "dedupeKey": key,
        "payload": {"path": key},
    }


@pytest.fixture
async def repository(tmp_path: Path) -> QuarantineRepository:
    database = await create_database(f"sqlite:{tmp_path / 'audit.db'}")
    try:
        yield QuarantineRepository(database)
    finally:
        await database.close()


def make_store(repository: QuarantineRepository, **limits: int) -> QuarantineStore:
    return QuarantineStore(
        public_key(),
        repository,
        QuarantineLimits(rate_limit_max=0, **limits),
        InMemoryRateLimiter(),
    )


@pytest.mark.asyncio
async def test_facade_audit_junk_cannot_consume_another_principals_capacity(
    repository: QuarantineRepository, caplog: pytest.LogCaptureFixture
) -> None:
    store = make_store(
        repository,
        max_pending_items=4,
        max_pending_items_per_writer=1,
        max_pending_items_per_bank=1,
    )
    policy = RouterPolicy(None, None, None, store, repository)
    facade = OpenClawFacade(policy)
    for padding in range(4):
        await facade._audit("alice", "denied_endpoint", {"junk": padding}, None, bank_id="alpha")
    assert (await repository.stats(AT))["pending_items"] == 1
    assert "openclaw_security_audit_failed" in caplog.text
    await store.put(event("independent", "bob", "beta"))
    assert (await repository.stats(AT))["pending_items"] == 2


@pytest.mark.parametrize(
    "reason", ["unknown_writer", "unknown_api_writer", "openclaw_unknown_writer"]
)
async def test_capacity_warning_omits_unverified_writer(
    repository: QuarantineRepository, caplog: pytest.LogCaptureFixture, reason: str
) -> None:
    store = make_store(repository, max_pending_items=1, max_security_events=0)
    await store.put(event("first"))
    value = {**event("second", "untrusted-path", None), "reason": reason}
    with pytest.raises(HttpError) as full:
        await store.put(value)
    assert full.value.code == "quarantine_capacity_exceeded"
    warning = next(
        record for record in caplog.records if record.msg == "quarantine_capacity_rejected"
    )
    assert vars(warning)["writer_id"] == "unknown-writer"
    assert "untrusted-path" not in caplog.text


@pytest.mark.asyncio
async def test_event_refresh_keeps_exact_principal_and_bank_scopes(
    repository: QuarantineRepository,
) -> None:
    store = make_store(repository, max_pending_items_per_writer=2, max_pending_items_per_bank=2)
    original = await store.put(event("same"))
    assert await store.put(event("same")) == original
    second_bank = await store.put(event("same", bank="Alpha"))
    second_writer = await store.put(event("same", writer="bob"))
    assert len({item["quarantine_id"] for item in (original, second_bank, second_writer)}) == 3
    row = await repository.get(original["quarantine_id"])
    assert row
    assert row["writer_id"] == "alice"
    assert row["bank_id"] == "alpha"
    assert row["requarantine_count"] == 1
    event_value = event("another", writer="carol")
    with pytest.raises(HttpError) as full:
        await store.put(event_value)
    assert full.value.code == "quarantine_bank_capacity_exceeded"
    # Security events have their own identity limit, never the writer's cap.
    await store.put(event("another", bank="beta"))


@pytest.mark.asyncio
async def test_security_events_never_consume_writer_capacity(
    repository: QuarantineRepository,
) -> None:
    store = make_store(repository, max_pending_items_per_writer=1)
    auditor = AuthFailureAuditor(store)
    await auditor.persist("router")
    await auditor.persist("admin")
    await store.put({**event("one"), "reason": "auth_failed"})
    await store.put({**event("two"), "reason": "auth_failed"})
    await store.put(event("anonymous-denied", None, None))
    retain = {
        "timestamp": AT,
        "kind": "retain_request",
        "reason": "suspicious_content",
        "writerId": "alice",
        "bankId": "alpha",
        "payload": {"body": "x"},
    }
    await store.put(retain)
    with pytest.raises(HttpError) as writer_full:
        await store.put({**retain, "payload": {"body": "y"}})
    assert writer_full.value.code == "quarantine_writer_capacity_exceeded"
    assert "blocked writes" in writer_full.value.message


@pytest.mark.asyncio
async def test_event_limit_removes_the_oldest_events_and_survives_restart(tmp_path: Path) -> None:
    url = f"sqlite:{tmp_path / 'shared.db'}"
    limits = {"max_pending_items_per_writer": 0, "max_security_events": 64}
    databases = [await create_database(url), await create_database(url)]
    stores = [make_store(QuarantineRepository(db), **limits) for db in databases]
    try:
        # Two routers admit events at the same time: each one is stored, and none fails.
        await asyncio.gather(*(stores[index % 2].put(event(str(index))) for index in range(70)))
        assert (await stores[0].repository.stats(AT))["total_items"] == 64
    finally:
        await asyncio.gather(*(database.close() for database in databases))

    database = await create_database(url)
    try:
        store = make_store(QuarantineRepository(database), **limits)
        newest = await store.put(event("after-restart"))
        assert (await store.repository.stats(AT))["total_items"] == 64
        assert await store.repository.get(newest["quarantine_id"]) is not None
        async with database.transaction() as tx:
            removed = await tx.fetchall(
                "SELECT details FROM quarantine_events WHERE event_type='cleanup'"
            )
        assert len(removed) == 7
        assert all("security_event_limit" in row["details"] for row in removed)
    finally:
        await database.close()


@pytest.mark.asyncio
async def test_event_limit_removes_the_event_seen_longest_ago(
    repository: QuarantineRepository,
) -> None:
    store = make_store(repository, max_security_events=2)
    first = await store.put({**event("first"), "timestamp": "2026-09-22T00:00:01.000Z"})
    second = await store.put({**event("second"), "timestamp": "2026-09-22T00:00:02.000Z"})
    # A repeat makes the first event the latest one.
    await store.put({**event("first"), "timestamp": "2026-09-22T00:00:03.000Z"})
    await store.put({**event("third"), "timestamp": "2026-09-22T00:00:04.000Z"})

    assert await repository.get(second["quarantine_id"]) is None
    kept = await repository.get(first["quarantine_id"])
    assert kept is not None
    assert kept["requarantine_count"] == 1


@pytest.mark.asyncio
async def test_event_limit_counts_a_repeat_that_keeps_the_stored_envelope(
    repository: QuarantineRepository, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(repository, max_security_events=2)
    # The stored wrap is current, so a repeat only counts: updated_at stays.
    monkeypatch.setattr(store, "_wrap_is_current", lambda _envelope: True)
    first = await store.put({**event("first"), "timestamp": "2026-09-22T00:00:01.000Z"})
    second = await store.put({**event("second"), "timestamp": "2026-09-22T00:00:02.000Z"})
    await store.put({**event("first"), "timestamp": "2026-09-22T00:00:03.000Z"})
    kept = await repository.get(first["quarantine_id"])
    assert kept is not None
    assert kept["updated_at"] == "2026-09-22T00:00:01.000Z"
    assert kept["requarantine_count"] == 1

    await store.put({**event("third"), "timestamp": "2026-09-22T00:00:04.000Z"})

    assert await repository.get(second["quarantine_id"]) is None
    assert await repository.get(first["quarantine_id"]) is not None


@pytest.mark.asyncio
async def test_event_limit_frees_the_bytes_of_the_removed_events(
    repository: QuarantineRepository,
) -> None:
    await make_store(repository).put(event("a"))
    await make_store(repository).put(event("b"))
    async with repository.db.transaction() as tx:
        row = await tx.fetchone("SELECT SUM(encrypted_bytes) used FROM quarantine_items")
    used = int(row["used"])
    # The byte limit holds two events and no third one.
    store = make_store(repository, max_security_events=2, max_encrypted_bytes=used + 16)

    newest = await store.put(event("c"))

    assert await repository.get(newest["quarantine_id"]) is not None
    assert (await repository.stats(AT))["total_items"] == 2


@pytest.mark.asyncio
async def test_event_limit_applies_to_anonymous_authentication_failures(
    repository: QuarantineRepository,
) -> None:
    store = make_store(repository, max_security_events=2)
    for index in range(3):
        await store.put({**event(str(index), None, None), "reason": "auth_failed"})
    assert (await repository.stats(AT))["total_items"] == 2


def blocked_request(text: str) -> dict[str, Any]:
    return {
        "timestamp": AT,
        "kind": "blocked_content",
        "reason": "suspicious_content",
        "writerId": "alice",
        "bankId": "alpha",
        "payload": {"request": {"query": text}},
    }


@pytest.mark.asyncio
async def test_event_limit_keeps_the_item_limit_for_other_security_items(
    repository: QuarantineRepository,
) -> None:
    store = make_store(
        repository, max_security_events=10, max_pending_items=2, max_pending_items_per_writer=0
    )
    # The events are more than the item limit. They do not use it.
    for index in range(5):
        await store.put(event(str(index)))
    await store.put(blocked_request("first"))
    await store.put(blocked_request("second"))

    blocked_request_value = blocked_request("third")
    with pytest.raises(HttpError) as error:
        await store.put(blocked_request_value)

    assert error.value.code == "quarantine_capacity_exceeded"
    await store.put(event("still-recorded"))


@pytest.mark.asyncio
async def test_event_limit_of_zero_keeps_each_event(repository: QuarantineRepository) -> None:
    store = make_store(repository, max_security_events=0, max_pending_items=100)
    for index in range(70):
        await store.put(event(str(index)))
    assert (await repository.stats(AT))["total_items"] == 70


@pytest.mark.asyncio
async def test_security_events_use_their_own_retention(repository: QuarantineRepository) -> None:
    store = make_store(repository, item_ttl_days=30, security_event_ttl_days=90)
    stored_event = await store.put(event("kept-longer"))
    retain = await store.put(
        {
            "timestamp": AT,
            "kind": "retain_request",
            "reason": "suspicious_content",
            "writerId": "alice",
            "bankId": "alpha",
            "payload": {"body": "x"},
        }
    )
    rows = [await repository.get(item["quarantine_id"]) for item in (stored_event, retain)]
    assert [row and row["expires_at"] for row in rows] == [
        "2026-12-21T00:00:00.000Z",
        "2026-10-22T00:00:00.000Z",
    ]


@pytest.mark.asyncio
async def test_a_held_item_keeps_its_latest_twenty_times(repository: QuarantineRepository) -> None:
    store = make_store(repository)
    times = [f"2026-09-22T00:00:{second:02d}.000Z" for second in range(25)]
    for at in times:
        stored_event = await store.put({**event("repeat"), "timestamp": at})
    row = await repository.get(stored_event["quarantine_id"])
    assert row is not None
    assert row["requarantine_count"] == 24
    assert row["occurrences"] == times[-20:]
    assert (await repository.list_reviewable(1, 0, AT))[0]["occurrences"] == times[-20:]


@pytest.mark.asyncio
async def test_security_event_without_producer_key_is_still_scoped_and_deduplicated(
    repository: QuarantineRepository,
) -> None:
    store = make_store(repository)
    anonymous = event("payload", None, None)
    anonymous.pop("dedupeKey")
    original = await store.put(anonymous)
    repeated = await store.put(anonymous)
    attributed = await store.put({**anonymous, "writerId": "anonymous"})
    assert original == repeated
    assert original["quarantine_id"] != attributed["quarantine_id"]
