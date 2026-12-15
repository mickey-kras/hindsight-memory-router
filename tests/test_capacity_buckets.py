from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from memory_router.admin import QuarantineAdminService
from memory_router.app import capacity_principals
from memory_router.capacity import capacity_bucket
from memory_router.config import DEFAULT_REGISTRY
from memory_router.db import create_database
from memory_router.errors import HttpError
from memory_router.principals import PrincipalRegistry
from memory_router.quarantine_store import QuarantineLimits, QuarantineStore
from memory_router.rate_limit import InMemoryRateLimiter
from memory_router.repository import QuarantineRepository, QueueFilter
from tests.key_material import rsa_keypair

AT = "2026-09-22T00:00:00.000Z"


@pytest.fixture
async def repository(tmp_path: Path) -> QuarantineRepository:
    database = await create_database(f"sqlite:{tmp_path / 'buckets.db'}")
    try:
        yield QuarantineRepository(database)
    finally:
        await database.close()


def make_store(repository: QuarantineRepository, **limits: int | None) -> QuarantineStore:
    return QuarantineStore(
        rsa_keypair()[0],
        repository,
        QuarantineLimits(rate_limit_max=0, **limits),  # type: ignore[arg-type]
        InMemoryRateLimiter(),
    )


def retain(writer: str, body: str, reason: str = "suspicious_content") -> dict[str, Any]:
    return {
        "timestamp": AT,
        "kind": "retain_request",
        "reason": reason,
        "writerId": writer,
        "bankId": "alpha",
        "payload": {"body": body},
    }


def blocked_read(writer: str, query: str) -> dict[str, Any]:
    return {
        "timestamp": AT,
        "kind": "recall_request",
        "reason": "suspicious_query",
        "writerId": writer,
        "bankId": "alpha",
        "dedupeKey": f"read:{writer}:{query}",
        "payload": {"query": query},
    }


def security_event(writer: str, key: str, reason: str = "denied_endpoint") -> dict[str, Any]:
    return {
        "timestamp": AT,
        "kind": "security_event",
        "reason": reason,
        "writerId": writer,
        "bankId": "alpha",
        "dedupeKey": key,
        "payload": {"path": key},
    }


def principals(*grants: tuple[str, list[str]]) -> PrincipalRegistry:
    return PrincipalRegistry.model_validate(
        {
            "principals": {
                name: {
                    "keys": [
                        {
                            "id": f"{name}-1",
                            "sha256": "0" * 64,
                            "created_at": "2026-09-01T00:00:00Z",
                        }
                    ],
                    "grants": [{"bank": "alpha", "scopes": scopes}],
                }
                for name, scopes in grants
            }
        }
    )


@pytest.mark.parametrize(
    ("kind", "reason", "bucket"),
    [
        ("retain_request", "suspicious_content", "write"),
        ("retain_request", "unknown_writer", "write"),
        ("recall_request", "suspicious_query", "read"),
        ("recalled_memory", "recalled_suspicious_memory", "read"),
        ("security_event", "recalled_suspicious_aggregate", "read"),
        ("blocked_content", "openclaw_suspicious_provider_response", "read"),
        ("security_event", "auth_failed", "security"),
        ("security_event", "denied_endpoint", "security"),
        ("blocked_content", "openclaw_suspicious_request", "security"),
        ("security_event", "openclaw_unknown_writer", "security"),
        ("blocked_content", "suspicious_provider_response", "read"),
        ("blocked_content", "suspicious_request", "security"),
        ("security_event", "unknown_api_writer", "security"),
    ],
)
def test_capacity_bucket_classification(kind: str, reason: str, bucket: str) -> None:
    assert capacity_bucket(kind, reason) == bucket


def test_automatic_split_follows_registered_principals() -> None:
    two = principals(("a", ["memory.retain", "memory.recall"]), ("b", ["memory.recall"]))
    assert capacity_principals(two, DEFAULT_REGISTRY) == (1, 2)
    three = principals(
        ("a", ["memory.retain"]), ("b", ["memory.retain"]), ("c", ["memory.reflect"])
    )
    assert capacity_principals(three, DEFAULT_REGISTRY) == (2, 1)
    assert capacity_principals(None, DEFAULT_REGISTRY) == (1, 1)

    limits = QuarantineLimits(
        max_pending_items=1000, max_item_bytes=1024, retain_principals=3, read_principals=2
    )
    capacity = QuarantineStore(rsa_keypair()[0], None, limits, InMemoryRateLimiter()).capacity
    assert capacity.unknown_writer_reserve == 10
    assert capacity.max_pending_items_per_writer == (1000 - 10) // 3
    assert capacity.max_pending_reads_per_principal == 500
    # Adding a principal shrinks every share.
    limits = QuarantineLimits(
        max_pending_items=1000, max_item_bytes=1024, retain_principals=4, read_principals=2
    )
    capacity = QuarantineStore(rsa_keypair()[0], None, limits, InMemoryRateLimiter()).capacity
    assert capacity.max_pending_items_per_writer == (1000 - 10) // 4


def test_explicit_writer_override_keeps_unknown_writers_in_the_writer_limit() -> None:
    limits = QuarantineLimits(
        max_pending_items_per_writer=100, max_item_bytes=1024, retain_principals=3
    )
    capacity = QuarantineStore(rsa_keypair()[0], None, limits, InMemoryRateLimiter()).capacity
    assert capacity.max_pending_items_per_writer == 100
    assert capacity.unknown_writer_reserve == 0


@pytest.mark.asyncio
async def test_reads_and_security_events_never_block_retains(
    repository: QuarantineRepository,
) -> None:
    store = make_store(repository, max_pending_items=4, retain_principals=1, read_principals=1)
    # Fill the read bucket and add security events for the same principal.
    for index in range(3):
        await store.put(blocked_read("alice", f"q{index}"))
    blocked_read_value = blocked_read("alice", "q3")
    with pytest.raises(HttpError) as read_full:
        await store.put(blocked_read_value)
    assert read_full.value.code == "quarantine_read_capacity_exceeded"
    assert "blocked reads" in read_full.value.message
    for index in range(4):
        await store.put(security_event("alice", f"event-{index}"))
    # The write bucket is untouched: alice's share is (4 - 0 reserve) // 1, bounded to 3.
    for index in range(3):
        await store.put(retain("alice", f"body-{index}"))
    retain_value = retain("alice", "body-3")
    with pytest.raises(HttpError) as write_full:
        await store.put(retain_value)
    assert write_full.value.code == "quarantine_writer_capacity_exceeded"


@pytest.mark.asyncio
async def test_two_writers_cannot_exceed_their_shares(repository: QuarantineRepository) -> None:
    store = make_store(repository, max_pending_items=100, retain_principals=2)
    share = store.capacity.max_pending_items_per_writer
    assert share == (100 - 10) // 2
    for index in range(share):
        await store.put(retain("alice", f"a{index}"))
    retain_value_2 = retain("alice", "one-more")
    with pytest.raises(HttpError) as alice_full:
        await store.put(retain_value_2)
    assert alice_full.value.code == "quarantine_writer_capacity_exceeded"
    for index in range(share):
        await store.put(retain("bob", f"b{index}"))
    retain_value_3 = retain("bob", "one-more")
    with pytest.raises(HttpError):
        await store.put(retain_value_3)


@pytest.mark.asyncio
async def test_unknown_writers_share_a_reserve(repository: QuarantineRepository) -> None:
    store = make_store(repository, max_pending_items=100, retain_principals=1)
    assert store.capacity.unknown_writer_reserve == 10
    for index in range(10):
        await store.put(retain(f"stranger-{index}", "x", reason="unknown_writer"))
    retain_value_4 = retain("stranger-10", "x", reason="unknown_writer")
    with pytest.raises(HttpError) as reserve_full:
        await store.put(retain_value_4)
    assert reserve_full.value.message.startswith("unknown-writer quarantine reserve")
    # Unknown writers never consume a registered writer's share.
    await store.put(retain("alice", "x"))


@pytest.mark.asyncio
async def test_stats_report_bucket_and_principal_usage(repository: QuarantineRepository) -> None:
    store = make_store(repository, max_pending_items=100, retain_principals=2, read_principals=2)
    await store.put(retain("alice", "a"))
    await store.put(retain("alice", "b"))
    await store.put(retain("stranger", "c", reason="unknown_writer"))
    await store.put(blocked_read("bob", "q"))
    await store.put(security_event("alice", "e1"))
    admin = QuarantineAdminService(repository, None, None, None, capacity=store.capacity)
    capacity = (await admin.stats())["capacity"]
    assert {entry["bucket"]: entry["pending_items"] for entry in capacity["buckets"]} == {
        "write": 3,
        "read": 1,
        "security": 1,
    }
    assert capacity["max_pending_items_per_writer"] == 45
    assert capacity["max_pending_reads_per_principal"] == 50
    assert capacity["security_event_identities"] == 1
    assert capacity["principals"] == [
        {"bucket": "read", "principal_id": "bob", "pending_items": 1, "limit": 50},
        {"bucket": "write", "principal_id": "alice", "pending_items": 2, "limit": 45},
        {"bucket": "write", "unknown_writer": True, "pending_items": 1, "limit": 10},
    ]
    writes = await admin.list_queue(10, 0, QueueFilter(bucket="write"))
    assert writes["total"] == 3
    assert {item["kind"] for item in writes["items"]} == {"retain_request"}
    security = await admin.list_queue(10, 0, QueueFilter(bucket="security"))
    assert [item["kind"] for item in security["items"]] == ["security_event"]
