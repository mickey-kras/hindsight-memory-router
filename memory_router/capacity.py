"""Quarantine admission capacity: buckets, shares, and their live usage."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Literal, cast

from . import metrics
from .db import Database, Tx
from .envelope import SUSPICIOUS_PROVIDER_RESPONSE_REASONS, UNKNOWN_API_WRITER_REASONS
from .errors import HttpError
from .logging import log_event
from .observability import current_request_id
from .timestamps import iso_format, parse_iso

logger = logging.getLogger(__name__)
# One admission removes at most this many of the oldest security events.
SECURITY_EVENT_EVICTION_BATCH = 100
# A principal at or above this share of its pending limit is reported before admission fails.
PENDING_CAP_WARNING_PERCENT = 80
type CapacityScope = Literal[
    "pending", "bytes", "security-event", "writer", "unknown-writer", "read", "bank"
]
type CapacityBucket = Literal["write", "read", "security"]

_GLOBAL_CAPACITY_ERROR = ("quarantine_capacity_exceeded", "quarantine capacity is exhausted")
_CAPACITY_ERRORS: dict[CapacityScope, tuple[str, str]] = {
    "pending": _GLOBAL_CAPACITY_ERROR,
    "bytes": _GLOBAL_CAPACITY_ERROR,
    "security-event": (
        "quarantine_security_event_capacity_exceeded",
        "security event identity capacity is exhausted",
    ),
    "writer": (
        "quarantine_writer_capacity_exceeded",
        "writer quarantine capacity is exhausted",
    ),
    "unknown-writer": (
        "quarantine_writer_capacity_exceeded",
        "unknown-writer quarantine reserve is exhausted",
    ),
    "read": (
        "quarantine_read_capacity_exceeded",
        "principal read quarantine capacity is exhausted",
    ),
    "bank": ("quarantine_bank_capacity_exceeded", "bank quarantine capacity is exhausted"),
}


# Blocked reads: recall, reflect, aggregate and provider responses. Retains are always writes.
READ_REASONS = frozenset(
    {
        "suspicious_query",
        "recalled_suspicious_memory",
        "recalled_suspicious_supplemental",
        "recalled_suspicious_aggregate",
        *SUSPICIOUS_PROVIDER_RESPONSE_REASONS,
    }
)
_READ_KINDS = ("recall_request", "recalled_memory")
_BUCKET_SQL: dict[CapacityBucket, str] = {
    "write": "kind='retain_request'",
    "read": (
        "kind<>'retain_request' AND (kind IN ("
        + ",".join(repr(kind) for kind in _READ_KINDS)
        + ") OR reason IN ("
        + ",".join(repr(reason) for reason in sorted(READ_REASONS))
        + "))"
    ),
}
_BUCKET_SQL["security"] = f"NOT ({_BUCKET_SQL['write']}) AND NOT ({_BUCKET_SQL['read']})"


_BUCKET_CASE = (
    "CASE WHEN "
    + _BUCKET_SQL["write"]
    + " THEN 'write' WHEN "
    + _BUCKET_SQL["read"]
    + " THEN 'read' ELSE 'security' END"
)
_EXPIRING_SQL = (
    f"SELECT {_BUCKET_CASE} bucket, COUNT(*) expiring_items, "  # nosec B608  # noqa: S608
    "MIN(expires_at) next_expiry_at FROM quarantine_items "
    "WHERE status IN ('pending','postponed') "
    "AND expires_at IS NOT NULL AND expires_at>? AND expires_at<=? GROUP BY 1"
)


def capacity_bucket(kind: object, reason: object) -> CapacityBucket:
    """Capacity bucket of a quarantine item: reads never block writes, events block neither."""
    if kind == "retain_request":
        return "write"
    if kind in _READ_KINDS or reason in READ_REASONS:
        return "read"
    return "security"


_PENDING_SCOPE_PREFIX = (
    "SELECT COUNT(*) count FROM quarantine_items "
    "WHERE status IN ('pending','postponed') "
    "AND (expires_at IS NULL OR expires_at>?) AND "
)
_CAPACITY_TOTALS_SQL: dict[CapacityBucket, str] = {
    bucket: f"""SELECT
    (SELECT COUNT(*) FROM quarantine_items
     WHERE status IN ('pending','postponed')
     AND (expires_at IS NULL OR expires_at>?) AND {predicate}) pending_count,
    (SELECT COALESCE(SUM(encrypted_bytes),0) FROM quarantine_items
     WHERE encrypted_bytes<>0 AND {predicate}
     AND NOT(status IN ('pending','postponed')
             AND expires_at IS NOT NULL AND expires_at<=?)) encrypted_bytes,
    (SELECT COUNT(*) FROM quarantine_items
     WHERE kind='security_event') security_event_count"""  # nosec B608  # noqa: S608
    for bucket, predicate in _BUCKET_SQL.items()
}


@dataclass(slots=True)
class Capacity:
    """Admission limits. Pending-item and byte limits apply per capacity bucket."""

    max_pending_items: int
    max_pending_items_per_writer: int
    max_encrypted_bytes: int
    max_pending_items_per_bank: int = 0
    max_pending_reads_per_principal: int = 0
    # Unknown writers share this reserve; with 0 they share the per-writer limit.
    unknown_writer_reserve: int = 0
    # Stored security events of all states. With 0, there is no limit.
    max_security_events: int = 0


async def evict_security_events(
    tx: Tx,
    item: Mapping[str, object],
    existing: Mapping[str, object] | None,
    totals: Mapping[str, object],
    capacity: Capacity,
) -> list[dict[str, Any]]:
    """Make room for a new security event: delete the oldest ones, first in, first out.

    A flood of new events cannot stop the record of later events. The caller records
    each deleted event in the audit trail.
    """
    count = int(cast(int, totals.get("security_event_count") or 0))
    limit = capacity.max_security_events
    if item["kind"] != "security_event" or existing is not None or limit <= 0 or count < limit:
        return []
    rows = await tx.fetchall(
        tx.select_for_update(
            "SELECT quarantine_id, created_at FROM quarantine_items WHERE kind='security_event' "
            "ORDER BY COALESCE(last_seen_at, updated_at) ASC, quarantine_id ASC LIMIT ?"
        ),
        (min(count - limit + 1, SECURITY_EVENT_EVICTION_BATCH),),
    )
    for row in rows:
        await tx.execute(
            "DELETE FROM quarantine_items WHERE quarantine_id=?", (row["quarantine_id"],)
        )
    if rows:
        log_event(
            logger,
            "warning",
            "quarantine_security_events_evicted",
            request_id=current_request_id(),
            operation="quarantine_admission",
            outcome="degraded",
            capacity_bucket="security",
            capacity_requested=count + 1,
            capacity_limit=limit,
        )
    return rows


async def limited_pending(
    tx: Tx,
    item: Mapping[str, object],
    bucket: CapacityBucket,
    pending: int,
    capacity: Capacity,
    at: str,
) -> int:
    """The pending count that the item limit of a bucket checks for a new item.

    With an event limit, first in, first out bounds the security events. The other
    items of the security bucket, for example a blocked OpenClaw request, keep the
    item limit, and the events do not use it.
    """
    if bucket != "security" or capacity.max_security_events <= 0:
        return pending
    if item["kind"] == "security_event":
        return 0
    events = await tx.fetchone(
        _PENDING_SCOPE_PREFIX + f"kind='security_event' AND {_BUCKET_SQL['security']}", (at,)
    )
    return pending - int(cast(int, (events or {}).get("count") or 0))


_BUCKET_LABELS: dict[CapacityBucket, str] = {
    "write": "blocked writes",
    "read": "blocked reads",
    "security": "security events",
}


def capacity_error(
    item: Mapping[str, object],
    scope: CapacityScope,
    requested: int,
    limit: int,
    *,
    bank: str | None = None,
) -> HttpError:
    bucket = capacity_bucket(item["kind"], item["reason"])
    metrics.record_admission_capacity_rejection(scope)
    log_event(
        logger,
        "warning",
        "quarantine_capacity_rejected",
        request_id=current_request_id(),
        operation="quarantine_admission",
        error_kind="capacity",
        http_status=507,
        outcome="failed",
        writer_id=(
            "unknown-writer"
            if item["reason"] in {"unknown_writer", *UNKNOWN_API_WRITER_REASONS}
            else item.get("writer_id")
        ),
        bank=bank if bank is not None else item.get("bank_id"),
        reason=f"quarantine-{scope}-capacity",
        capacity_bucket=bucket,
        capacity_requested=requested,
        capacity_limit=limit,
    )
    code, message = _CAPACITY_ERRORS[scope]
    return HttpError(507, code, f"{message} ({_BUCKET_LABELS[bucket]})")


def principal_limit(item: dict[str, Any], capacity: Capacity) -> tuple[CapacityScope | None, int]:
    """The per-principal limit that applies to an item; security events have none."""
    bucket = capacity_bucket(item["kind"], item["reason"])
    if bucket == "read":
        return "read", capacity.max_pending_reads_per_principal
    if bucket == "security":
        return None, 0
    if item.get("reason") == "unknown_writer" and capacity.unknown_writer_reserve > 0:
        return "unknown-writer", capacity.unknown_writer_reserve
    return "writer", capacity.max_pending_items_per_writer


async def scoped_pending_count(tx: Tx, item: dict[str, Any], at: str) -> int:
    bucket = _BUCKET_SQL[capacity_bucket(item["kind"], item["reason"])]
    prefix = f"{_PENDING_SCOPE_PREFIX}{bucket} AND "
    if item.get("reason") == "unknown_writer":
        row = await tx.fetchone(prefix + "reason='unknown_writer'", (at,))
    elif item.get("writer_id") is not None:
        row = await tx.fetchone(
            prefix + "reason <> 'unknown_writer' AND writer_id=?",
            (at, item["writer_id"]),
        )
    else:
        row = await tx.fetchone(
            prefix + "reason <> 'unknown_writer' AND writer_id IS NULL AND kind=?",
            (at, item["kind"]),
        )
    return int((row or {}).get("count") or 0)


def _principal_usage(
    row: dict[str, Any], bucket: str, pending: int, capacity: Capacity
) -> dict[str, Any] | None:
    """One principal's pending usage in a write or read bucket; None when not per principal."""
    if bucket == "security":
        return None
    if bool(row.get("unknown_writer")):
        limit = capacity.unknown_writer_reserve or capacity.max_pending_items_per_writer
        usage: dict[str, Any] = {"bucket": bucket, "unknown_writer": True, "pending_items": pending}
    elif row.get("principal_id") is None:
        return None
    else:
        limit = (
            capacity.max_pending_reads_per_principal
            if bucket == "read"
            else capacity.max_pending_items_per_writer
        )
        usage = {
            "bucket": bucket,
            "principal_id": str(row["principal_id"]),
            "pending_items": pending,
        }
    return usage | ({"limit": limit} if limit > 0 else {})


async def capacity_usage(db: Database, at: str, capacity: Capacity) -> dict[str, Any]:
    """Live pending usage per capacity bucket and per principal, against its limit."""
    statement = (
        f"SELECT {_BUCKET_CASE} bucket, "  # nosec B608  # noqa: S608
        "CASE WHEN reason='unknown_writer' THEN NULL ELSE writer_id END principal_id, "
        "reason='unknown_writer' unknown_writer, COUNT(*) pending_items "
        "FROM quarantine_items WHERE status IN ('pending','postponed') "
        "AND (expires_at IS NULL OR expires_at>?) GROUP BY 1, 2, 3"
    )
    async with db.transaction() as tx:
        rows = await tx.fetchall(statement, (at,))
        identities = await tx.fetchone(
            "SELECT COUNT(*) count FROM quarantine_items WHERE kind='security_event'"
        )
    buckets: dict[str, int] = {"write": 0, "read": 0, "security": 0}
    principals: list[dict[str, Any]] = []
    for row in rows:
        bucket = str(row["bucket"])
        pending = int(row.get("pending_items") or 0)
        buckets[bucket] += pending
        usage = _principal_usage(row, bucket, pending, capacity)
        if usage is not None:
            principals.append(usage)
    principals.sort(
        key=lambda entry: (
            entry["bucket"],
            -entry["pending_items"],
            entry.get("principal_id", ""),
        )
    )
    return {
        "buckets": [
            {
                "bucket": bucket,
                "pending_items": pending,
                "max_pending_items": bucket_limit(bucket, capacity),
            }
            for bucket, pending in buckets.items()
        ],
        "max_pending_items_per_writer": capacity.max_pending_items_per_writer,
        "max_pending_reads_per_principal": capacity.max_pending_reads_per_principal,
        "unknown_writer_reserve": capacity.unknown_writer_reserve,
        "security_event_identities": int((identities or {}).get("count") or 0),
        "security_event_identity_limit": capacity.max_security_events,
        "principals": principals,
    }


def bucket_limit(bucket: str, capacity: Capacity) -> int:
    """Pending limit of a bucket. The event limit bounds the security bucket when it is set."""
    if bucket == "security" and capacity.max_security_events > 0:
        return capacity.max_security_events
    return capacity.max_pending_items


def principals_near_cap(usage: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Principals whose pending count reached the warning share of their pending limit."""
    return [
        {**entry, "at_cap": entry["pending_items"] >= entry["limit"]}
        for entry in usage["principals"]
        if "limit" in entry
        and entry["pending_items"] * 100 >= entry["limit"] * PENDING_CAP_WARNING_PERCENT
    ]


async def quarantine_warnings(
    db: Database, at: str, capacity: Capacity | None, expiry_warning_days: int
) -> dict[str, Any]:
    """Conditions an operator can act on before they cause a refusal or an expiry."""
    near_cap = (
        principals_near_cap(await capacity_usage(db, at, capacity)) if capacity is not None else []
    )
    expiring: dict[str, int] = {"write": 0, "read": 0, "security": 0}
    next_expiry: str | None = None
    if expiry_warning_days > 0:
        until = iso_format(parse_iso(at) + timedelta(days=expiry_warning_days))
        async with db.transaction() as tx:
            rows = await tx.fetchall(_EXPIRING_SQL, (at, until))
        for row in rows:
            expiring[str(row["bucket"])] = int(row.get("expiring_items") or 0)
            expiry = str(row["next_expiry_at"])
            next_expiry = expiry if next_expiry is None else min(next_expiry, expiry)
    warnings: dict[str, Any] = {
        "pending_cap_warning_percent": PENDING_CAP_WARNING_PERCENT,
        "principals_near_cap": near_cap,
        "expiry_warning_days": expiry_warning_days,
        "expiring_items": sum(expiring.values()),
        "expiring_by_bucket": expiring,
    }
    if next_expiry is not None:
        warnings["next_expiry_at"] = next_expiry
    return warnings
