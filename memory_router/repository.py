from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

from .audit_sink import queue_audit_event
from .blocked_exceptions import scanner_policy_digest
from .canonical import canonical_json, sha256_hex
from .capacity import (
    _BUCKET_SQL,
    _CAPACITY_TOTALS_SQL,
    Capacity,
    CapacityBucket,
    capacity_bucket,
    capacity_error,
    capacity_usage,
    evict_security_events,
    limited_pending,
    principal_limit,
    quarantine_warnings,
    scoped_pending_count,
)
from .db import Database, Tx
from .dedupe import document_fields
from .errors import HttpError
from .logging import log_event
from .occurrences import occurrence_list, record_occurrence
from .timestamps import iso_now, parse_iso

logger = logging.getLogger(__name__)
# Bound both bind count (400) and OR depth below SQLite's conservative limits.
MEMORY_REVIEW_BATCH_SIZE = 200
type MemoryIdentity = tuple[str, str]
PENDING = "pending"
POSTPONED = "postponed"
REVIEW_IN_PROGRESS = "review_in_progress"
REVIEW_SIDE_EFFECT_STARTED = "review_side_effect_started"
REVIEW_SIDE_EFFECT_COMPLETED = "review_side_effect_completed"
REVIEWED_ALLOWED = "reviewed_allowed"
REVIEWED_BLOCKED = "reviewed_blocked"
# A hold that a later full-document retain of its document replaced (#1023).
SUPERSEDED = "superseded"
REVIEWABLE_STATUSES = frozenset({PENDING, POSTPONED})
IN_REVIEW_STATUSES = frozenset(
    {REVIEW_IN_PROGRESS, REVIEW_SIDE_EFFECT_STARTED, REVIEW_SIDE_EFFECT_COMPLETED}
)
FINAL_STATUSES = frozenset({REVIEWED_ALLOWED, REVIEWED_BLOCKED})
CLEANUP_FILTER_SQL = (
    "status NOT IN ("
    + ",".join(
        repr(status)
        for status in (
            PENDING,
            POSTPONED,
            REVIEW_IN_PROGRESS,
            REVIEW_SIDE_EFFECT_STARTED,
            REVIEW_SIDE_EFFECT_COMPLETED,
            REVIEWED_ALLOWED,
            REVIEWED_BLOCKED,
        )
        if status in IN_REVIEW_STATUSES | FINAL_STATUSES
    )
    + ")"
)
REVIEWABLE_FILTER_SQL = (
    "status IN (" + ",".join(repr(status) for status in (PENDING, POSTPONED)) + ")"
)

STAT_KEYS = (
    "total_items",
    "pending_items",
    "postponed_items",
    "review_side_effect_started_items",
    "review_side_effect_completed_items",
    "expired_items",
    "reviewed_allowed_items",
    "reviewed_blocked_items",
    "superseded_items",
    "encrypted_bytes",
    "event_count",
)

_MEMORY_SELECT = "SELECT * FROM quarantine_items WHERE source_bank=? AND source_memory_id=?"
_REQUEST_SELECT = "SELECT * FROM quarantine_items WHERE dedupe_key=?"
_RETAIN_DOCUMENT_SELECT = (
    "SELECT * FROM quarantine_items WHERE dedupe_key IN (?,?) ORDER BY dedupe_key"
)
_ID_SELECT = "SELECT * FROM quarantine_items WHERE quarantine_id=?"
_SUMMARY_COLUMNS = (
    "quarantine_id",
    "created_at",
    "updated_at",
    "kind",
    "reason",
    "writer_id",
    "source",
    "source_bank",
    "source_memory_id",
    "dedupe_key",
    "sha256",
    "status",
    "postpone_count",
    "requarantine_count",
    "occurrences",
    "encrypted_bytes",
    "expires_at",
    "bank_id",
    "audit_summary",
    "reevaluation",
)


@dataclass(frozen=True, slots=True)
class MemoryReviewState:
    status: str
    source_content_sha256: str | None


@dataclass(frozen=True, slots=True)
class AdmissionSnapshot:
    fingerprint: str | None

    @classmethod
    def capture(cls, item: dict[str, Any] | None) -> AdmissionSnapshot:
        return cls(sha256_hex(canonical_json(item)) if item is not None else None)


@dataclass(frozen=True, slots=True)
class AdmissionEvidence:
    plaintext: str

    def matches(self, incoming_sha: str, existing: dict[str, Any]) -> bool:
        if sha256_hex(self.plaintext) != incoming_sha:
            return False
        envelope = existing.get("encrypted")
        if not isinstance(envelope, dict):
            return False
        created_at = envelope.get("created_at")
        if not isinstance(created_at, str):
            return False
        try:
            parse_iso(created_at)
            value = json.loads(self.plaintext)
            value["created_at"] = created_at
            return sha256_hex(canonical_json(value)) == existing.get("sha256")
        except (ValueError, TypeError):
            return False


@dataclass(frozen=True, slots=True)
class QueueFilter:
    bank_id: str | None = None
    bank_ids: tuple[str, ...] | None = None
    writer_id: str | None = None
    principal_id: str | None = None
    kind: str | None = None
    status: str | None = None
    bucket: CapacityBucket | None = None
    # Only items that a scan with the current rules passed.
    would_pass: bool = False

    def active(self) -> bool:
        return any(
            value is not None
            for value in (
                self.bank_id,
                self.bank_ids,
                self.writer_id,
                self.principal_id,
                self.kind,
                self.status,
                self.bucket,
                self.would_pass or None,
            )
        )

    def with_bank_scope(self, bank_ids: tuple[str, ...]) -> QueueFilter:
        return QueueFilter(
            bank_ids=bank_ids,
            writer_id=self.writer_id,
            principal_id=self.principal_id,
            kind=self.kind,
            status=self.status,
            bucket=self.bucket,
            would_pass=self.would_pass,
        )


QUEUE_FILTER_PARAMS = (
    "bank_id",
    "writer_id",
    "principal_id",
    "kind",
    "status",
    "bucket",
    "would_pass",
)
# A stored re-evaluation that passes, for the held digest and the current rules. The pattern
# follows the key order of reevaluation_record; current_reevaluation makes the same check.
# The patterns are parameters: a percent sign in the statement is a placeholder for PostgreSQL.
_CLEAN_RESCAN_SQL = "reevaluation LIKE ? || sha256 || ?"
_CLEAN_RESCAN_HEAD = '{"would_pass":true,"evaluated_at":"%","sha256":"'
QUEUE_BUCKETS: frozenset[CapacityBucket] = frozenset({"write", "read", "security"})
QUEUE_KINDS = frozenset(
    {"retain_request", "recall_request", "recalled_memory", "security_event", "blocked_content"}
)
QUEUE_STATUSES = frozenset(
    {
        PENDING,
        POSTPONED,
        REVIEW_SIDE_EFFECT_STARTED,
        REVIEW_SIDE_EFFECT_COMPLETED,
        REVIEWED_ALLOWED,
        REVIEWED_BLOCKED,
    }
)


def parse_queue_page(params: Any) -> tuple[int, int]:
    """Return the limit and the offset of a queue request."""
    if len(params.getlist("limit")) > 1 or len(params.getlist("offset")) > 1:
        raise HttpError(400, "invalid_query", "limit or offset is invalid")
    try:
        limit = int(params.get("limit", "100"))
        offset = int(params.get("offset", "0"))
    except ValueError as exc:
        raise HttpError(400, "invalid_query", "invalid integer query parameter") from exc
    if not 1 <= limit <= 500 or offset < 0:
        raise HttpError(400, "invalid_query", "integer query parameter out of range")
    return limit, offset


def parse_queue_filter(params: Any) -> QueueFilter:
    values: dict[str, str] = {}
    for name in QUEUE_FILTER_PARAMS:
        entries = params.getlist(name)
        if len(entries) > 1:
            raise HttpError(400, "invalid_query", f"{name} is invalid")
        if entries:
            values[name] = entries[0]
    if values.get("kind") is not None and values["kind"] not in QUEUE_KINDS:
        raise HttpError(400, "invalid_query", "kind is invalid")
    if values.get("status") is not None and values["status"] not in QUEUE_STATUSES:
        raise HttpError(400, "invalid_query", "status is invalid")
    bucket = values.get("bucket")
    if bucket is not None and bucket not in QUEUE_BUCKETS:
        raise HttpError(400, "invalid_query", "bucket is invalid")
    if values.get("would_pass") not in (None, "true"):
        raise HttpError(400, "invalid_query", "would_pass is invalid")
    return QueueFilter(
        bank_id=values.get("bank_id"),
        writer_id=values.get("writer_id"),
        principal_id=values.get("principal_id"),
        kind=values.get("kind"),
        status=values.get("status"),
        bucket=bucket,
        would_pass="would_pass" in values,
    )


def _filter_clause(filter_: QueueFilter) -> tuple[str, list[Any]]:
    clause = ""
    params: list[Any] = []
    conditions: list[str] = []
    if filter_.bank_id is not None:
        conditions.append("bank_id=?")
        params.append(filter_.bank_id)
    if filter_.bank_ids is not None:
        if not filter_.bank_ids:
            conditions.append("1=0")
        else:
            conditions.append("bank_id IN (" + ",".join("?" for _ in filter_.bank_ids) + ")")
            params.extend(filter_.bank_ids)
    if filter_.writer_id is not None:
        conditions.append("writer_id=?")
        params.append(filter_.writer_id)
    if filter_.principal_id is not None:
        conditions.append("writer_id=?")
        params.append(filter_.principal_id)
    if filter_.kind is not None:
        conditions.append("kind=?")
        params.append(filter_.kind)
    if filter_.status is not None:
        conditions.append("status=?")
        params.append(filter_.status)
    if filter_.bucket is not None:
        conditions.append(f"({_BUCKET_SQL[filter_.bucket]})")
    if filter_.would_pass:
        conditions.append(_CLEAN_RESCAN_SQL)
        params.extend([_CLEAN_RESCAN_HEAD, f'","scanner_policy":"{scanner_policy_digest()}",%'])
    if conditions:
        clause = " AND " + " AND ".join(conditions)
    return clause, params


def stored(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    result = dict(row)
    envelope = result.pop("encrypted_envelope", None)
    result["encrypted"] = json.loads(str(envelope)) if envelope is not None else None
    result["postpone_count"] = int(result.get("postpone_count") or 0)
    result["requarantine_count"] = int(result.get("requarantine_count") or 0)
    result["occurrences"] = occurrence_list(result.get("occurrences"))
    result["reevaluation"] = current_reevaluation(result)
    return result


def current_reevaluation(row: dict[str, Any]) -> dict[str, Any] | None:
    """The stored re-evaluation, only while it describes the held content and the current rules."""
    raw = row.get("reevaluation")
    if raw is None:
        return None
    record = json.loads(str(raw))
    current = (
        record.get("sha256") == row.get("sha256")
        and record.get("scanner_policy") == scanner_policy_digest()
    )
    return record if current else None


_PENDING_OF_DOCUMENT = (
    "SELECT quarantine_id FROM quarantine_items WHERE document_key=? "
    "AND status IN ('pending','postponed') AND quarantine_id<>? AND created_at<?"
)


async def supersede_document(
    tx: Tx, document_key: str, at: str, *, superseded_by: str | None, before: str | None = None
) -> list[str]:
    """Mark the older pending holds of a document superseded and return their ids.

    Approving an older hold would replace the full document with older text. An append
    never supersedes, as only the held append has its text. A superseded hold is not
    live: its identity reopens it, as for an expired hold. Only holds admitted before
    `before` (default `at`) are older than the write.
    """
    rows = await tx.fetchall(
        tx.select_for_update(_PENDING_OF_DOCUMENT),
        (document_key, superseded_by or "", before or at),
    )
    for row in rows:
        await tx.execute(
            "UPDATE quarantine_items SET status=?,updated_at=? WHERE quarantine_id=?",
            (SUPERSEDED, at, row["quarantine_id"]),
        )
        details = {"superseded_by": superseded_by} if superseded_by else {"stored": True}
        await insert_event(tx, row["quarantine_id"], "superseded", at, details)
    return [str(row["quarantine_id"]) for row in rows]


async def insert_event(
    tx: Tx,
    quarantine_id: str,
    event_type: str,
    at: str,
    details: dict[str, Any] | None = None,
    *,
    actor: str | None = None,
) -> None:
    payload = dict(details) if details else {}
    if actor is not None:
        payload["actor"] = actor
    event_id = str(uuid.uuid4())
    await tx.execute(
        "INSERT INTO quarantine_events(event_id,quarantine_id,occurred_at,event_type,details) VALUES(?,?,?,?,?)",
        (event_id, quarantine_id, at, event_type, json.dumps(payload, separators=(",", ":"))),
    )
    if tx.audit_outbox:
        await queue_audit_event(tx, event_id, quarantine_id, at, event_type, payload)


class QuarantineRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    async def ping(self) -> None:
        await self.db.ping()

    async def close(self) -> None:
        await self.db.close()

    async def get(self, quarantine_id: str) -> dict[str, Any] | None:
        async with self.db.transaction() as tx:
            return stored(await tx.fetchone(_ID_SELECT, (quarantine_id,)))

    async def find_memory_state(self, bank_id: str, memory_id: str) -> dict[str, Any] | None:
        async with self.db.transaction() as tx:
            return stored(await tx.fetchone(_MEMORY_SELECT, (bank_id, memory_id)))

    async def find_memory_review_states(
        self, identities: Sequence[MemoryIdentity]
    ) -> dict[MemoryIdentity, MemoryReviewState]:
        keys = list(dict.fromkeys(identities))
        if not keys:
            return {}
        states: dict[MemoryIdentity, MemoryReviewState] = {}
        # Keep batches in one snapshot and release locks before scans/writes.
        # SQLite already reserves writes; PostgreSQL needs repeatable read.
        async with self.db.transaction() as tx:
            if tx.dialect == "postgres":
                await tx.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            for start in range(0, len(keys), MEMORY_REVIEW_BATCH_SIZE):
                batch = keys[start : start + MEMORY_REVIEW_BATCH_SIZE]
                # Expiry must not bypass a stored review decision.
                statement = (
                    "SELECT source_bank,source_memory_id,status,source_content_sha256 "
                    "FROM quarantine_items WHERE "  # nosec B608  # noqa: S608
                    + " OR ".join("(source_bank=? AND source_memory_id=?)" for _ in batch)
                )
                rows = await tx.fetchall(statement, [part for key in batch for part in key])
                for row in rows:
                    states[(row["source_bank"], row["source_memory_id"])] = MemoryReviewState(
                        row["status"], row["source_content_sha256"]
                    )
        return states

    async def find_request_state(
        self, dedupe_key: str, *, legacy_dedupe_key: str | None = None
    ) -> dict[str, Any] | None:
        async with self.db.transaction() as tx:
            return await _find_request(tx, dedupe_key, legacy_dedupe_key)

    async def list_reviewable(
        self, limit: int, offset: int, at: str, filter_: QueueFilter | None = None
    ) -> list[dict[str, Any]]:
        clause, params = _filter_clause(filter_) if filter_ is not None else ("", [])
        statement = (
            "SELECT "  # nosec B608  # noqa: S608
            + ",".join(_SUMMARY_COLUMNS)
            + " FROM quarantine_items WHERE (status IN ('review_side_effect_started','review_side_effect_completed') OR (status IN ('pending','postponed') "
            "AND NOT(expires_at IS NOT NULL AND expires_at<=?)))"
            + clause
            + " ORDER BY created_at ASC, quarantine_id ASC LIMIT ? OFFSET ?"
        )
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(statement, (at, *params, limit, offset))
        for row in rows:
            row["postpone_count"] = int(row.get("postpone_count") or 0)
            row["requarantine_count"] = int(row.get("requarantine_count") or 0)
            row["occurrences"] = occurrence_list(row.get("occurrences"))
            row["reevaluation"] = current_reevaluation(row)
        return [_summary(row) for row in rows]

    async def count_reviewable(self, at: str, filter_: QueueFilter) -> int:
        clause, params = _filter_clause(filter_)
        statement = (
            "SELECT COUNT(*) count FROM quarantine_items "  # nosec B608  # noqa: S608
            "WHERE (status IN ('review_side_effect_started','review_side_effect_completed') OR (status IN ('pending','postponed') "
            "AND NOT(expires_at IS NOT NULL AND expires_at<=?)))" + clause
        )
        async with self.db.transaction() as tx:
            row = await tx.fetchone(statement, (at, *params))
        return int((row or {}).get("count") or 0)

    async def stats(self, at: str) -> dict[str, int]:
        async with self.db.transaction() as tx:
            row = (
                await tx.fetchone(
                    """SELECT COUNT(*) total_items,
              SUM(CASE WHEN status='pending' AND NOT(expires_at IS NOT NULL AND expires_at<=?) THEN 1 ELSE 0 END) pending_items,
              SUM(CASE WHEN status='postponed' AND NOT(expires_at IS NOT NULL AND expires_at<=?) THEN 1 ELSE 0 END) postponed_items,
              SUM(CASE WHEN status='review_side_effect_started' THEN 1 ELSE 0 END) review_side_effect_started_items,
              SUM(CASE WHEN status='review_side_effect_completed' THEN 1 ELSE 0 END) review_side_effect_completed_items,
              SUM(CASE WHEN status IN ('pending','postponed') AND expires_at IS NOT NULL AND expires_at<=? THEN 1 ELSE 0 END) expired_items,
              SUM(CASE WHEN status='reviewed_allowed' THEN 1 ELSE 0 END) reviewed_allowed_items,
              SUM(CASE WHEN status='reviewed_blocked' THEN 1 ELSE 0 END) reviewed_blocked_items,
              SUM(CASE WHEN status='superseded' THEN 1 ELSE 0 END) superseded_items,
              COALESCE(SUM(CASE WHEN status IN ('pending','postponed') AND expires_at IS NOT NULL AND expires_at<=? THEN 0 ELSE encrypted_bytes END),0) encrypted_bytes FROM quarantine_items""",
                    (at, at, at, at),
                )
                or {}
            )
            events = await tx.fetchone("SELECT COUNT(*) event_count FROM quarantine_events") or {}
        return {key: int(row.get(key) or 0) for key in STAT_KEYS if key != "event_count"} | {
            "event_count": int(events.get("event_count") or 0)
        }

    async def capacity_usage(self, at: str, capacity: Capacity) -> dict[str, Any]:
        return await capacity_usage(self.db, at, capacity)

    async def warnings(
        self, at: str, capacity: Capacity | None, expiry_warning_days: int
    ) -> dict[str, Any]:
        return await quarantine_warnings(self.db, at, capacity, expiry_warning_days)

    async def bank_stats(
        self, at: str, bank_ids: tuple[str, ...] | None = None
    ) -> list[dict[str, Any]]:
        clause = ""
        params: list[Any] = [at, at, at]
        if bank_ids is not None:
            if not bank_ids:
                return []
            clause = " AND banks.bank_id IN (" + ",".join("?" for _ in bank_ids) + ")"
            params.extend(bank_ids)
        statement = (
            """WITH banks AS (
                SELECT quarantine_id, bank_id FROM quarantine_items WHERE bank_id IS NOT NULL
                UNION
                SELECT quarantine_id, bank_id FROM quarantine_review_banks
              )
              SELECT banks.bank_id,
              COUNT(*) total_items,
              SUM(CASE WHEN status='pending' AND NOT(expires_at IS NOT NULL AND expires_at<=?) THEN 1 ELSE 0 END) pending_items,
              SUM(CASE WHEN status='postponed' AND NOT(expires_at IS NOT NULL AND expires_at<=?) THEN 1 ELSE 0 END) postponed_items,
              COALESCE(SUM(CASE WHEN status IN ('pending','postponed') AND expires_at IS NOT NULL AND expires_at<=? THEN 0 ELSE encrypted_bytes END),0) encrypted_bytes
              FROM banks JOIN quarantine_items USING(quarantine_id) WHERE banks.bank_id IS NOT NULL"""  # nosec B608  # noqa: S608
            + clause
            + " GROUP BY banks.bank_id ORDER BY banks.bank_id ASC"
        )
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(statement, params)
        return [
            {
                "bank_id": str(row["bank_id"]),
                "total_items": int(row.get("total_items") or 0),
                "pending_items": int(row.get("pending_items") or 0),
                "postponed_items": int(row.get("postponed_items") or 0),
                "encrypted_bytes": int(row.get("encrypted_bytes") or 0),
            }
            for row in rows
        ]

    async def store(
        self,
        item: dict[str, Any],
        capacity: Capacity,
        *,
        mode: str,
        at: str,
        require_reviewable_request: bool = False,
        expected_snapshot: AdmissionSnapshot | None = None,
        incoming_evidence: AdmissionEvidence | None = None,
        before_store: Callable[[Tx, dict[str, Any] | None], Awaitable[None]] | None = None,
    ) -> None:
        async with self.db.transaction(capacity_lock=True) as tx:
            existing = await self._find_existing(tx, item, mode)
            _assert_admissible(
                item,
                existing,
                mode=mode,
                require_reviewable_request=require_reviewable_request,
                expected_snapshot=expected_snapshot,
                incoming_evidence=incoming_evidence,
            )
            await self._assert_capacity(tx, item, existing, capacity, at)
            if before_store is not None:
                await before_store(tx, existing)
            if not existing:
                await self.insert_item(tx, item)
            else:
                await self._update_existing(tx, item, existing, mode=mode, at=at)
            stored_item = existing["quarantine_id"] if existing else item["quarantine_id"]
            await record_occurrence(tx, stored_item, item["updated_at"])
            if item.get("full_document") and item.get("document_key"):
                stored_id = existing["quarantine_id"] if existing else item["quarantine_id"]
                await supersede_document(tx, item["document_key"], at, superseded_by=stored_id)

    async def supersede_stored(
        self, writer_id: str, bank: str, identity_mode: str, body: dict[str, Any], before: str
    ) -> None:
        """Supersede the holds of a stored full document admitted before the write started.

        Hindsight has the write, so a failure here is logged and not returned.
        """
        document = document_fields(writer_id, bank, identity_mode, body["items"])
        key = document.get("documentKey")
        if not document.get("fullDocument") or not isinstance(key, str):
            return
        try:
            async with self.db.transaction() as tx:
                await supersede_document(tx, key, iso_now(), superseded_by=None, before=before)
        except Exception as exc:  # the write is stored, so report the failure and keep it
            log_event(
                logger,
                "warning",
                "quarantine_write_unavailable",
                operation="quarantine_admission",
                error_kind="storage",
                error_fingerprint=type(exc).__name__,
                outcome="failed",
            )

    async def count_repeat(
        self,
        item: dict[str, Any],
        evidence: AdmissionEvidence,
        at: str,
        wrap_is_current: Callable[[dict[str, Any] | None], bool],
    ) -> str | None:
        """Count a repeat of the stored pending evidence and return the stored digest.

        The envelope, digest, timestamps, and events stay as a reviewer read them.
        Return None when the caller must wrap and store the incoming evidence.
        """
        async with self.db.transaction() as tx:
            existing = await self._find_existing(tx, item, "id")
            if (
                existing is None
                or existing["status"] not in REVIEWABLE_STATUSES
                or is_expired(existing, at)
                or not _same_evidence(item, existing, evidence)
                or not wrap_is_current(existing["encrypted"])
                or await _review_banks(tx, existing["quarantine_id"])
                != sorted(set(item.get("review_banks") or []))
            ):
                return None
            await tx.execute(
                "UPDATE quarantine_items SET requarantine_count=requarantine_count+1 "
                "WHERE quarantine_id=?",
                (existing["quarantine_id"],),
            )
            await record_occurrence(tx, existing["quarantine_id"], at)
            return str(existing["sha256"])

    async def _update_existing(
        self, tx: Tx, item: dict[str, Any], existing: dict[str, Any], *, mode: str, at: str
    ) -> None:
        if _expired(existing, at):
            superseded = existing["status"] == SUPERSEDED
            await self._reopen_expired(tx, existing["quarantine_id"], item, superseded=superseded)
            return
        if mode == "request" and existing["status"] not in REVIEWABLE_STATUSES:
            return
        if mode == "memory" and existing["status"] == REVIEWED_ALLOWED:
            await self._reopen_reviewed_memory(
                tx,
                existing["quarantine_id"],
                item,
                content_changed=existing.get("source_content_sha256")
                != item.get("source_content_sha256"),
            )
            return
        if item["kind"] == "blocked_content" and existing["status"] == REVIEWED_ALLOWED:
            # An active exception stays reviewed. An expired one returns to review.
            if is_expired(existing, at):
                await self._reopen_expired(tx, existing["quarantine_id"], item)
            return
        await self._refresh(
            tx,
            existing["quarantine_id"],
            item,
            int(existing.get("requarantine_count") or 0) + 1,
        )

    async def _find_existing(
        self, tx: Tx, item: dict[str, Any], mode: str
    ) -> dict[str, Any] | None:
        if mode == "memory":
            query = tx.select_for_update(_MEMORY_SELECT)
            row = await tx.fetchone(query, (item["source_bank"], item["source_memory_id"]))
        elif mode == "request":
            return await _find_request(
                tx, item["dedupe_key"], item.get("legacy_dedupe_key"), lock=True
            )
        else:
            query = tx.select_for_update(_ID_SELECT)
            row = await tx.fetchone(query, (item["quarantine_id"],))
        return stored(row)

    async def insert_item(self, tx: Tx, item: dict[str, Any]) -> None:
        envelope = json.dumps(item["encrypted"], separators=(",", ":"), ensure_ascii=False)
        await tx.execute(
            """INSERT INTO quarantine_items(quarantine_id,created_at,updated_at,kind,reason,writer_id,source,source_bank,source_memory_id,source_content_sha256,dedupe_key,sha256,encrypted_envelope,encrypted_bytes,status,postpone_count,requarantine_count,expires_at,bank_id,audit_summary,document_key) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            _params(item, envelope),
        )
        await _store_review_banks(tx, item["quarantine_id"], item)
        await insert_event(
            tx,
            item["quarantine_id"],
            "quarantined",
            item["created_at"],
            {"kind": item["kind"], "reason": item["reason"], "sha256": item["sha256"]},
        )

    async def _refresh(self, tx: Tx, quarantine_id: str, item: dict[str, Any], count: int) -> None:
        envelope = json.dumps(item["encrypted"], separators=(",", ":"), ensure_ascii=False)
        await tx.execute(
            """UPDATE quarantine_items SET updated_at=?,kind=?,reason=?,writer_id=?,source=?,source_bank=?,source_memory_id=?,source_content_sha256=?,dedupe_key=?,sha256=?,encrypted_envelope=?,encrypted_bytes=?,requarantine_count=requarantine_count+1,bank_id=?,audit_summary=?,document_key=COALESCE(?,document_key) WHERE quarantine_id=?""",
            (
                item["updated_at"],
                item["kind"],
                item["reason"],
                item.get("writer_id"),
                item.get("source"),
                item.get("source_bank"),
                item.get("source_memory_id"),
                item.get("source_content_sha256"),
                item.get("dedupe_key"),
                item["sha256"],
                envelope,
                len(envelope.encode("utf-8")),
                item.get("bank_id"),
                item.get("audit_summary"),
                item.get("document_key"),
                quarantine_id,
            ),
        )
        await _store_review_banks(tx, quarantine_id, item)
        if item["reason"] != "auth_failed":
            await insert_event(
                tx,
                quarantine_id,
                "requarantined",
                item["updated_at"],
                {
                    "kind": item["kind"],
                    "reason": item["reason"],
                    "sha256": item["sha256"],
                    "requarantine_count": count,
                },
            )

    async def _reopen_expired(
        self, tx: Tx, quarantine_id: str, item: dict[str, Any], *, superseded: bool = False
    ) -> None:
        envelope = json.dumps(item["encrypted"], separators=(",", ":"), ensure_ascii=False)
        await tx.execute(
            """UPDATE quarantine_items SET created_at=?,updated_at=?,kind=?,reason=?,writer_id=?,source=?,source_bank=?,source_memory_id=?,source_content_sha256=?,dedupe_key=?,sha256=?,encrypted_envelope=?,encrypted_bytes=?,status='pending',postpone_count=0,requarantine_count=requarantine_count+1,expires_at=?,bank_id=?,audit_summary=?,document_key=COALESCE(?,document_key) WHERE quarantine_id=?""",
            (
                item["created_at"],
                item["updated_at"],
                item["kind"],
                item["reason"],
                item.get("writer_id"),
                item.get("source"),
                item.get("source_bank"),
                item.get("source_memory_id"),
                item.get("source_content_sha256"),
                item.get("dedupe_key"),
                item["sha256"],
                envelope,
                len(envelope.encode("utf-8")),
                item.get("expires_at"),
                item.get("bank_id"),
                item.get("audit_summary"),
                item.get("document_key"),
                quarantine_id,
            ),
        )
        await _store_review_banks(tx, quarantine_id, item)
        await insert_event(
            tx,
            quarantine_id,
            "requarantined",
            item["updated_at"],
            {
                "kind": item["kind"],
                "reason": item["reason"],
                "sha256": item["sha256"],
                "superseded" if superseded else "expired": True,
            },
        )

    async def _reopen_reviewed_memory(
        self,
        tx: Tx,
        quarantine_id: str,
        item: dict[str, Any],
        *,
        content_changed: bool,
    ) -> None:
        envelope = json.dumps(item["encrypted"], separators=(",", ":"), ensure_ascii=False)
        await tx.execute(
            """UPDATE quarantine_items SET created_at=?,updated_at=?,reason=?,writer_id=?,source=?,source_content_sha256=?,sha256=?,encrypted_envelope=?,encrypted_bytes=?,status='pending',postpone_count=0,requarantine_count=requarantine_count+1,expires_at=? WHERE quarantine_id=?""",
            (
                item["created_at"],
                item["updated_at"],
                item["reason"],
                item.get("writer_id"),
                item.get("source"),
                item.get("source_content_sha256"),
                item["sha256"],
                envelope,
                len(envelope.encode("utf-8")),
                item.get("expires_at"),
                quarantine_id,
            ),
        )
        await insert_event(
            tx,
            quarantine_id,
            "content_changed" if content_changed else "safety_reopened",
            item["updated_at"],
            {"kind": item["kind"], "sha256": item["sha256"]},
        )

    async def _assert_capacity(
        self,
        tx: Tx,
        item: dict[str, Any],
        existing: dict[str, Any] | None,
        capacity: Capacity,
        at: str,
    ) -> None:
        bucket = capacity_bucket(item["kind"], item["reason"])
        totals = (
            await tx.fetchone(
                _CAPACITY_TOTALS_SQL[bucket],
                (at, at),
            )
            or {}
        )
        removed = await evict_security_events(tx, item, existing, totals, capacity)
        for evicted in removed:
            details = {"reason": "security_event_limit", "created_at": evicted["created_at"]}
            await insert_event(tx, evicted["quarantine_id"], "cleanup", at, details)
        if removed:  # The removed events free bytes for the new one.
            totals = await tx.fetchone(_CAPACITY_TOTALS_SQL[bucket], (at, at)) or {}
        existing_live = _live_in_bucket(existing, bucket, at)
        existing_pending = _is_pending(existing_live)
        next_pending = int(totals.get("pending_count") or 0) - int(existing_pending) + 1
        existing_bytes = _counted_bytes(existing, bucket, at)
        item_bytes = len(
            json.dumps(item["encrypted"], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        )
        next_bytes = int(totals.get("encrypted_bytes") or 0) - existing_bytes + item_bytes
        # The event limit bounds security events. The item limit bounds the other items.
        next_pending = await limited_pending(tx, item, bucket, next_pending, capacity, at)
        if next_pending > capacity.max_pending_items:
            raise capacity_error(item, "pending", next_pending, capacity.max_pending_items)
        if next_bytes > capacity.max_encrypted_bytes:
            raise capacity_error(item, "bytes", next_bytes, capacity.max_encrypted_bytes)
        await self._assert_bank_capacity(tx, item, capacity, at)
        scope, limit = principal_limit(item, capacity)
        if scope is None or limit <= 0:
            return
        scoped = await scoped_pending_count(tx, item, at)
        if existing_pending and existing_live and _same_scope(item, existing_live):
            scoped -= 1
        if scoped + 1 > limit:
            raise capacity_error(item, scope, scoped + 1, limit)

    @staticmethod
    async def _assert_bank_capacity(
        tx: Tx,
        item: dict[str, Any],
        capacity: Capacity,
        at: str,
    ) -> None:
        if capacity.max_pending_items_per_bank <= 0:
            return
        banks = set(item.get("review_banks") or [])
        if item.get("bank_id") is not None:
            banks.add(item["bank_id"])
        bucket = _BUCKET_SQL[capacity_bucket(item["kind"], item["reason"])]
        for bank_id in sorted(banks):
            row = await tx.fetchone(
                "SELECT COUNT(*) count FROM quarantine_items "  # nosec B608  # noqa: S608
                "WHERE status IN ('pending','postponed') "
                "AND (expires_at IS NULL OR expires_at>?) "
                "AND (bank_id=? OR EXISTS (SELECT 1 FROM quarantine_review_banks b "
                "WHERE b.quarantine_id=quarantine_items.quarantine_id AND b.bank_id=?)) "
                f"AND {bucket} AND quarantine_id<>?",
                (at, bank_id, bank_id, item["quarantine_id"]),
            )
            bank_pending = int((row or {}).get("count") or 0)
            if bank_pending + 1 > capacity.max_pending_items_per_bank:
                raise capacity_error(
                    item,
                    "bank",
                    bank_pending + 1,
                    capacity.max_pending_items_per_bank,
                    bank=bank_id,
                )


async def _find_request(
    tx: Tx, dedupe_key: str, legacy_dedupe_key: str | None, *, lock: bool = False
) -> dict[str, Any] | None:
    if legacy_dedupe_key is None:
        query = tx.select_for_update(_REQUEST_SELECT) if lock else _REQUEST_SELECT
        return stored(await tx.fetchone(query, (dedupe_key,)))
    query = tx.select_for_update(_RETAIN_DOCUMENT_SELECT) if lock else _RETAIN_DOCUMENT_SELECT
    rows = await tx.fetchall(query, (dedupe_key, legacy_dedupe_key))
    # Lock both identities and preserve any review before preferring the document row.
    ranked = min(
        rows,
        key=lambda row: (
            row["status"] in REVIEWABLE_STATUSES,
            row["dedupe_key"] != dedupe_key,
        ),
        default=None,
    )
    return stored(ranked)


async def _review_banks(tx: Tx, quarantine_id: str) -> list[str]:
    rows = await tx.fetchall(
        "SELECT bank_id FROM quarantine_review_banks WHERE quarantine_id=? ORDER BY bank_id",
        (quarantine_id,),
    )
    return [str(row["bank_id"]) for row in rows]


async def _store_review_banks(tx: Tx, quarantine_id: str, item: dict[str, Any]) -> None:
    await tx.execute("DELETE FROM quarantine_review_banks WHERE quarantine_id=?", (quarantine_id,))
    for bank_id in sorted(set(item.get("review_banks") or [])):
        await tx.execute(
            "INSERT INTO quarantine_review_banks(quarantine_id,bank_id) VALUES(?,?)",
            (quarantine_id, bank_id),
        )


def _same_evidence(
    item: dict[str, Any],
    existing: dict[str, Any],
    incoming_evidence: AdmissionEvidence | None,
) -> bool:
    same_metadata = all(
        item.get(key) == existing.get(key)
        for key in (
            "quarantine_id",
            "kind",
            "reason",
            "writer_id",
            "source",
            "source_bank",
            "source_memory_id",
            "source_content_sha256",
            "dedupe_key",
            "bank_id",
        )
    )
    return same_metadata and (
        item.get("sha256") == existing.get("sha256")
        or (incoming_evidence is not None and incoming_evidence.matches(item["sha256"], existing))
    )


def _is_pending(item: dict[str, Any] | None) -> bool:
    return bool(item and item.get("status") in REVIEWABLE_STATUSES)


def _params(item: dict[str, Any], envelope: str) -> tuple[Any, ...]:
    return (
        item["quarantine_id"],
        item["created_at"],
        item["updated_at"],
        item["kind"],
        item["reason"],
        item.get("writer_id"),
        item.get("source"),
        item.get("source_bank"),
        item.get("source_memory_id"),
        item.get("source_content_sha256"),
        item.get("dedupe_key"),
        item["sha256"],
        envelope,
        len(envelope.encode("utf-8")),
        item["status"],
        item["postpone_count"],
        item.get("requarantine_count", 0),
        item.get("expires_at"),
        item.get("bank_id"),
        item.get("audit_summary"),
        item.get("document_key"),
    )


def _summary(item: dict[str, Any]) -> dict[str, Any]:
    return {key: item[key] for key in _SUMMARY_COLUMNS if item.get(key) is not None}


def is_expired(item: dict[str, Any], at: str) -> bool:
    expires_at = item.get("expires_at")
    return expires_at is not None and str(expires_at) <= at


def _expired(item: dict[str, Any], at: str) -> bool:
    """Whether a stored hold is no longer live: expired, or superseded."""
    if item.get("status") == SUPERSEDED:
        return True
    return item.get("status") in REVIEWABLE_STATUSES and is_expired(item, at)


def _live_in_bucket(existing: dict[str, Any] | None, bucket: str, at: str) -> dict[str, Any] | None:
    """The existing row when it is live and counted in this bucket, else None."""
    if existing is None or _expired(existing, at):
        return None
    if capacity_bucket(existing["kind"], existing["reason"]) != bucket:
        return None
    return existing


def _counted_bytes(existing: dict[str, Any] | None, bucket: str, at: str) -> int:
    """Envelope bytes the totals count for a replaced row: not expired, superseded or not."""
    if existing is None or capacity_bucket(existing["kind"], existing["reason"]) != bucket:
        return 0
    if existing["status"] in REVIEWABLE_STATUSES and is_expired(existing, at):
        return 0
    return int(existing.get("encrypted_bytes") or 0)


def _same_scope(left: dict[str, Any], right: dict[str, Any]) -> bool:
    if left.get("reason") == "unknown_writer" or right.get("reason") == "unknown_writer":
        return left.get("reason") == right.get("reason") == "unknown_writer"
    if left.get("writer_id") is not None or right.get("writer_id") is not None:
        return left.get("writer_id") is not None and left.get("writer_id") == right.get("writer_id")
    return left.get("kind") == right.get("kind")


def _assert_admissible(
    item: dict[str, Any],
    existing: dict[str, Any] | None,
    *,
    mode: str,
    require_reviewable_request: bool,
    expected_snapshot: AdmissionSnapshot | None,
    incoming_evidence: AdmissionEvidence | None,
) -> None:
    if existing is None:
        return
    # A review can finish after put's preflight; check its row-locked snapshot.
    if (
        require_reviewable_request
        and mode == "request"
        and existing["status"] not in REVIEWABLE_STATUSES | {SUPERSEDED}
    ):
        raise HttpError(
            409,
            "quarantine_request_in_review",
            "matching quarantine request is already being reviewed",
        )
    if existing["status"] in IN_REVIEW_STATUSES:
        raise HttpError(
            409,
            "quarantine_item_in_review",
            "matching quarantine item is already being reviewed",
        )
    if (
        expected_snapshot is not None
        and expected_snapshot != AdmissionSnapshot.capture(existing)
        and not _same_evidence(item, existing, incoming_evidence)
    ):
        raise HttpError(
            409,
            "quarantine_write_stale",
            "matching quarantine item changed during wrapping; retry from a fresh snapshot",
        )
