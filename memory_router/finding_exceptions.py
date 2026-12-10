"""Scoped false-positive exceptions: storage, the retain gate and the audit (#1023).

A reviewer creates an exception from a held finding. It names one category, one
rule and one excerpt for one writer, optionally one bank, with a required expiry
and a use cap. A retain scan applies the active exceptions of its writer and
bank. A scan that an exception made safe counts one use of each exception it
used; when a use cannot be counted (revoked, expired or capped meanwhile), the
body is scanned again without exceptions.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from .canonical import sha256_hex
from .db import Database, Tx
from .errors import HttpError
from .repository import QuarantineRepository, insert_event
from .scan_executor import scan_request
from .security import SafetyResult
from .security_exceptions import DETECTOR_RULE, MAX_EXCERPT_CHARS, WAIVABLE_REASONS, ScanException
from .security_rules import _RULES
from .timestamps import iso_format, iso_now

EXCEPTION_AUDIT_ID = "finding_exceptions"
MAX_EXPIRY_DAYS = 30
MAX_USES = 1000
MAX_ACTIVE_EXCEPTIONS = 200
MAX_RULE_CHARS = 200
MAX_LISTED_CLOSED = 50
# Router rule labels; any other finding label is a detector's matched text.
_RULE_LABELS = frozenset(label for _, label, reason in _RULES if reason in WAIVABLE_REASONS)

_ACTIVE = (
    "SELECT * FROM finding_exceptions WHERE revoked_at IS NULL AND expires_at>? AND uses<max_uses"
)


async def active(db: Database, writer_id: str, bank_id: str, at: str) -> list[ScanException]:
    async with db.transaction() as tx:
        rows = await tx.fetchall(
            f"{_ACTIVE} AND writer_id=? AND (bank_id IS NULL OR bank_id=?) "  # nosec B608  # noqa: S608
            "ORDER BY created_at LIMIT ?",
            (at, writer_id, bank_id, MAX_ACTIVE_EXCEPTIONS),
        )
    return [
        ScanException(row["exception_id"], row["category"], row["rule"], row["excerpt_sha256"])
        for row in rows
    ]


async def active_for_read(
    db: Database, reader_id: str, bank_id: str | None, at: str
) -> list[ScanException]:
    """The exceptions a read of one bank applies.

    A reviewer accepted these excerpts for the bank, so content that holds them
    is readable by each principal that can read the bank. An exception without
    a bank applies only when its writer reads.
    """
    async with db.transaction() as tx:
        rows = await tx.fetchall(
            f"{_ACTIVE} AND (bank_id=? OR (bank_id IS NULL AND writer_id=?)) "  # nosec B608  # noqa: S608
            "ORDER BY created_at LIMIT ?",
            (at, bank_id, reader_id, MAX_ACTIVE_EXCEPTIONS),
        )
    return [
        ScanException(row["exception_id"], row["category"], row["rule"], row["excerpt_sha256"])
        for row in rows
    ]


async def scan_retain(
    repository: QuarantineRepository, body: dict[str, Any], writer_id: str, bank_id: str
) -> SafetyResult:
    """Scan a retain with its writer's exceptions and count each one that made it safe."""
    exceptions = await active(repository.db, writer_id, bank_id, iso_now())
    if not exceptions:
        return await scan_request(body, operation="retain", writer_id=writer_id)
    scan = await scan_request(body, operation="retain", writer_id=writer_id, exceptions=exceptions)
    if not scan.safe or not scan.waived:
        return scan
    if await _consume(repository.db, sorted(scan.waived), writer_id, bank_id):
        return scan
    return await scan_request(body, operation="retain", writer_id=writer_id)


async def _consume(db: Database, ids: list[str], writer_id: str, bank_id: str) -> bool:
    at = iso_now()
    async with db.transaction() as tx:
        for exception_id in ids:
            row = await tx.fetchone(
                tx.select_for_update(f"{_ACTIVE} AND exception_id=?"),  # nosec B608  # noqa: S608
                (at, exception_id),
            )
            if row is None:
                return False
        for exception_id in ids:
            await tx.execute(
                "UPDATE finding_exceptions SET uses=uses+1 WHERE exception_id=?", (exception_id,)
            )
            details = {"exception_id": exception_id, "writer_id": writer_id, "bank_id": bank_id}
            await insert_event(tx, EXCEPTION_AUDIT_ID, "exception_used", at, details)
    return True


def new_exception(item: dict[str, Any] | None, request: dict[str, Any]) -> dict[str, Any]:
    """Validate a request for an exception from a held retain, before any confirmation."""
    if item is None:
        raise HttpError(404, "quarantine_not_found", "quarantine item not found")
    writer_id = item.get("writer_id")
    if item.get("kind") != "retain_request" or not isinstance(writer_id, str):
        raise HttpError(
            409, "exception_not_available", "only a held retain of a known writer takes one"
        )
    category, rule, excerpt = (request.get(name) for name in ("category", "rule", "excerpt"))
    if category not in WAIVABLE_REASONS:
        raise HttpError(422, "exception_not_waivable", "this finding category cannot be waived")
    if not isinstance(rule, str) or not 0 < len(rule) <= MAX_RULE_CHARS:
        raise HttpError(400, "invalid_request", "rule must be a short non-empty string")
    if not isinstance(excerpt, str) or not 0 < len(excerpt) <= MAX_EXCERPT_CHARS:
        raise HttpError(400, "invalid_request", "excerpt must be a short non-empty string")
    days = _bounded(request.get("expires_in_days"), "expires_in_days", MAX_EXPIRY_DAYS)
    max_uses = _bounded(request.get("max_uses"), "max_uses", MAX_USES)
    if not isinstance(request.get("bank_scoped"), bool):
        raise HttpError(400, "invalid_request", "bank_scoped must be a boolean")
    if request["bank_scoped"] and not item.get("bank_id"):
        raise HttpError(409, "exception_not_available", "the held item names no bank")
    now = datetime.now(UTC)
    return {
        "exception_id": str(uuid.uuid4()),
        "created_at": iso_format(now),
        "expires_at": iso_format(now + timedelta(days=days)),
        "writer_id": writer_id,
        "bank_id": item.get("bank_id") if request["bank_scoped"] else None,
        "category": category,
        "rule": rule if rule in _RULE_LABELS else DETECTOR_RULE,
        "excerpt_sha256": sha256_hex(excerpt),
        "max_uses": max_uses,
        "uses": 0,
        "created_by": None,
        "source_quarantine_id": item["quarantine_id"],
        "revoked_at": None,
        "revoked_by": None,
    }


async def insert(db: Database, row: dict[str, Any], actor: str) -> dict[str, Any]:
    row = {**row, "created_by": actor}
    async with db.transaction(capacity_lock=True) as tx:  # one count at a time
        count = await tx.fetchone(
            f"SELECT COUNT(*) n FROM ({_ACTIVE}) active_exceptions",  # nosec B608  # noqa: S608
            (row["created_at"],),
        )
        if count is not None and int(count["n"]) >= MAX_ACTIVE_EXCEPTIONS:
            raise HttpError(409, "exception_limit", "revoke an exception before adding another")
        columns = ",".join(row)
        await tx.execute(
            f"INSERT INTO finding_exceptions({columns}) VALUES({','.join('?' * len(row))})",  # nosec B608  # noqa: S608
            tuple(row.values()),
        )
        await _audit(tx, "exception_created", row, actor)
    return row


async def revoke(db: Database, exception_id: str, actor: str) -> dict[str, Any]:
    at = iso_now()
    async with db.transaction() as tx:
        row = await tx.fetchone(
            tx.select_for_update("SELECT * FROM finding_exceptions WHERE exception_id=?"),
            (exception_id,),
        )
        if row is None:
            raise HttpError(404, "exception_not_found", "exception not found")
        if row["revoked_at"] is None:
            await tx.execute(
                "UPDATE finding_exceptions SET revoked_at=?,revoked_by=? WHERE exception_id=?",
                (at, actor, exception_id),
            )
            row = {**row, "revoked_at": at, "revoked_by": actor}
            await _audit(tx, "exception_revoked", row, actor)
    return row


async def listed(db: Database) -> list[dict[str, Any]]:
    """Every active exception, then the newest closed ones."""
    at = iso_now()
    async with db.transaction() as tx:
        active = await tx.fetchall(f"{_ACTIVE} ORDER BY created_at DESC", (at,))
        closed = await tx.fetchall(
            "SELECT * FROM finding_exceptions WHERE NOT (revoked_at IS NULL AND expires_at>? "
            "AND uses<max_uses) ORDER BY created_at DESC LIMIT ?",
            (at, MAX_LISTED_CLOSED),
        )
    return active + closed


async def get(db: Database, exception_id: str) -> dict[str, Any] | None:
    async with db.transaction() as tx:
        return await tx.fetchone(
            "SELECT * FROM finding_exceptions WHERE exception_id=?", (exception_id,)
        )


def _bounded(value: Any, name: str, limit: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= limit:
        raise HttpError(400, "invalid_request", f"{name} must be an integer from 1 to {limit}")
    return value


async def _audit(tx: Tx, event_type: str, row: dict[str, Any], actor: str) -> None:
    # The excerpt is content the writer sent, so the audit names the exception, not the text.
    details = {
        key: row[key]
        for key in ("exception_id", "writer_id", "bank_id", "category", "rule", "expires_at")
    }
    details["max_uses"] = row["max_uses"]
    await insert_event(tx, EXCEPTION_AUDIT_ID, event_type, iso_now(), details, actor=actor)
