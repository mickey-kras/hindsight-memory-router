"""Bulk review requests: one confirmation for one action on a fixed set of item snapshots."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .canonical import canonical_json, sha256_hex
from .envelope import QUARANTINE_ID_RE
from .errors import HttpError

BULK_ACTIONS = frozenset({"approve", "reject", "postpone"})
BULK_PATH_PREFIX = "/admin/quarantine/bulk/"
MAX_BULK_ITEMS = 50


@dataclass(frozen=True, slots=True)
class BulkEntry:
    """One item of a bulk request, with the snapshot the reviewer saw."""

    quarantine_id: str
    expected_sha256: str
    expected_updated_at: str
    body: dict[str, Any]

    def matches(self, item: dict[str, Any]) -> bool:
        return (
            item.get("sha256") == self.expected_sha256
            and item.get("updated_at") == self.expected_updated_at
        )


def _string(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise HttpError(400, "invalid_request", f"{name} must be a non-empty string")
    return value


def parse_bulk_entries(body: dict[str, Any]) -> list[BulkEntry]:
    items = body.get("items")
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_BULK_ITEMS:
        raise HttpError(
            400, "invalid_request", f"items must be a list of 1 to {MAX_BULK_ITEMS} entries"
        )
    entries: list[BulkEntry] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            raise HttpError(400, "invalid_request", "each bulk item must be an object")
        quarantine_id = _string(item.get("quarantine_id"), "quarantine_id")
        if not QUARANTINE_ID_RE.fullmatch(quarantine_id):
            raise HttpError(400, "invalid_quarantine_id", "invalid quarantine_id")
        if quarantine_id in seen:
            raise HttpError(400, "invalid_request", "a bulk request names each item one time")
        seen.add(quarantine_id)
        entries.append(
            BulkEntry(
                quarantine_id,
                _string(item.get("expected_sha256"), "expected_sha256"),
                _string(item.get("expected_updated_at"), "expected_updated_at"),
                item,
            )
        )
    return entries


def bulk_digest(entries: Iterable[BulkEntry]) -> str:
    """SHA-256 over the sorted (item id, review version, content digest) tuples of the set."""
    return sha256_hex(
        canonical_json(
            sorted(
                [entry.quarantine_id, entry.expected_updated_at, entry.expected_sha256]
                for entry in entries
            )
        )
    )


def review_changed() -> HttpError:
    return HttpError(
        409, "quarantine_review_changed", "a quarantine item changed after the bulk selection"
    )
