"""Bulk actions on intake documents: one confirmation for one action on a fixed set."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .bulk_review import MAX_BULK_ITEMS
from .canonical import canonical_json, sha256_hex
from .errors import HttpError

INTAKE_BULK_PATH = re.compile(r"/admin/intake/bulk/(approve|remove)")
# Own names, so a proof for one document or for quarantine items never confirms a set.
INTAKE_BULK_STEP_UP_ACTIONS = {
    "intake_bulk_approve": "approve",
    "intake_bulk_remove": "remove",
}


@dataclass(frozen=True, slots=True)
class IntakeEntry:
    document_id: str
    expected_sha256: str


def parse_intake_entries(body: Any) -> list[IntakeEntry]:
    items = body.get("items") if isinstance(body, dict) else None
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_BULK_ITEMS:
        raise HttpError(
            400, "invalid_request", f"items must be a list of 1 to {MAX_BULK_ITEMS} entries"
        )
    entries: dict[str, IntakeEntry] = {}
    for item in items:
        document_id = item.get("document_id") if isinstance(item, dict) else None
        digest = item.get("expected_sha256") if isinstance(item, dict) else None
        if not isinstance(document_id, str) or not isinstance(digest, str):
            raise HttpError(
                400, "invalid_request", "each item must have a document_id and an expected_sha256"
            )
        if document_id in entries:
            raise HttpError(400, "invalid_request", "a bulk request names each document one time")
        entries[document_id] = IntakeEntry(document_id, digest)
    return list(entries.values())


def intake_bulk_digest(entries: Iterable[IntakeEntry]) -> str:
    """SHA-256 over the sorted (document ID, file digest) pairs of the set."""
    return sha256_hex(
        canonical_json(sorted([entry.document_id, entry.expected_sha256] for entry in entries))
    )
