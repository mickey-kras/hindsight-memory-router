"""The times a held item was seen: the first hold and each repeat of the same item."""

from __future__ import annotations

from .db import Tx

# A stored item keeps this many of its latest times.
MAX_OCCURRENCES = 20


def occurrence_list(raw: object) -> list[str]:
    """The stored times of an item, oldest first. A row from before the column has none."""
    # ISO times hold no comma, and the queue must not decode JSON for a summary.
    return [value for value in str(raw or "").split(",") if value]


async def record_occurrence(tx: Tx, quarantine_id: str, at: str) -> None:
    """Add one time to an item and keep the latest ones.

    last_seen_at holds the latest time. A review changes updated_at, and a counted
    repeat does not, so the event limit orders by last_seen_at.
    """
    row = await tx.fetchone(
        "SELECT occurrences FROM quarantine_items WHERE quarantine_id=?", (quarantine_id,)
    )
    if row is None:
        return
    times = [*occurrence_list(row.get("occurrences")), at][-MAX_OCCURRENCES:]
    await tx.execute(
        "UPDATE quarantine_items SET occurrences=?, last_seen_at=? WHERE quarantine_id=?",
        (",".join(times), max(times), quarantine_id),
    )
