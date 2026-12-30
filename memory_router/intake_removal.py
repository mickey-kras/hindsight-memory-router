"""Removal of intake documents: a request by the operator, then work in the background.

The request deletes the stored text at once, and it stops a conversion or a publication
that runs. The background task then cancels the retains that Hindsight has not finished,
deletes the memories, and deletes each row of the document. Only the audit events stay.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from .db import Database, Tx
from .hindsight import HindsightGateway, HindsightGatewayError
from .intake_config import IntakeConfig
from .intake_pages import drop_pages
from .intake_shelf import shelf_tags
from .intake_text import drop_translation, utc_now
from .logging import log_event
from .repository import insert_event
from .timestamps import iso_format

_LOG = logging.getLogger("memory_router.intake")
_AUDIT_ID = "knowledge_intake"
# A worker that holds a document sees the stop at its next step. After this time, the
# worker is gone. It is longer than one retain request.
STOP_LEASE = timedelta(minutes=30)
# Hindsight can finish the batch in progress after it cancels an operation. The memories
# are thus deleted a second time after this time.
DRAIN = timedelta(minutes=20)
_FINISHED = frozenset({"completed", "failed", "not_found", "cancelled"})
# The documents whose shelf changes in one pass.
_TAG_DOCUMENTS = 5
# The first word of `bank_shelf` while a shelf change is not complete. The other words are
# the shelves whose tags the memories can have. No shelf can have this name.
_MOVING = "+"
# Each table with rows of one document.
_TABLES = (
    "intake_envelopes",
    "intake_reviews",
    "intake_operations",
    "intake_parts",
    "intake_pages",
    "intake_progress",
    "intake_progress_operations",
    "intake_fingerprints",
    "intake_removals",
    "intake_documents",
)


async def _forget_matches(tx: Tx, document_id: str) -> None:
    """Other reviews can name the document, with its title, as a match."""
    rows = await tx.fetchall(
        "SELECT document_id, review FROM intake_reviews WHERE review LIKE ?",
        (f"%{json.dumps(document_id)}%",),
    )
    for row in rows:
        review = json.loads(row["review"])
        review["findings"] = [
            finding
            for finding in review.get("findings", [])
            if (finding.get("match") or {}).get("document_id") != document_id
        ]
        await tx.execute(
            "UPDATE intake_reviews SET review=? WHERE document_id=?",
            (json.dumps(review), row["document_id"]),
        )


async def purge(tx: Tx, document_id: str) -> None:
    """Delete each row of the document, and of the earlier versions that it replaced."""
    current: str | None = document_id
    while current is not None:
        row = await tx.fetchone(
            "SELECT supersedes FROM intake_documents WHERE document_id=?", (current,)
        )
        earlier = row["supersedes"] if row else None
        # A later version keeps its link to the version before this one.
        await tx.execute(
            "UPDATE intake_documents SET supersedes=? WHERE supersedes=?", (earlier, current)
        )
        await tx.execute(
            "UPDATE intake_documents SET edition_of=NULL WHERE edition_of=?", (current,)
        )
        await drop_translation(tx, current)
        await _forget_matches(tx, current)
        for table in _TABLES:
            await tx.execute(f"DELETE FROM {table} WHERE document_id=?", (current,))  # nosec B608  # noqa: S608
        if earlier is None:
            return
        kept = await tx.fetchone(
            "SELECT d.document_id FROM intake_documents d WHERE d.document_id=? AND "
            "(d.status<>'superseded' OR EXISTS "
            "(SELECT 1 FROM intake_documents n WHERE n.supersedes=d.document_id))",
            (earlier,),
        )
        current = None if kept else str(earlier)


class RemovalStep:
    """The steps of the pipeline that remove a document or change its tags in the bank."""

    db: Database
    config: IntakeConfig
    hindsight: HindsightGateway

    if TYPE_CHECKING:

        async def _operations(self, document_id: str) -> list[str]: ...

        async def _operation_state(self, bank: str, operation: str) -> str: ...

        async def _delete_parts(
            self, bank: str, document_id: str, start: int, stop: int
        ) -> None: ...

    async def bank_of(self, document_id: str, source_id: str) -> str | None:
        """The bank of the source, or the bank that got the document before the source went."""
        source = self.config.source(source_id)
        if source is not None:
            return source.bank
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT bank FROM intake_progress WHERE document_id=?", (document_id,)
            )
        return str(row["bank"]) if row else None

    async def _part_count(self, document_id: str) -> int:
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT parts FROM intake_parts WHERE document_id=?", (document_id,)
            )
        return int(row["parts"]) if row else 0

    async def request_removal(self, row: dict[str, Any], actor: str) -> bool:
        """Take the document from the other tasks. False: it changed meanwhile."""
        document_id, status = str(row["document_id"]), str(row["status"])
        at = utc_now()
        # A worker holds a document in these states: it lets the document go first.
        target = "stopping" if status in ("converting", "publishing") else "removing"
        async with self.db.transaction() as tx:
            queued = await tx.fetchone(
                "SELECT document_id FROM intake_removals WHERE document_id=?", (document_id,)
            )
            if queued:
                return True
            if not await tx.fetchone(
                "UPDATE intake_documents SET status=?, updated_at=? "
                "WHERE document_id=? AND status=? AND file_sha256=? RETURNING document_id",
                (target, at, document_id, status, row["file_sha256"]),
            ):
                return False
            await tx.execute(
                "INSERT INTO intake_removals(document_id, actor, requested_at) VALUES(?,?,?)",
                (document_id, actor, at),
            )
            await tx.execute("DELETE FROM intake_envelopes WHERE document_id=?", (document_id,))
            await drop_translation(tx, document_id)
            await drop_pages(tx, document_id)
            details = {"document_id": document_id, "from": status}
            await insert_event(tx, _AUDIT_ID, "intake_removal_requested", at, details, actor=actor)
        return True

    async def release(self, document_id: str) -> None:
        """The worker has stopped, so the removal can start."""
        async with self.db.transaction() as tx:
            await tx.execute(
                "UPDATE intake_documents SET status='removing', updated_at=? "
                "WHERE document_id=? AND status='stopping'",
                (utc_now(), document_id),
            )

    async def remove_once(self, now: datetime | None = None) -> None:
        at = now or datetime.now(UTC)
        async with self.db.transaction() as tx:
            await tx.execute(
                "UPDATE intake_documents SET status='removing' "
                "WHERE status='stopping' AND updated_at<?",
                (iso_format(at - STOP_LEASE),),
            )
            rows = await tx.fetchall(
                "SELECT d.document_id, d.source_id, r.actor, r.drain_until FROM intake_removals r "
                "JOIN intake_documents d ON d.document_id=r.document_id "
                "WHERE d.status IN ('removing','removed') AND (r.drain_until IS NULL "
                "OR r.drain_until<=?) ORDER BY r.requested_at, d.document_id",
                (iso_format(at),),
            )
            # Entries that an earlier router version, or a pull source, left behind.
            finished = await tx.fetchall(
                "SELECT document_id FROM intake_documents d WHERE status='removed' AND NOT EXISTS "
                "(SELECT 1 FROM intake_removals r WHERE r.document_id=d.document_id)"
            )
            for row in finished:
                await purge(tx, str(row["document_id"]))
        for row in rows:
            try:
                await self._remove_queued(row, at)
            except HindsightGatewayError as exc:
                # One document does not stop the pass. The next pass tries again.
                log_event(
                    _LOG,
                    "warning",
                    "intake_removal_failed",
                    error=exc,
                    document_id=row["document_id"],
                )

    async def _remove_queued(self, row: dict[str, Any], at: datetime) -> None:
        document_id = str(row["document_id"])
        parts = await self._part_count(document_id)
        if parts:
            bank = await self.bank_of(document_id, str(row["source_id"]))
            if bank is None:
                log_event(_LOG, "warning", "intake_removal_without_source", document_id=document_id)
                return
            running = [
                operation
                for operation in await self._operations(document_id)
                if await self._operation_state(bank, operation) not in _FINISHED
            ]
            if running:
                # On record before the cancel: if a later step fails, the next pass sees only
                # finished operations, and it must still delete after the wait.
                # The wait starts now: earlier documents can make the pass longer than the wait.
                drain_until = max(at, datetime.now(UTC)) + DRAIN
                async with self.db.transaction() as tx:
                    await tx.execute(
                        "UPDATE intake_removals SET drain_until=? WHERE document_id=?",
                        (iso_format(drain_until), document_id),
                    )
            for operation in running:
                await self._cancel(bank, operation)
            await self._delete_parts(bank, document_id, 0, parts)
            if running:
                return
        async with self.db.transaction() as tx:
            queued = await tx.fetchone(
                "SELECT drain_until FROM intake_removals WHERE document_id=?", (document_id,)
            )
            # Another replica finished the removal, or it canceled an operation meanwhile.
            if queued is None or (queued["drain_until"] or "") > iso_format(at):
                return
            await purge(tx, document_id)
            details = {"document_id": document_id, "to": "removed"}
            await insert_event(
                tx, _AUDIT_ID, "intake_removed", utc_now(), details, actor=str(row["actor"])
            )

    async def _cancel(self, bank: str, operation: str) -> None:
        path = f"/v1/default/banks/{quote(bank, safe='')}/operations/{quote(operation, safe='')}"
        try:
            await self.hindsight.openclaw_request(
                "intake_cancel_operation", "DELETE", path, allow_empty_response=True
            )
        except HindsightGatewayError as exc:
            # 404 and 409: the operation finished in the meantime.
            if exc.upstream_status not in (404, 409):
                raise

    async def tag_once(self) -> None:
        """Move the memories of published documents to the shelf that the operator selected."""
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(
                "SELECT d.document_id, d.source_id, d.shelf, d.bank_shelf FROM intake_documents d "
                "LEFT JOIN intake_progress p ON p.document_id=d.document_id "
                "WHERE d.status='published' AND COALESCE(d.shelf,'')<>COALESCE(d.bank_shelf,'') "
                # Hindsight has each memory only after the retain is complete.
                "AND (p.document_id IS NULL OR p.retained_at IS NOT NULL) "
                "ORDER BY d.document_id LIMIT ?",
                (_TAG_DOCUMENTS,),
            )
        for row in rows:
            document_id = str(row["document_id"])
            bank = await self.bank_of(document_id, str(row["source_id"]))
            if bank is None:
                continue
            shelf = row["shelf"]
            earlier = {name for name in (row["bank_shelf"] or "").split() if name != _MOVING}
            moving = " ".join([_MOVING, *sorted(earlier | ({shelf} if shelf else set()))])
            # On record before the first change: if a part fails and the operator selects
            # another shelf, the next pass also removes the tag of this one.
            async with self.db.transaction() as tx:
                if not await tx.fetchone(
                    "UPDATE intake_documents SET bank_shelf=? WHERE document_id=? "
                    "AND COALESCE(bank_shelf,'')=? RETURNING document_id",
                    (moving, document_id, row["bank_shelf"] or ""),
                ):
                    continue
            body = {
                key: tags
                for key, tags in (
                    ("add_tags", shelf_tags(shelf)),
                    ("remove_tags", [t for n in sorted(earlier - {shelf}) for t in shelf_tags(n)]),
                )
                if tags
            }
            settled = False
            try:
                for index in range(await self._part_count(document_id)):
                    await self._tag_part(bank, f"{document_id}#{index:05d}", body)
                async with self.db.transaction() as tx:
                    settled = bool(
                        await tx.fetchone(
                            "UPDATE intake_documents SET bank_shelf=? "
                            "WHERE document_id=? AND bank_shelf=? RETURNING document_id",
                            (shelf, document_id, moving),
                        )
                    )
            finally:
                if not settled:
                    await self._reopen_move(document_id, moving)

    async def _reopen_move(self, document_id: str, moving: str) -> None:
        """Keep the shelves of an incomplete pass on record, so the next pass removes them.

        Another replica can finish its own move while this pass still changes tags.
        """
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT bank_shelf FROM intake_documents WHERE document_id=?", (document_id,)
            )
            if row is None:
                return
            names = {*moving.split(), *(row["bank_shelf"] or "").split()} - {_MOVING}
            await tx.execute(
                "UPDATE intake_documents SET bank_shelf=? WHERE document_id=?",
                (" ".join([_MOVING, *sorted(names)]), document_id),
            )

    async def _tag_part(self, bank: str, part: str, body: dict[str, list[str]]) -> None:
        path = f"/v1/default/banks/{quote(bank, safe='')}/documents/{quote(part, safe='')}"
        try:
            await self.hindsight.openclaw_request("intake_tag_document", "PATCH", path, body=body)
        except HindsightGatewayError as exc:
            # A chunk whose retain failed is not in the bank.
            if exc.upstream_status != 404:
                raise
