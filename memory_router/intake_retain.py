"""Write the approved text of a document to its bank, and delete it from the bank (#1026)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from .db import Database
from .hindsight import HindsightGateway, HindsightGatewayError
from .intake_config import LIBRARIAN, IntakeSource
from .intake_convert import ConversionError
from .intake_shelf import shelf_tags
from .intake_text import CHUNK_CHARS, ClaimLost, Document, Layout, utc_now
from .limits import HindsightLimitConfig, _string_value_bytes
from .timestamps import iso_format

PULL_PREFIX = "pull:"
# A claim that has not moved for this long belongs to a stopped worker. A worker
# renews it after each retain batch; a conversion ends long before it.
CLAIM_LEASE = timedelta(minutes=15)
# Hindsight operation states after which a retain no longer writes.
_DONE = frozenset({"completed", "failed", "not_found", "cancelled"})
# The pause between two looks at the operations that a paced publish waits for.
PACE_SECONDS = 2.0


class RemovalConflict(RuntimeError):
    """The document changed, or another removal holds it."""


class RetainInProgress(RuntimeError):
    """Hindsight has not finished the retain of a published version."""


def part_id(document_id: str, index: int) -> str:
    """The Hindsight document ID of one chunk: unique in a batch, stable between attempts."""
    return f"{document_id}#{index:05d}"


class RetainStep:
    """The steps of the pipeline that write to a bank and delete from it."""

    db: Database
    hindsight: HindsightGateway
    limits: HindsightLimitConfig
    retain_concurrency: int
    _outstanding: list[tuple[str, str]]
    _restored: bool
    _bank_settings: dict[str, dict[str, Any]]

    async def _operations(self, document_id: str) -> list[str]:
        """The retain operation IDs that Hindsight accepted for the document."""
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT operation_ids FROM intake_operations WHERE document_id=?", (document_id,)
            )
        operations: list[str] = json.loads(row["operation_ids"]) if row else []
        return operations

    async def retained(self, document_id: str) -> bool:
        """True when Hindsight accepted at least one retain batch of the document."""
        return bool(await self._operations(document_id))

    async def retains_pending(self, bank: str, document_id: str) -> bool:
        """True while Hindsight has a retain of the document that has not finished."""
        for operation in await self._operations(document_id):
            if await self._operation_state(bank, operation) not in _DONE:
                return True
        return False

    async def _operation_state(self, bank: str, operation: str) -> str:
        """The Hindsight state of one retain operation. An unknown operation is `not_found`."""
        path = f"/v1/default/banks/{quote(bank, safe='')}/operations/{quote(operation, safe='')}"
        try:
            status = await self.hindsight.openclaw_request("intake_operation_status", "GET", path)
        except HindsightGatewayError as exc:
            if exc.upstream_status == 404:
                return "not_found"
            raise
        return str(status.get("status")) if isinstance(status, dict) else "unknown"

    async def _configure_bank(self, source: IntakeSource) -> None:
        """Set the bank settings of the source on its bank, one time for each replica.

        The chunk size keeps each intake chunk as one memory: Hindsight divides larger text.
        """
        bank = source.bank
        updates: dict[str, Any] = {}
        if source.extraction is not None:
            updates["retain_extraction_mode"] = source.extraction
            updates["retain_chunk_size"] = CHUNK_CHARS
        if source.observations is not None:
            updates["enable_observations"] = source.observations
        if not updates or self._bank_settings.get(bank) == updates:
            return
        path = f"/v1/default/banks/{quote(bank, safe='')}/config"
        await self.hindsight.openclaw_request(
            "intake_bank_config", "PATCH", path, body={"updates": updates}
        )
        self._bank_settings[bank] = updates

    async def _pace(self, document: Document) -> None:
        """Wait while Hindsight works on the allowed number of intake retains.

        Thus a large document leaves capacity for the retains of agents.
        """
        if self.retain_concurrency <= 0:
            return
        if not self._restored:
            # After a restart, Hindsight can still work on batches of an earlier publish.
            async with self.db.transaction() as tx:
                rows = await tx.fetchall(
                    "SELECT p.bank, o.operation_id FROM intake_progress_operations o "
                    "JOIN intake_progress p ON p.document_id=o.document_id "
                    "WHERE o.state='pending' ORDER BY o.operation_id"
                )
            known = set(self._outstanding)
            self._outstanding += [
                (str(row["bank"]), str(row["operation_id"]))
                for row in rows
                if (str(row["bank"]), str(row["operation_id"])) not in known
            ]
            self._restored = True
        while True:
            running = []
            for bank, operation in self._outstanding:
                if await self._operation_state(bank, operation) not in _DONE:
                    running.append((bank, operation))
            self._outstanding = running
            if len(running) < self.retain_concurrency:
                return
            await self._renew(document)
            await asyncio.sleep(PACE_SECONDS)

    async def _renew(self, document: Document) -> None:
        """Renew the claim, so recovery does not take a long publish from this worker."""
        async with self.db.transaction() as tx:
            if not await tx.fetchone(
                "UPDATE intake_documents SET updated_at=? "
                "WHERE document_id=? AND status='publishing' RETURNING document_id",
                (utc_now(), document.document_id),
            ):
                raise ClaimLost(document.document_id)

    async def _retain(
        self, bank: str, document: Document, parts: list[str], layout: Layout | None = None
    ) -> list[str]:
        """Send the chunks in bounded batches: each chunk is one Hindsight document.

        Hindsight refuses an asynchronous batch in which two items have the same document ID.
        """
        tags = [
            f"source:{document.source_id}",
            f"contributor:{document.contributor}",
            f"sha256:{document.file_sha256}",
            f"format:{document.format}",
            "kind:pull" if document.document_id.startswith(PULL_PREFIX) else "kind:upload",
            *shelf_tags(document.shelf),
        ]
        # Keep the IDs of an earlier attempt, so removal still waits for them.
        operations = await self._operations(document.document_id)
        # Size every batch before the first one goes, so a chunk over the limit sends nothing.
        batches = list(self._batches(bank, document, parts, tags, layout))
        await self._renew(document)
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT parts FROM intake_parts WHERE document_id=?", (document.document_id,)
            )
            # Keep the largest count, so removal also finds the parts of a failed attempt.
            await tx.execute(
                "INSERT INTO intake_parts(document_id, parts) VALUES(?,?) ON CONFLICT(document_id) "
                "DO UPDATE SET parts=CASE WHEN excluded.parts > intake_parts.parts "
                "THEN excluded.parts ELSE intake_parts.parts END",
                (document.document_id, len(parts)),
            )
            # The progress of this attempt starts at zero.
            await tx.execute(
                "DELETE FROM intake_progress_operations WHERE document_id=?",
                (document.document_id,),
            )
            await tx.execute(
                "INSERT INTO intake_progress(document_id, bank, total) VALUES(?,?,?) "
                "ON CONFLICT(document_id) DO UPDATE SET bank=excluded.bank, total=excluded.total, "
                "retained_at=NULL, checked_at=NULL",
                (document.document_id, bank, len(batches)),
            )
        for batch in batches:
            await self._pace(document)
            ack = await self.hindsight.retain(bank, {"items": batch, "async": True})
            operation = ack.get("operation_id")
            # Without its operation ID, removal could not wait for the queued write.
            if ack.get("success") is False or not isinstance(operation, str) or not operation:
                raise HindsightGatewayError("invalid-response", operation="retain", method="POST")
            operations.append(operation)
            if self.retain_concurrency > 0:
                self._outstanding.append((bank, operation))
            async with self.db.transaction() as tx:
                await tx.execute(
                    "INSERT INTO intake_progress_operations(document_id, operation_id, state) "
                    "VALUES(?,?,'pending') ON CONFLICT(document_id, operation_id) DO NOTHING",
                    (document.document_id, operation),
                )
                # Keep each accepted batch, so a failed publish can still be removed later.
                await tx.execute(
                    "INSERT INTO intake_operations(document_id, operation_ids) VALUES(?,?) "
                    "ON CONFLICT(document_id) DO UPDATE SET operation_ids=excluded.operation_ids",
                    (document.document_id, json.dumps(operations)),
                )
            # After the operation is on record, so a removal finds each accepted batch.
            await self._renew(document)
        # A shorter version of the same document leaves no chunk of the longer one.
        await self._delete_parts(
            bank, document.document_id, len(parts), int(row["parts"]) if row else 0
        )
        async with self.db.transaction() as tx:
            await tx.execute(
                "UPDATE intake_parts SET parts=? WHERE document_id=?",
                (len(parts), document.document_id),
            )
        return operations

    def _batches(
        self,
        bank: str,
        document: Document,
        parts: list[str],
        tags: list[str],
        layout: Layout | None = None,
    ) -> Iterator[list[dict[str, Any]]]:
        layout = layout or Layout(None)
        batch: list[dict[str, Any]] = []
        for index, part in enumerate(parts):
            english = layout.translated_from is not None and index >= layout.translated_from
            metadata = {
                "router_writer_id": LIBRARIAN,
                "router_source": "intake",
                "router_decision": "approved",
                "router_target_bank": bank,
                "intake_document": document.document_id,
                "intake_chunk": str(index),
            }
            context = f"Reference document: {document.title}"
            marks: list[str] = []
            if english:
                # The translation of the same document: the link is the document ID.
                metadata["intake_translation_of"] = document.document_id
                metadata["intake_source_language"] = str(layout.language)
                marks = [f"lang:{layout.target}", "translated"]
                context = f"Reference document, translation: {document.title}"
            elif layout.language:
                marks = [f"lang:{layout.language}"]
            item = {
                "content": part,
                "context": context[:500],
                "document_id": part_id(document.document_id, index),
                "tags": [*tags, *marks],
                "metadata": metadata,
                "update_mode": "replace",
            }
            if _string_value_bytes({"items": [item]}) > self.limits.max_retain_content_bytes:
                raise ConversionError("a chunk is larger than the retain byte limit")
            candidate = [*batch, item]
            if batch and (
                len(candidate) > self.limits.max_retain_items
                or _string_value_bytes({"items": candidate}) > self.limits.max_retain_content_bytes
            ):
                yield batch
                candidate = [item]
            batch = candidate
        if batch:
            yield batch

    async def remove(self, bank: str, document_id: str, status: str) -> None:
        """Claim the document for removal, then delete what Hindsight holds of it.

        The claim (`removing`) keeps the worker from publishing the document while the
        bank delete runs. On success the document stays in `removing` for the caller to
        settle. If the delete cannot run, the document goes back to its earlier state.
        """
        expired = iso_format(datetime.now(UTC) - CLAIM_LEASE)
        async with self.db.transaction() as tx:
            before = await tx.fetchone(
                "SELECT updated_at FROM intake_documents WHERE document_id=? AND status=?",
                (document_id, status),
            )
            if before is None:
                raise RemovalConflict("the document changed meanwhile")
            if status == "removing" and before["updated_at"] >= expired:
                raise RemovalConflict("another removal is in progress")
            # The background task owns a queued removal. It deletes again after a wait, and it
            # needs the part count for that.
            if await tx.fetchone(
                "SELECT document_id FROM intake_removals WHERE document_id=?", (document_id,)
            ):
                raise RemovalConflict("the operator removes the document")
            await tx.execute(
                "UPDATE intake_documents SET status='removing', updated_at=? "
                "WHERE document_id=? AND status=?",
                (utc_now(), document_id, status),
            )
        try:
            # A failed publish can leave accepted batches in the bank, so remove checks them too.
            if status in ("published", "removing") or await self.retained(document_id):
                # A queued retain would write the document again after the delete.
                if await self.retains_pending(bank, document_id):
                    raise RetainInProgress(document_id)
                await self.remove_from_bank(bank, document_id)
        except BaseException:
            async with self.db.transaction() as tx:
                await tx.execute(
                    "UPDATE intake_documents SET status=?, updated_at=? "
                    "WHERE document_id=? AND status='removing'",
                    (status, before["updated_at"], document_id),
                )
            raise

    async def remove_from_bank(self, bank: str, document_id: str) -> None:
        """Delete each Hindsight document that the publishes of the document wrote."""
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT parts FROM intake_parts WHERE document_id=?", (document_id,)
            )
        await self._delete_parts(bank, document_id, 0, int(row["parts"]) if row else 0)
        async with self.db.transaction() as tx:
            await tx.execute("DELETE FROM intake_parts WHERE document_id=?", (document_id,))

    async def _delete_parts(self, bank: str, document_id: str, start: int, stop: int) -> None:
        for index in range(start, stop):
            part = quote(part_id(document_id, index), safe="")
            path = f"/v1/default/banks/{quote(bank, safe='')}/documents/{part}"
            try:
                await self.hindsight.openclaw_request(
                    "intake_delete_document", "DELETE", path, allow_empty_response=True
                )
            except HindsightGatewayError as exc:
                # A document that is not in the bank is already removed.
                if exc.upstream_status != 404:
                    raise
