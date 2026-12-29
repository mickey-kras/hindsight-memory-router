"""Review and publish knowledge intake documents (#1026).

A background task moves each uploaded document through these states:

    received -> converting -> pending_review | approved -> publishing -> published

`manual` sources wait in `pending_review` for a hardware-key approval. `auto`
sources go to `approved` unless a blocking finding holds them for review. The
librarian publishes approved text to the source's bank only. The router keeps
no plaintext: it stores the pages for the console encrypted, and it converts the
stored envelope again for each publish.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import re
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from .db import Database, Tx
from .hindsight import HindsightGateway, HindsightGatewayError
from .intake_config import LIBRARIAN, IntakeConfig, IntakeSource
from .intake_contributors import ContributorDirectory
from .intake_convert import ConversionError, Converted, convert
from .intake_envelope import (
    EnvelopeError,
    UploadHeader,
    open_envelope,
    open_stored,
    parse,
    verify,
)
from .intake_operator import OPERATOR_KEY_ID, operator_signing_key
from .intake_pages import (
    chunk_pages,
    drop_pages,
    heading_pages,
    read_summary,
    seal_pages,
    split_pages,
    store_pages,
)
from .intake_removal import RemovalStep
from .intake_shelf import Shelver, shelf_tags
from .intake_similarity import (
    MAX_MATCHES,
    REPORT_SIMILARITY,
    Fingerprint,
    decode_sketch,
    fingerprint,
    similarity,
    similarity_key,
)
from .intake_text import (
    _CLAIMS,
    CHUNK_CHARS,
    ClaimLost,
    Document,
    Layout,
    Text,
    TranslationStep,
    chunks,
    drop_translation,
    finding_view,
    utc_now,
)
from .intake_translate import TranslationError, Translator
from .limits import HindsightLimitConfig, _string_value_bytes
from .logging import log_event
from .repository import insert_event
from .scan_executor import scan_reference_fields
from .security_models import SafetyFinding
from .timestamps import iso_format
from .unicode_security import remove_hidden_characters

SCAN_BATCH = 32
POLL_SECONDS = 5.0
MAX_FINDINGS = 50
INTAKE_AUDIT_ID = "knowledge_intake"
PULL_PREFIX = "pull:"
UPLOAD_PREFIX = "upload:"
# A document in one of these states can be the match of a new document.
# `converting`: a document that another worker reviews now. Its fingerprint is in the registry
# before the comparison, so one of two workers always finds the document of the other.
_COMPARED = ("converting", "pending_review", "approved", "publishing", "published")
_LOG = logging.getLogger("memory_router.intake")
# A claim that has not moved for this long belongs to a stopped worker. A worker
# renews it after each retain batch; a conversion ends long before it.
CLAIM_LEASE = timedelta(minutes=15)
# Hindsight operation states after which a retain no longer writes.
_DONE = frozenset({"completed", "failed", "not_found", "cancelled"})
# Finished operations that did not store their batch.
_FAILED = frozenset({"failed", "cancelled"})
# The states whose documents have a stored file and pages.
_PAGED = ("pending_review", "approved", "publishing", "published")
PREVIEW_CHARS = 2_000
EXCERPT_CHARS = 1_000
MAX_EXCERPTS = 5
# Titles that programs write: a file name, or no name.
_PLACEHOLDER_TITLE = re.compile(
    r"^(untitled|unknown|title|document\d*|microsoft word\b.*)$"
    r"|\.(docx?|pdf|indd|qxd|tex|dvi|rtf|html?)$",
    re.IGNORECASE,
)
# The pause between two looks at the operations that a paced publish waits for.
PACE_SECONDS = 2.0
# The shortest time between two progress checks of one document.
TRACK_INTERVAL = timedelta(seconds=15)
# The most documents and operations that one progress pass reads from Hindsight.
TRACK_DOCUMENTS = 20
TRACK_OPERATIONS = 50


class RemovalConflict(RuntimeError):
    """The document changed, or another removal holds it."""


class RetainInProgress(RuntimeError):
    """Hindsight has not finished the retain of a published version."""


async def drop_progress(tx: Tx, document_id: str) -> None:
    """Remove the retain progress of a document that the bank no longer has."""
    await tx.execute("DELETE FROM intake_progress WHERE document_id=?", (document_id,))
    await tx.execute("DELETE FROM intake_progress_operations WHERE document_id=?", (document_id,))


def duplicate_view(score: float, row: dict[str, Any]) -> dict[str, Any]:
    """A finding for the same text in another document. It does not block an approval."""
    return {
        "rule": "duplicate_text",
        "category": "duplicate",
        "detector": "text_similarity",
        "blocking": False,
        "chunk": None,
        "match": {
            "document_id": row["document_id"],
            "title": row["title"],
            "status": row["status"],
            # Percent. Only an exact match is 100: the sketch is an estimate, and it can
            # show two texts with a small difference as equal.
            "similarity": 100 if row["exact"] else min(99, int(score * 100)),
            "exact": bool(row["exact"]),
        },
    }


def part_id(document_id: str, index: int) -> str:
    """The Hindsight document ID of one chunk: unique in a batch, stable between attempts."""
    return f"{document_id}#{index:05d}"


def failure_fields(error: Exception) -> dict[str, Any]:
    """What an operator needs to find the cause of a failed pass: no document text."""
    if not isinstance(error, HindsightGatewayError):
        return {}
    fields: dict[str, Any] = {"error_kind": error.kind, "error_code": error.code}
    if error.upstream_status is not None:
        fields["upstream_status"] = error.upstream_status
    if error.context.get("operation"):
        fields["operation"] = error.context["operation"]
    if error.context.get("method"):
        fields["upstream_method"] = error.context["method"]
    return fields


class IntakePipeline(TranslationStep, RemovalStep):
    def __init__(
        self,
        config: IntakeConfig,
        db: Database,
        private_key: X25519PrivateKey,
        hindsight: HindsightGateway,
        limits: HindsightLimitConfig,
        contributors: ContributorDirectory | None = None,
        *,
        retain_concurrency: int = 0,
        translator: Translator | None = None,
        shelver: Shelver | None = None,
    ) -> None:
        # None: a document gets no shelf until the reviewer selects one.
        self.shelver = shelver
        # None: the translation step is off (#1184).
        self.translator = translator
        self.contributors = contributors or ContributorDirectory(config, db, 90)
        # The most intake retains that Hindsight works on at one time, for this replica.
        # 0: no limit.
        self.retain_concurrency = retain_concurrency
        self._outstanding: list[tuple[str, str]] = []
        # False until the first paced publish reads the unfinished operations of the registry.
        self._restored = False
        # The settings that this replica set on each bank.
        self._bank_settings: dict[str, dict[str, Any]] = {}
        self.config = config
        self.db = db
        self.private_key = private_key
        self.hindsight = hindsight
        self.limits = limits
        self._similarity_key = similarity_key(private_key)
        self._wake = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._tracker: asyncio.Task[None] | None = None
        self._remove_wake = asyncio.Event()
        self._remover: asyncio.Task[None] | None = None

    def start(self) -> None:
        self._task = asyncio.create_task(self._loop())
        # Its own task: the progress does not wait for a long publication.
        self._tracker = asyncio.create_task(self._track_loop())
        # Its own task: a removal can stop the publication that the first task runs.
        self._remover = asyncio.create_task(self._remove_loop())

    def wake(self) -> None:
        self._wake.set()
        self._remove_wake.set()

    async def aclose(self) -> None:
        tasks = [task for task in (self._task, self._tracker, self._remover) if task is not None]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._task = self._tracker = self._remover = None
        if self.translator is not None:
            await self.translator.aclose()
        if self.shelver is not None:
            await self.shelver.aclose()

    async def _remove_loop(self) -> None:
        while True:
            try:
                await self.remove_once()
            except Exception as exc:  # noqa: BLE001 - the loop logs and retries on the next tick
                log_event(
                    _LOG, "warning", "intake_removal_failed", error=exc, **failure_fields(exc)
                )
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._remove_wake.wait(), POLL_SECONDS)
            self._remove_wake.clear()

    async def _track_loop(self) -> None:
        while True:
            try:
                await self.track_once()
                await self.tag_once()
            except Exception as exc:  # noqa: BLE001 - the loop logs and retries on the next tick
                log_event(
                    _LOG, "warning", "intake_progress_failed", error=exc, **failure_fields(exc)
                )
            await asyncio.sleep(POLL_SECONDS)

    async def _loop(self) -> None:
        while True:
            try:
                await self.recover()
                await self.run_once()
            except Exception as exc:  # noqa: BLE001 - the loop logs and retries on the next tick
                log_event(
                    _LOG, "warning", "intake_pipeline_failed", error=exc, **failure_fields(exc)
                )
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), POLL_SECONDS)
            self._wake.clear()

    async def recover(self) -> None:
        """Return documents whose claim expired: a stopped worker left them in a transient state.

        Another replica's live claim is newer than the lease, so recovery leaves it alone.
        """
        expired = iso_format(datetime.now(UTC) - CLAIM_LEASE)
        async with self.db.transaction() as tx:
            for settled, transient in _CLAIMS.items():
                await tx.execute(
                    "UPDATE intake_documents SET status=? WHERE status=? AND updated_at<?",
                    (settled, transient, expired),
                )

    async def run_once(self) -> None:
        for document in await self._documents("received"):
            await self._review(document)
        for document in await self._documents("approved"):
            await self._publish(document)

    async def track_once(self, now: datetime | None = None) -> None:
        """Read from Hindsight how far the retains of the documents are (#1178).

        `published` means that Hindsight accepted each batch. The retain is complete when
        each operation is finished. The pass is bounded, so a large backlog takes more passes.
        """
        at = now or datetime.now(UTC)
        stamp = iso_format(at)
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(
                "SELECT p.document_id, p.bank, p.total FROM intake_progress p "
                "JOIN intake_documents d ON d.document_id=p.document_id "
                "WHERE p.retained_at IS NULL AND d.status IN ('publishing','published') "
                "AND (p.checked_at IS NULL OR p.checked_at<?) "
                # A document without a check goes first. PostgreSQL sorts NULL last.
                "ORDER BY CASE WHEN p.checked_at IS NULL THEN 0 ELSE 1 END, "
                "p.checked_at, p.document_id LIMIT ?",
                (iso_format(at - TRACK_INTERVAL), TRACK_DOCUMENTS),
            )
        for row in rows:
            document_id, bank = str(row["document_id"]), str(row["bank"])
            async with self.db.transaction() as tx:
                pending = await tx.fetchall(
                    "SELECT operation_id FROM intake_progress_operations "
                    "WHERE document_id=? AND state='pending' ORDER BY operation_id LIMIT ?",
                    (document_id, TRACK_OPERATIONS),
                )
            states: list[tuple[str, str]] = []
            try:
                for item in pending:
                    operation = str(item["operation_id"])
                    states.append((operation, await self._operation_state(bank, operation)))
            except Exception as exc:  # noqa: BLE001 - one document does not stop the pass
                # Keep the states that Hindsight gave. The time of the check moves this
                # document to the end, so the documents after it get their turn.
                log_event(
                    _LOG,
                    "warning",
                    "intake_progress_failed",
                    error=exc,
                    document_id=document_id,
                    **failure_fields(exc),
                )
            async with self.db.transaction() as tx:
                for operation, state in states:
                    if state in _DONE:
                        await tx.execute(
                            "UPDATE intake_progress_operations SET state=? "
                            "WHERE document_id=? AND operation_id=? AND state='pending'",
                            ("failed" if state in _FAILED else "done", document_id, operation),
                        )
                await tx.execute(
                    "UPDATE intake_progress SET checked_at=? WHERE document_id=?",
                    (stamp, document_id),
                )
                await self._mark_retained(tx, document_id, bank, int(row["total"]), stamp)

    async def _mark_retained(
        self, tx: Tx, document_id: str, bank: str, total: int, stamp: str
    ) -> None:
        """Mark a published document whose operations are all finished."""
        counts = await tx.fetchone(
            "SELECT COUNT(*) AS sent, SUM(CASE WHEN state='pending' THEN 1 ELSE 0 END) AS pending, "
            "SUM(CASE WHEN state='failed' THEN 1 ELSE 0 END) AS failed "
            "FROM intake_progress_operations WHERE document_id=?",
            (document_id,),
        )
        if counts is None or int(counts["sent"]) < total or int(counts["pending"] or 0):
            return
        if not await tx.fetchone(
            # Only a published document: a publication that still runs can fail and start again.
            "UPDATE intake_progress SET retained_at=? WHERE document_id=? AND retained_at IS NULL "
            "AND EXISTS (SELECT 1 FROM intake_documents d WHERE d.document_id=? "
            "AND d.status='published') RETURNING document_id",
            (stamp, document_id, document_id),
        ):
            return
        details = {
            "document_id": document_id,
            "bank": bank,
            "operations": total,
            "failed": int(counts["failed"] or 0),
        }
        await insert_event(tx, INTAKE_AUDIT_ID, "intake_retained", stamp, details, actor=LIBRARIAN)

    async def _documents(self, status: str) -> list[Document]:
        # A document of a source that the config no longer has waits: it must not stop the pass.
        sources = [source.id for source in self.config.sources]
        marks = ",".join("?" * len(sources))
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(
                "SELECT document_id, source_id, contributor, file_sha256, format, title, "  # nosec B608  # noqa: S608
                "supersedes, status, shelf FROM intake_documents WHERE status=? "
                f"AND source_id IN ({marks}) "
                "ORDER BY received_at, document_id LIMIT 20",
                (status, *sources),
            )
        return [Document(**row) for row in rows]

    async def document(self, document_id: str) -> Document | None:
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT document_id, source_id, contributor, file_sha256, format, title, "
                "supersedes, status, shelf FROM intake_documents WHERE document_id=?",
                (document_id,),
            )
        return Document(**row) if row else None

    async def _claim(self, document: Document) -> bool:
        # The digest binds the claim to the version this worker read: a pull sync can
        # replace a received document with a new version under the same ID meanwhile.
        async with self.db.transaction() as tx:
            return bool(
                await tx.fetchone(
                    "UPDATE intake_documents SET status=?, updated_at=? "
                    "WHERE document_id=? AND status=? AND file_sha256=? RETURNING document_id",
                    (
                        _CLAIMS[document.status],
                        utc_now(),
                        document.document_id,
                        document.status,
                        document.file_sha256,
                    ),
                )
            )

    async def text(self, document: Document) -> Text:
        """Decrypt the stored envelope and convert it again in the sandbox."""
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT envelope FROM intake_envelopes WHERE document_id=?",
                (document.document_id,),
            )
        if row is None:
            raise ConversionError("the envelope is gone")
        named = True
        if document.document_id.startswith(PULL_PREFIX):
            file = self._pulled(document, base64.b64decode(row["envelope"]))
            format_ = document.format
        else:
            file, header = await self._uploaded(document, base64.b64decode(row["envelope"]))
            format_ = header.format
            # Without a title from the contributor, the title is the name of the file.
            named = document.title not in (header.filename, PurePosixPath(header.filename).stem)
        converted = await convert(format_, file)
        # The same rule as for a write and a read: the router removes hidden characters,
        # and the scan and the bank get the cleaned text.
        cleaned = await asyncio.to_thread(remove_hidden_characters, converted.text)
        parts = chunks(cleaned)
        if not parts:
            raise ConversionError("the file has no text")
        pages, contents = await asyncio.to_thread(_paged, converted)
        return Text(
            parts,
            converted.hidden_text,
            len(converted.text) - len(cleaned),
            cleaned,
            None if named else usable_title(converted.title),
            converted.author,
            pages,
            contents,
        )

    def _pulled(self, document: Document, data: bytes) -> bytes:
        try:
            file = open_stored(data, document.document_id, self.private_key)
        except EnvelopeError as exc:
            raise ConversionError(str(exc)) from exc
        if hashlib.sha256(file).hexdigest() != document.file_sha256:
            raise ConversionError("the stored file does not match the registry")
        return file

    async def _uploaded(self, document: Document, data: bytes) -> tuple[bytes, UploadHeader]:
        envelope = parse(data)
        # An expired key keeps its documents: they were signed while it was valid.
        if envelope.key_id == OPERATOR_KEY_ID:
            verifier = operator_signing_key(self.private_key).public_key()
        else:
            enrolled = await self.contributors.find(envelope.key_id)
            if enrolled is None or enrolled.revoked:
                raise ConversionError("the contributor key is no longer enrolled")
            verifier = enrolled.verifier()
        try:
            verify(envelope, document.source_id, verifier)
            header, file = open_envelope(envelope, document.source_id, self.private_key)
        except EnvelopeError as exc:
            raise ConversionError(str(exc)) from exc
        if header.file_sha256 != document.file_sha256:
            raise ConversionError("the envelope does not match the registry")
        return file, header

    async def _review(self, document: Document) -> None:
        if not await self._claim(document):
            return
        try:
            await self._review_claimed(document)
        finally:
            await self.release(document.document_id)

    async def _review_claimed(self, document: Document) -> None:
        try:
            text = await self.text(document)
            if text.title is not None:
                # The scan reads this title, because it goes to the bank with each memory.
                document = replace(document, title=text.title)
            findings = await self._scan(document.title, text)
        except ConversionError as exc:
            await self._settle(document, "failed", {"error": str(exc)})
            return
        except Exception:
            await self._settle(document, "received", None)
            raise
        try:
            status, review = await self._assess(document, text, findings)
        except ClaimLost:
            # Another worker has the document now. It does the review.
            return
        except Exception:
            await self._settle(document, "received", None)
            raise
        held = any(finding["blocking"] for finding in review["findings"])
        shelf = document.shelf or (None if held else await self._shelf(document, text))
        starts = await asyncio.to_thread(chunk_pages, text.chunks, text.pages)
        for finding in review["findings"]:
            if finding.get("chunk") is not None and not finding.get("translation"):
                finding["page"] = starts[finding["chunk"]]
        await self._settle(document, status, review, text, shelf)

    async def _shelf(self, document: Document, text: Text) -> str | None:
        """The shelf that the model selects. A failure leaves the choice to the reviewer."""
        shelves = await self.shelves(document.source_id)
        if self.shelver is None or not shelves:
            return None
        try:
            return await self.shelver.select(document.title, text.cleaned, shelves)
        except TranslationError as exc:
            log_event(
                _LOG,
                "warning",
                "intake_shelf_failed",
                error=exc,
                document_id=document.document_id,
            )
            return None

    async def shelves(self, source_id: str) -> dict[str, str]:
        """The shelves of the config, then the other shelves that documents of the source use."""
        source = self.config.source(source_id)
        shelves = dict(source.shelves) if source is not None else {}
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(
                "SELECT DISTINCT shelf FROM intake_documents "
                "WHERE source_id=? AND shelf IS NOT NULL ORDER BY shelf",
                (source_id,),
            )
        for row in rows:
            shelves.setdefault(str(row["shelf"]), "")
        return shelves

    async def ensure_pages(self, document: Document) -> dict[str, Any] | None:
        """The stored preview. A document of an earlier router version gets its pages now."""
        summary = await read_summary(self.db, document.document_id, self.private_key)
        if summary is not None or document.status not in _PAGED:
            return summary
        text = await self.text(document)
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT review FROM intake_reviews WHERE document_id=?", (document.document_id,)
            )
        findings = json.loads(row["review"]).get("findings", []) if row else []
        summary = _summary(text, findings)
        sealed = await asyncio.to_thread(
            seal_pages, document.document_id, text.pages, summary, self.private_key
        )
        async with self.db.transaction() as tx:
            if await tx.fetchone(
                # The same version of the document, and no removal in the meantime.
                "UPDATE intake_documents SET pages=?, author=COALESCE(author, ?) "
                "WHERE document_id=? AND status=? AND file_sha256=? RETURNING document_id",
                (
                    len(text.pages),
                    text.author,
                    document.document_id,
                    document.status,
                    document.file_sha256,
                ),
            ):
                await store_pages(tx, document.document_id, sealed)
        return summary

    async def _assess(
        self, document: Document, text: Text, findings: list[dict[str, Any]]
    ) -> tuple[str, dict[str, Any]]:
        """The state and the review data of a document that the scan read."""
        held = any(finding["blocking"] for finding in findings)
        source = next(s for s in self.config.sources if s.id == document.source_id)
        # The scan comes first: the model gets no text that the scan holds.
        mode = "off" if held else source.translation
        language, translated, notes = await self._translate(document, mode, text)
        if held and self.translator is not None and source.translation != "off":
            skipped = SafetyFinding("translation_skipped", "translation", "translation")
            notes = [{**finding_view(skipped, None), "blocking": False}]
        # A finding on the English text holds the document like a finding on the original.
        # A failed translation also waits for the reviewer.
        held = held or any(
            note["blocking"] or note["rule"] == "translation_failed" for note in notes
        )
        findings = _distinct([*findings, *notes])[:MAX_FINDINGS]
        if document.document_id.startswith(UPLOAD_PREFIX):
            matches = await self._duplicates(document, source.bank, text)
            hold = getattr(source, "duplicate_hold", 100)
            held = held or any(match["match"]["similarity"] >= hold for match in matches)
            findings = [*matches, *findings]
        target = self.translator.target if translated and self.translator else None
        review = {
            "chunks": len(text.chunks),
            "findings": findings,
            "hidden_characters_removed": text.hidden_characters_removed,
            "language": language,
            "translation_language": target,
            "translation_chunks": translated,
        }
        return ("approved" if source.review == "auto" and not held else "pending_review"), review

    async def _duplicates(self, document: Document, bank: str, text: Text) -> list[dict[str, Any]]:
        """The documents of the bank with the same text: not a new document (#1182)."""
        # The whole text: a chunk boundary can divide a word.
        print_ = await asyncio.to_thread(fingerprint, [text.cleaned], self._similarity_key)
        # Store first, then compare. Two workers that review the same text at the
        # same time cannot both read the registry before the other writes to it.
        await self._mark(document, bank, print_)
        return await self._matches(document, bank, print_)

    async def _mark(self, document: Document, bank: str, print_: Fingerprint) -> None:
        """Store the fingerprint of the document that this worker reviews."""
        async with self.db.transaction() as tx:
            await tx.execute(
                "INSERT INTO intake_fingerprints(document_id, bank, text_hash, sketch, words, "
                "created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(document_id) DO UPDATE SET "
                "bank=excluded.bank, text_hash=excluded.text_hash, sketch=excluded.sketch, "
                "words=excluded.words, created_at=excluded.created_at",
                (
                    document.document_id,
                    bank,
                    print_.text_hash,
                    print_.encoded_sketch(),
                    print_.words,
                    utc_now(),
                ),
            )

    async def _matches(
        self, document: Document, bank: str, print_: Fingerprint
    ) -> list[dict[str, Any]]:
        """Findings for documents of the same bank with the same or nearly the same text.

        An earlier version of the document is not a match: the version chain replaces it.
        """
        earlier = {ancestor for ancestor, _ in await self._ancestors(document)}
        marks = ",".join("?" * len(_COMPARED))
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(
                "SELECT f.document_id, f.text_hash, f.sketch, d.title, d.status "  # nosec B608  # noqa: S608
                "FROM intake_fingerprints f JOIN intake_documents d "
                "ON d.document_id=f.document_id WHERE f.bank=? AND f.document_id<>? "
                f"AND d.status IN ({marks})",
                (bank, document.document_id, *_COMPARED),
            )
        found: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            if row["document_id"] in earlier:
                continue
            exact = row["text_hash"] == print_.text_hash
            score = 1.0 if exact else similarity(print_.sketch, decode_sketch(row["sketch"]))
            if score >= REPORT_SIMILARITY:
                found.append((score, {**row, "exact": exact}))
        # An exact match goes before an estimated match with the same score, so the limit of
        # the list cannot hide it.
        found.sort(key=lambda item: (-item[0], not item[1]["exact"], item[1]["document_id"]))
        return [duplicate_view(score, row) for score, row in found[:MAX_MATCHES]]

    async def _scan(self, title: str, text: Text) -> list[dict[str, Any]]:
        """Findings on the title (it becomes each memory's context) and on every chunk."""
        findings: list[dict[str, Any]] = []
        if text.hidden_text:
            findings.append(finding_view(SafetyFinding("hidden_text", "hidden_text"), None))
        for finding in (await scan_reference_fields([title])).findings:
            findings.append(finding_view(finding, None))
        findings += await self._scan_chunks(text.chunks)
        return _distinct(findings)[:MAX_FINDINGS]

    async def _scan_chunks(self, parts: list[str]) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for start in range(0, len(parts), SCAN_BATCH):
            result = await scan_reference_fields(parts[start : start + SCAN_BATCH])
            for finding in result.findings:
                origin = finding.origin or ""
                index = origin.removeprefix("reference.")
                chunk = start + int(index) if index.isdigit() else None
                findings.append(finding_view(finding, chunk))
        return _distinct(findings)[:MAX_FINDINGS]

    async def _settle(
        self,
        document: Document,
        status: str,
        review: dict[str, Any] | None,
        text: Text | None = None,
        shelf: str | None = None,
    ) -> None:
        at = utc_now()
        sealed = None
        if text is not None and review is not None:
            summary = _summary(text, review["findings"])
            sealed = await asyncio.to_thread(
                seal_pages, document.document_id, text.pages, summary, self.private_key
            )
        async with self.db.transaction() as tx:
            # Only the worker that still holds the claim settles the document.
            if not await tx.fetchone(
                "UPDATE intake_documents SET status=?, updated_at=? "
                "WHERE document_id=? AND status=? RETURNING document_id",
                (status, at, document.document_id, _CLAIMS[document.status]),
            ):
                return
            if text is not None and sealed is not None:
                await tx.execute(
                    "UPDATE intake_documents SET title=?, author=COALESCE(author, ?), pages=?, "
                    "shelf=COALESCE(shelf, ?) WHERE document_id=?",
                    (document.title, text.author, len(text.pages), shelf, document.document_id),
                )
                await store_pages(tx, document.document_id, sealed)
            if review is not None:
                await tx.execute(
                    "INSERT INTO intake_reviews(document_id, review, updated_at) VALUES(?,?,?) "
                    "ON CONFLICT(document_id) DO UPDATE SET review=excluded.review, "
                    "updated_at=excluded.updated_at",
                    (document.document_id, json.dumps(review), at),
                )
                details = {"document_id": document.document_id, "status": status}
                await insert_event(tx, INTAKE_AUDIT_ID, "intake_reviewed", at, details)

    async def _publish(self, document: Document) -> None:
        if not await self._claim(document):
            return
        try:
            await self._publish_claimed(document)
        finally:
            await self.release(document.document_id)

    async def _publish_claimed(self, document: Document) -> None:
        source = next(s for s in self.config.sources if s.id == document.source_id)
        try:
            if await self._newer_version_published(document.document_id):
                await self._drop_superseded(document)
                return
            ancestors = await self._ancestors(document)
            if any(status in ("publishing", "stopping", "removing") for _, status in ancestors):
                # Another worker publishes or removes an older version: this one goes after it.
                raise RetainInProgress(document.document_id)
            published = [ancestor for ancestor, status in ancestors if status == "published"]
            for pending in [*published, document.document_id]:
                # A queued retain would write the old version again after its delete,
                # or append a failed attempt's batch after this attempt replaces it.
                if await self.retains_pending(source.bank, pending):
                    raise RetainInProgress(pending)
            parts, layout = await self._parts(document, source.translation)
            await self._configure_bank(source)
            operations = await self._retain(source.bank, document, parts, layout)
            await self._renew(document)
            for ancestor in published:
                await self.remove_from_bank(source.bank, ancestor)
        except ConversionError as exc:
            await self._settle(document, "failed", {"error": str(exc)})
            return
        except RetainInProgress:
            # The next pass tries again.
            await self._settle(document, "approved", None)
            return
        except ClaimLost:
            # An operator stopped the publication, or another worker has the document.
            return
        except Exception:
            await self._settle(document, "approved", None)
            raise
        at = utc_now()
        async with self.db.transaction() as tx:
            if not await tx.fetchone(
                "UPDATE intake_documents SET status='published', updated_at=?, bank_shelf=? "
                "WHERE document_id=? AND status='publishing' RETURNING document_id",
                (at, document.shelf, document.document_id),
            ):
                return
            for ancestor, _ in ancestors:
                await tx.execute(
                    # An older version still waiting is superseded too, so it never publishes.
                    "UPDATE intake_documents SET status='superseded', updated_at=? "
                    "WHERE document_id=? AND status IN "
                    "('received', 'pending_review', 'approved', 'failed', 'published')",
                    (at, ancestor),
                )
                await tx.execute("DELETE FROM intake_envelopes WHERE document_id=?", (ancestor,))
                await drop_translation(tx, ancestor)
                await drop_pages(tx, ancestor)
                await drop_progress(tx, ancestor)
            details = {
                "document_id": document.document_id,
                "bank": source.bank,
                "chunks": len(parts),
                "operation_ids": operations,
            }
            await insert_event(
                tx, INTAKE_AUDIT_ID, "intake_published", at, details, actor=LIBRARIAN
            )

    async def _ancestors(self, document: Document) -> list[tuple[str, str]]:
        """Every earlier version with its state, oldest last.

        The walk does not stop at a rejected, waiting, or superseded version, so an older
        published version behind it is found too.
        """
        chain: list[tuple[str, str]] = []
        seen = {document.document_id}
        current = document.supersedes
        async with self.db.transaction() as tx:
            while current is not None and current not in seen:
                seen.add(current)
                row = await tx.fetchone(
                    "SELECT status, supersedes FROM intake_documents WHERE document_id=?",
                    (current,),
                )
                if row is None:
                    break
                chain.append((current, str(row["status"])))
                current = row["supersedes"]
        return chain

    async def _newer_version_published(self, document_id: str) -> bool:
        """True when a later version of the document is published or publishing."""
        pending, seen = [document_id], {document_id}
        async with self.db.transaction() as tx:
            while pending:
                rows = await tx.fetchall(
                    "SELECT document_id, status FROM intake_documents WHERE supersedes=?",
                    (pending.pop(),),
                )
                for row in rows:
                    if row["status"] in ("published", "publishing"):
                        return True
                    if row["document_id"] not in seen:
                        seen.add(row["document_id"])
                        pending.append(row["document_id"])
        return False

    async def _drop_superseded(self, document: Document) -> None:
        """A newer version took over while this one waited: it never publishes."""
        async with self.db.transaction() as tx:
            if await tx.fetchone(
                "UPDATE intake_documents SET status='superseded', updated_at=? "
                "WHERE document_id=? AND status='publishing' RETURNING document_id",
                (utc_now(), document.document_id),
            ):
                await tx.execute(
                    "DELETE FROM intake_envelopes WHERE document_id=?", (document.document_id,)
                )
                await drop_translation(tx, document.document_id)
                await drop_pages(tx, document.document_id)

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


def _paged(converted: Converted) -> tuple[list[str], list[dict[str, Any]]]:
    """The pages and the contents list, without hidden characters."""
    pages = split_pages(converted.text, converted.pages)
    contents = [
        {**heading, "title": remove_hidden_characters(heading["title"])}
        for heading in heading_pages(converted.text, converted.contents, pages)
    ]
    return [remove_hidden_characters(page) for page in pages], contents


def usable_title(title: str | None) -> str | None:
    """The title of the file metadata, unless a program wrote a placeholder there."""
    if title is None or len(title) < 3 or _PLACEHOLDER_TITLE.search(title):
        return None
    return title


def _summary(text: Text, findings: list[dict[str, Any]]) -> dict[str, Any]:
    """The start of the text, and the chunks with findings, for the reviewer."""
    marked = sorted(
        {
            finding["chunk"]
            for finding in findings
            if finding.get("chunk") is not None and not finding.get("translation")
        }
    )
    return {
        "preview": text.chunks[0][:PREVIEW_CHARS],
        "pages": len(text.pages),
        "contents": text.contents,
        "excerpts": [
            {"chunk": index, "text": text.chunks[index][:EXCERPT_CHARS]}
            for index in marked[:MAX_EXCERPTS]
            if index < len(text.chunks)
        ],
    }


def _distinct(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    distinct = []
    for finding in findings:
        key = (
            finding["rule"],
            finding["category"],
            finding["detector"],
            finding.get("translation", False),
        )
        if key not in seen:
            seen.add(key)
            distinct.append(finding)
    return distinct
