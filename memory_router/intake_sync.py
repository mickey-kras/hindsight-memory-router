"""One sync run of a pull source (#1028).

A run lists the items of the source, fetches the changed ones, and registers
each change as a new version of the document `pull:<source>:<external id>`.
The shared pipeline of #1026 then converts, scans, reviews, and publishes it;
the first retain batch replaces the earlier version in the bank.

An item that is missing from the listing for `delete_after_runs` runs in a row
is removed from the bank. A run whose listing fails, or is smaller than the
last one by more than `max_shrink_percent`, removes nothing: an outage or a
broken credential cannot empty the bank.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import AsyncIterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from .db import Database, Tx
from .hindsight import HindsightGatewayError
from .intake_config import LIBRARIAN, PullSource
from .intake_envelope import seal_stored
from .intake_git import GitFetchError, GitFile, git_files
from .intake_pages import drop_pages
from .intake_pipeline import INTAKE_AUDIT_ID, IntakePipeline, drop_progress
from .intake_retain import RemovalConflict, RetainInProgress
from .intake_text import drop_translation, utc_now
from .intake_web import WebFetcher, WebFetchError
from .repository import insert_event

# Pipeline claims: a run leaves these documents for the next run.
_WORKER = ("converting", "publishing", "stopping")
_BUSY = (*_WORKER, "removing")


class SyncError(RuntimeError):
    """The listing failed; the message is safe to show and store."""


@dataclass(slots=True)
class Counts:
    listed: int = 0
    added: int = 0
    updated: int = 0
    unchanged: int = 0
    removed: int = 0
    failed: int = 0


@dataclass(slots=True)
class SyncResult:
    counts: Counts = field(default_factory=Counts)
    # Why the run removed nothing, or why it failed.
    error: str | None = None

    @property
    def outcome(self) -> str:
        if self.error is not None:
            return "failed" if self.counts.listed == 0 else "partial"
        return "partial" if self.counts.failed else "ok"

    def summary(self) -> str:
        return json.dumps(asdict(self.counts))


@dataclass(frozen=True, slots=True)
class Change:
    external_id: str
    data: bytes | None  # None: unchanged since the last run
    format: str = ""
    title: str = ""
    version: str | None = None
    etag: str | None = None
    last_modified: str | None = None
    failed: bool = False  # the fetch failed: keep the last version


def read_credential(source: PullSource) -> str | None:
    if source.credential_file is None:
        return None
    try:
        value = Path(source.credential_file).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise SyncError("the credential file cannot be read") from exc
    if not value.isprintable():
        raise SyncError("the credential file must hold one line of printable text")
    return value or None


class SourceSync:
    def __init__(
        self,
        source: PullSource,
        db: Database,
        intake_key: X25519PublicKey,
        pipeline: IntakePipeline,
        client: httpx.AsyncClient,
    ) -> None:
        self.source = source
        self.db = db
        self.intake_key = intake_key
        self.pipeline = pipeline
        self.client = client

    async def run(self, previous_listed: int | None) -> SyncResult:
        result = SyncResult()
        known = await self._known()
        try:
            changes = await self._listing(known, result.counts)
        except (SyncError, WebFetchError, GitFetchError) as exc:
            result.error = str(exc)
            return result
        listed: set[str] = set()
        # Each change is applied before the next page is fetched, so one page is in memory.
        async for change in changes:
            listed.add(change.external_id)
            await self._apply(change, known.get(change.external_id), result.counts)
        result.counts.listed = len(listed)
        floor = (previous_listed or 0) * (100 - self.source.max_shrink_percent) / 100
        if len(listed) < floor:
            result.error = "the listing shrank more than max_shrink_percent; nothing was removed"
        else:
            for external_id, row in known.items():
                if external_id not in listed:
                    await self._missing(external_id, row, result.counts)
        return result

    async def _known(self) -> dict[str, dict[str, Any]]:
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(
                "SELECT * FROM intake_pull_items WHERE source_id=?", (self.source.id,)
            )
        return {str(row["external_id"]): row for row in rows}

    async def _listing(
        self, known: dict[str, dict[str, Any]], counts: Counts
    ) -> AsyncIterator[Change]:
        """The listing; a failure here is a failed run that removes nothing."""
        credential = read_credential(self.source)
        if self.source.adapter == "git":
            versions = {key: str(row["version"]) for key, row in known.items() if row["version"]}
            files = await git_files(self.source, credential, versions)
            counts.failed += sum(file.failed for file in files)
            return _git_changes(files)
        fetcher = WebFetcher(self.source, credential, self.client)
        return self._pages(fetcher, await fetcher.list_items(), known, counts)

    async def _pages(
        self,
        fetcher: WebFetcher,
        urls: list[str],
        known: dict[str, dict[str, Any]],
        counts: Counts,
    ) -> AsyncIterator[Change]:
        for url in urls:
            row = known.get(url, {})
            try:
                page = await fetcher.fetch(url, row.get("etag"), row.get("last_modified"))
            except WebFetchError:
                # A failed page keeps its last version and counts as listed.
                counts.failed += 1
                yield Change(url, None, failed=True)
                continue
            if page is None:
                yield Change(url, None)
            else:
                yield Change(
                    url, page.data, page.format, page.title, None, page.etag, page.last_modified
                )

    async def _apply(self, change: Change, row: dict[str, Any] | None, counts: Counts) -> None:
        at = utc_now()
        document_id = f"pull:{self.source.id}:{change.external_id}"
        if change.data is None:
            counts.unchanged += not change.failed
            if row is not None:
                async with self.db.transaction() as tx:
                    await tx.execute(
                        "UPDATE intake_pull_items SET missing_runs=0, seen_at=? "
                        "WHERE source_id=? AND external_id=?",
                        (at, self.source.id, change.external_id),
                    )
            return
        digest = hashlib.sha256(change.data).hexdigest()
        if row is not None and row["content_sha256"] == digest:
            counts.unchanged += 1
            async with self.db.transaction() as tx:
                await self._item(tx, change, document_id, digest, at)
            return
        sealed = base64.b64encode(seal_stored(change.data, document_id, self.intake_key)).decode()
        async with self.db.transaction() as tx:
            if not await self._register(tx, change, document_id, digest, at):
                # The item is listed, so its absence is no longer consecutive. It keeps its
                # old digest, so the next run registers the change.
                await tx.execute(
                    "UPDATE intake_pull_items SET missing_runs=0, seen_at=? "
                    "WHERE source_id=? AND external_id=?",
                    (at, self.source.id, change.external_id),
                )
                return
            await tx.execute(
                "INSERT INTO intake_envelopes(document_id, envelope) VALUES(?,?) "
                "ON CONFLICT(document_id) DO UPDATE SET envelope=excluded.envelope",
                (document_id, sealed),
            )
            await tx.execute("DELETE FROM intake_reviews WHERE document_id=?", (document_id,))
            await self._item(tx, change, document_id, digest, at)
            details = {"document_id": document_id, "source_id": self.source.id, "kind": "pull"}
            await insert_event(tx, INTAKE_AUDIT_ID, "intake_received", at, details, actor=LIBRARIAN)
        if row is None:
            counts.added += 1
        else:
            counts.updated += 1

    async def _register(
        self, tx: Tx, change: Change, document_id: str, digest: str, at: str
    ) -> bool:
        """Register the new version; False while the pipeline holds the document."""
        current = await tx.fetchone(
            "SELECT status FROM intake_documents WHERE document_id=?", (document_id,)
        )
        values = (digest, change.format, change.title[:500], len(change.data or b""), at)
        if current is None:
            await tx.execute(
                "INSERT INTO intake_documents(document_id, source_id, contributor, file_sha256, "
                "format, title, size, work_key, edition_key, status, received_at, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,'received',?,?)",
                (
                    document_id,
                    self.source.id,
                    LIBRARIAN,
                    *values[:4],
                    change.external_id,
                    change.external_id,
                    at,
                    at,
                ),
            )
            return True
        if current["status"] in _BUSY:
            return False
        changed = await tx.fetchone(
            # The new version gives the title and the author, as the first version did.
            "UPDATE intake_documents SET file_sha256=?, format=?, title=?, author=NULL, size=?, "
            "updated_at=?, status='received', pages=NULL WHERE document_id=? AND status=? "
            "RETURNING document_id",
            (*values, document_id, current["status"]),
        )
        if changed:
            # The stored pages are the text of the earlier file.
            await drop_pages(tx, document_id)
        return bool(changed)

    async def _item(self, tx: Tx, change: Change, document_id: str, digest: str, at: str) -> None:
        await tx.execute(
            "INSERT INTO intake_pull_items(source_id, external_id, document_id, version, etag, "
            "last_modified, content_sha256, missing_runs, seen_at) VALUES(?,?,?,?,?,?,?,0,?) "
            "ON CONFLICT(source_id, external_id) DO UPDATE SET version=excluded.version, "
            "etag=excluded.etag, last_modified=excluded.last_modified, "
            "content_sha256=excluded.content_sha256, missing_runs=0, seen_at=excluded.seen_at",
            (
                self.source.id,
                change.external_id,
                document_id,
                change.version,
                change.etag,
                change.last_modified,
                digest,
                at,
            ),
        )

    async def _missing(self, external_id: str, row: dict[str, Any], counts: Counts) -> None:
        missing = int(row["missing_runs"]) + 1
        document_id = str(row["document_id"])
        if missing < self.source.delete_after_runs:
            async with self.db.transaction() as tx:
                await tx.execute(
                    "UPDATE intake_pull_items SET missing_runs=? WHERE source_id=? AND external_id=?",
                    (missing, self.source.id, external_id),
                )
            return
        async with self.db.transaction() as tx:
            current = await tx.fetchone(
                "SELECT status FROM intake_documents WHERE document_id=?", (document_id,)
            )
        # A removal claim older than the lease is taken over, so it is not checked here.
        if current is not None and current["status"] in _WORKER:
            return
        try:
            if current is None:
                await self.pipeline.remove_from_bank(self.source.bank, document_id)
            else:
                # The claim keeps the worker from publishing the document during the delete.
                await self.pipeline.remove(self.source.bank, document_id, current["status"])
        except (RemovalConflict, RetainInProgress):
            # Another worker holds it, or a queued retain must finish first: wait a run.
            return
        except HindsightGatewayError:
            counts.failed += 1
            return
        at = utc_now()
        async with self.db.transaction() as tx:
            await tx.execute(
                "UPDATE intake_documents SET status='removed', updated_at=? "
                "WHERE document_id=? AND status='removing'",
                (at, document_id),
            )
            await tx.execute("DELETE FROM intake_envelopes WHERE document_id=?", (document_id,))
            await drop_translation(tx, document_id)
            await drop_progress(tx, document_id)
            await tx.execute(
                "DELETE FROM intake_pull_items WHERE source_id=? AND external_id=?",
                (self.source.id, external_id),
            )
            details = {"document_id": document_id, "reason": "missing_from_source"}
            await insert_event(tx, INTAKE_AUDIT_ID, "intake_removed", at, details, actor=LIBRARIAN)
        counts.removed += 1


async def _git_changes(files: list[GitFile]) -> AsyncIterator[Change]:
    for file in files:
        if file.data is None:
            yield Change(file.path, None, failed=file.failed)
        else:
            yield Change(file.path, file.data, file.format, file.path, file.version)
