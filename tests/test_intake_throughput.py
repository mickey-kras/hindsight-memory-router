"""Publication throughput and progress (#1178): extraction mode, progress, and pacing."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any, cast

import pytest

from memory_router import intake_pipeline, intake_retain
from memory_router.config import RouterSettings
from memory_router.db import SqliteDatabase
from memory_router.errors import HttpError
from memory_router.hindsight import HindsightGateway
from memory_router.intake_config import IntakeConfig
from memory_router.intake_pipeline import TRACK_INTERVAL, IntakePipeline
from memory_router.intake_text import CHUNK_CHARS
from memory_router.intake_uploads import IntakeUploads
from memory_router.limits import HindsightLimitConfig
from memory_router.rate_limit import InMemoryRateLimiter
from tests.test_intake_pipeline import (
    FakeBank,
    _admin,
    _events,
    _json,
    _status,
    database,  # noqa: F401 - a fixture of the pipeline tests
)
from tests.test_intake_uploads import ANN, INTAKE_KEY, NOW, _envelope, _public

ONE = HindsightLimitConfig(max_retain_items=1)


class Bank(FakeBank):
    """The fake bank, with the bank config route and a count of running operations."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[tuple[str, str, Any]] = []
        self.most_running = 0
        # The number of status reads after which an operation is complete; None: at once.
        self.finish_after: int | None = None
        self._reads: dict[str, int] = {}

    def _state(self, operation: str) -> str:
        if operation in self.operations:
            return self.operations[operation]
        if self.finish_after is None or self._reads.get(operation, 0) >= self.finish_after:
            return "completed"
        return "pending"

    async def retain(self, bank: str, body: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("retain", bank, None))
        ack = await super().retain(bank, body)
        running = sum(
            1
            for number in range(1, len(self.retains) + 1)
            if self._state(f"op-{number}") == "pending"
        )
        self.most_running = max(self.most_running, running)
        return ack

    async def openclaw_request(
        self, operation: str, method: str, path: str, **options: Any
    ) -> dict[str, Any]:
        if method == "PATCH":
            assert operation == "intake_bank_config"
            assert path.endswith("/config")
            self.calls.append(("config", path.split("/")[4], options["body"]))
            return {}
        if method == "GET":
            operation_id = path.rsplit("/", 1)[1]
            self.status_reads.append(operation_id)
            state = self._state(operation_id)
            self._reads[operation_id] = self._reads.get(operation_id, 0) + 1
            return {"operation_id": operation_id, "status": state}
        return await super().openclaw_request(operation, method, path, **options)


def _config(**notes: Any) -> IntakeConfig:
    upload = {"kind": "upload", "formats": ["txt"]}
    return IntakeConfig.model_validate(
        {
            "sources": [
                {"id": "books", "review": "manual", "bank": "knowledge", **upload},
                {"id": "notes", "review": "auto", "bank": "notes-bank", **upload, **notes},
            ],
            "contributors": [
                {"key_id": "ann-1", "public_key": _public(ANN), "sources": ["books", "notes"]}
            ],
        }
    )


def _pipeline(
    db: SqliteDatabase, bank: Bank, config: IntakeConfig | None = None, **options: Any
) -> IntakePipeline:
    return IntakePipeline(
        config or _config(), db, INTAKE_KEY, cast(HindsightGateway, bank), ONE, **options
    )


def _pages(count: int, mark: str = "a") -> bytes:
    """Text that makes `count` chunks. Each mark gives different words."""
    words = CHUNK_CHARS // 12
    pages = (
        " ".join(f"{mark}{number}word{index}" for index in range(words)) for number in range(count)
    )
    return "\n\n".join(pages).encode()


async def _upload(db: SqliteDatabase, file: bytes, title: str = "Notes") -> str:
    uploads = IntakeUploads(_config(), db, InMemoryRateLimiter(), INTAKE_KEY)
    envelope = _envelope(file, source_id="notes", title=title)
    return str((await uploads.receive("notes", envelope, NOW))["document_id"])


async def _retain(pipeline: IntakePipeline, document_id: str) -> Any:
    return _json(await _admin(pipeline, "GET", f"/admin/intake/documents/{document_id}"))["retain"]


def test_the_extraction_mode_is_a_setting_of_the_source_and_of_its_bank() -> None:
    config = _config(extraction="chunks")
    assert [source.extraction for source in config.sources] == [None, "chunks"]
    with pytest.raises(ValueError, match="extraction"):
        _config(extraction="concise")
    shared = {"kind": "upload", "review": "auto", "bank": "one", "formats": ["txt"]}
    for second in ({}, {"extraction": "verbatim"}):
        with pytest.raises(ValueError, match="same extraction"):
            IntakeConfig.model_validate(
                {
                    "sources": [
                        {"id": "a", **shared, "extraction": "chunks"},
                        {"id": "b", **shared, **second},
                    ]
                }
            )
    assert RouterSettings.model_fields["memory_router_intake_retain_concurrency"].default == 0


async def test_a_chunks_source_sets_the_bank_before_it_publishes_a_large_document(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    bank = Bank()
    pipeline = _pipeline(database, bank, _config(extraction="chunks"))
    large = await _upload(database, _pages(125))
    await pipeline.run_once()
    assert await _status(database, large) == "published"
    # 125 chunks of almost 4,000 characters: about 500,000 characters.
    assert [call[0] for call in bank.calls] == ["config", *["retain"] * 125]
    assert bank.calls[0][1:] == (
        "notes-bank",
        {"updates": {"retain_extraction_mode": "chunks", "retain_chunk_size": CHUNK_CHARS}},
    )
    # The replica sets the mode one time for the bank.
    await _upload(database, _pages(1, "b"), "More notes")
    await pipeline.run_once()
    assert [call[0] for call in bank.calls].count("config") == 1
    # A source without the setting leaves the bank as it is.
    plain = Bank()
    await _upload(database, _pages(1, "c"), "Plain notes")
    await _pipeline(database, plain).run_once()
    assert [call[0] for call in plain.calls] == ["retain"]


async def test_a_source_can_stop_the_observations_of_its_bank(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    bank = Bank()
    await _upload(database, _pages(1))
    await _pipeline(database, bank, _config(observations=False)).run_once()
    assert bank.calls[0] == ("config", "notes-bank", {"updates": {"enable_observations": False}})
    both = Bank()
    await _upload(database, _pages(1, "b"), "More notes")
    pipeline = _pipeline(database, both, _config(extraction="chunks", observations=False))
    await pipeline.run_once()
    assert both.calls[0][2]["updates"] == {
        "retain_extraction_mode": "chunks",
        "retain_chunk_size": CHUNK_CHARS,
        "enable_observations": False,
    }
    shared = {"kind": "upload", "review": "auto", "bank": "one", "formats": ["txt"]}
    with pytest.raises(ValueError, match="same observations"):
        IntakeConfig.model_validate(
            {"sources": [{"id": "a", **shared, "observations": False}, {"id": "b", **shared}]}
        )


async def test_a_document_of_a_removed_source_waits_and_does_not_stop_the_pass(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    bank = Bank()
    config = _config()
    without = IntakeConfig(sources=[source for source in config.sources if source.id != "notes"])
    document = await _upload(database, _pages(1))
    await _pipeline(database, bank, without).run_once()
    assert await _status(database, document) == "received"
    assert bank.calls == []
    await _pipeline(database, bank, config).run_once()
    assert await _status(database, document) == "published"
    pipeline = _pipeline(database, bank, without)
    path = f"/admin/intake/documents/{document}/remove"
    async with database.transaction() as tx:
        progress = await tx.fetchone("SELECT * FROM intake_progress")
        await tx.execute("DELETE FROM intake_progress")
    assert progress is not None
    # The router does not know the bank of the document, so it cannot remove it there.
    with pytest.raises(HttpError) as refused:
        await _admin(pipeline, "POST", path, {})
    assert (refused.value.status, refused.value.code) == (409, "intake_source_removed")
    assert await _status(database, document) == "published"
    # The record of the publication names the bank, also without the source.
    async with database.transaction() as tx:
        await tx.execute(
            "INSERT INTO intake_progress(document_id, bank, total) VALUES(?,?,?)",
            (document, progress["bank"], progress["total"]),
        )
    await _admin(pipeline, "POST", path, {})
    await pipeline.remove_once()
    assert len(bank.deletes) == 1
    assert await pipeline.document(document) is None


async def test_a_failed_bank_setting_keeps_the_document_for_the_next_pass(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    bank = Bank()

    async def refuse(*_: Any, **__: Any) -> Any:
        raise RuntimeError("no config API")

    pipeline = _pipeline(database, bank, _config(extraction="verbatim"))
    document = await _upload(database, _pages(1))
    real = bank.openclaw_request
    bank.openclaw_request = refuse  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await pipeline.run_once()
    assert await _status(database, document) == "approved"
    assert bank.retains == []
    bank.openclaw_request = real  # type: ignore[method-assign]
    await pipeline.run_once()
    assert await _status(database, document) == "published"
    assert bank.calls[0][2]["updates"]["retain_extraction_mode"] == "verbatim"


async def test_the_progress_of_a_published_document_comes_from_hindsight(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    bank = Bank()
    pipeline = _pipeline(database, bank)
    waiting = await _upload(database, _pages(1, "w"), "Waiting")
    await pipeline.run_once()
    document = await _upload(database, _pages(4))
    assert await _retain(pipeline, document) is None
    await pipeline.run_once()
    # Published: Hindsight accepted each batch. It has not completed them yet.
    assert await _retain(pipeline, document) == {
        "total": 4,
        "sent": 4,
        "completed": 0,
        "failed": 0,
        "done": False,
        "retained_at": None,
    }
    for number, state in ((2, "completed"), (3, "pending"), (4, "failed"), (5, "pending")):
        bank.operations[f"op-{number}"] = state
    await pipeline.track_once(NOW)
    progress = await _retain(pipeline, document)
    assert (progress["completed"], progress["failed"], progress["done"]) == (2, 1, False)
    # A second pass inside the interval reads nothing from Hindsight.
    reads = len(bank.status_reads)
    await pipeline.track_once(NOW + timedelta(seconds=1))
    assert len(bank.status_reads) == reads
    bank.operations["op-3"] = "completed"
    bank.operations["op-5"] = "not_found"
    later = NOW + TRACK_INTERVAL + timedelta(seconds=1)
    await pipeline.track_once(later)
    done = await _retain(pipeline, document)
    assert (done["completed"], done["failed"], done["done"]) == (4, 1, True)
    assert done["retained_at"] is not None
    retained = [
        (actor, details)
        for kind, actor, details in await _events(database)
        if kind == "intake_retained"
    ]
    assert retained[0][1]["document_id"] == waiting
    assert retained[-1] == (
        "librarian",
        {"document_id": document, "bank": "notes-bank", "operations": 4, "failed": 1},
    )
    # A complete document needs no more reads, and it gets one event.
    reads = len(bank.status_reads)
    await pipeline.track_once(later + TRACK_INTERVAL + timedelta(seconds=1))
    assert len(bank.status_reads) == reads
    assert len(retained) == 2
    listed = _json(await _admin(pipeline, "GET", "/admin/intake/documents"))["items"]
    assert {item["document_id"]: item["retain"]["done"] for item in listed} == {
        waiting: True,
        document: True,
    }
    # A removal removes the progress with the document.
    await _admin(pipeline, "POST", f"/admin/intake/documents/{document}/remove", {})
    await pipeline.remove_once()
    async with database.transaction() as tx:
        rows = await tx.fetchall("SELECT document_id FROM intake_progress")
        operations = await tx.fetchall(
            "SELECT DISTINCT document_id FROM intake_progress_operations"
        )
    assert [row["document_id"] for row in rows] == [waiting]
    assert [row["document_id"] for row in operations] == [waiting]


async def test_a_publication_that_runs_shows_the_batches_that_hindsight_accepted(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    bank = Bank()
    bank.retain_error = RuntimeError("Hindsight is down")
    bank.fail_after = 2
    pipeline = _pipeline(database, bank)
    document = await _upload(database, _pages(4))
    seen: list[Any] = []
    real = bank.retain

    async def watch(target: str, body: dict[str, Any]) -> dict[str, Any]:
        seen.append(await _retain(pipeline, document))
        return await real(target, body)

    bank.retain = watch  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await pipeline.run_once()
    # The document was in `publishing`: the view counts the accepted batches.
    assert [(view["total"], view["sent"]) for view in seen] == [(4, 0), (4, 1), (4, 2)]
    assert await _status(database, document) == "approved"
    assert await _retain(pipeline, document) is None
    # A progress pass does not mark a document that is not published.
    await pipeline.track_once(NOW)
    bank.retain_error = None
    await pipeline.run_once()
    # The next attempt starts its count again.
    final = await _retain(pipeline, document)
    assert (final["total"], final["sent"], final["done"]) == (4, 4, False)


async def test_a_progress_pass_reads_a_bounded_number_of_operations(
    database: SqliteDatabase,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(intake_pipeline, "TRACK_OPERATIONS", 2)
    bank = Bank()
    pipeline = _pipeline(database, bank)
    document = await _upload(database, _pages(5))
    await pipeline.run_once()
    bank.status_reads.clear()
    await pipeline.track_once(NOW)
    assert len(bank.status_reads) == 2
    assert (await _retain(pipeline, document))["completed"] == 2


async def test_the_retain_limit_bounds_the_operations_that_hindsight_works_on(
    database: SqliteDatabase,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(intake_retain, "PACE_SECONDS", 0)
    bank = Bank()
    # Each operation is complete at its third status read.
    bank.finish_after = 2
    pipeline = _pipeline(database, bank, retain_concurrency=2)
    first = await _upload(database, _pages(6))
    second = await _upload(database, _pages(3, "b"), "More notes")
    await pipeline.run_once()
    assert await _status(database, first) == await _status(database, second) == "published"
    assert len(bank.retains) == 9
    # The limit also holds between two documents.
    assert bank.most_running == 2
    # Without a limit the router sends each batch at once.
    free = Bank()
    free.finish_after = 2
    await _upload(database, _pages(6, "c"), "Free notes")
    await _pipeline(database, free).run_once()
    assert free.most_running == 6
    assert free.status_reads == []


async def test_the_limit_counts_the_operations_of_before_a_restart(
    database: SqliteDatabase,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(intake_retain, "PACE_SECONDS", 0)
    bank = Bank()
    # Hindsight still works on the two batches of the first document.
    bank.finish_after = 4
    await _upload(database, _pages(2))
    await _pipeline(database, bank).run_once()
    assert len(bank.retains) == 2
    assert bank.status_reads == []
    # A new process: its list in memory is empty, and the registry has the two operations.
    restarted = _pipeline(database, bank, retain_concurrency=2)
    await _upload(database, _pages(2, "b"), "More notes")
    await restarted.run_once()
    assert len(bank.retains) == 4
    assert bank.most_running == 2
    assert restarted._restored is True


async def test_a_failed_status_read_of_one_document_does_not_stop_the_pass(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    bank = Bank()
    pipeline = _pipeline(database, bank)
    broken = await _upload(database, _pages(2))
    await pipeline.run_once()
    healthy = await _upload(database, _pages(1, "b"), "More notes")
    await pipeline.run_once()
    real = bank.openclaw_request

    async def flaky(operation: str, method: str, path: str, **options: Any) -> dict[str, Any]:
        if path.endswith("/op-2"):
            raise RuntimeError("Hindsight gave an error")
        return await real(operation, method, path, **options)

    bank.openclaw_request = flaky  # type: ignore[method-assign]
    await pipeline.track_once(NOW)
    # The first operation of the broken document has its state, and the pass continued.
    assert (await _retain(pipeline, broken))["completed"] == 1
    assert (await _retain(pipeline, healthy))["done"] is True
    # The broken document waits for its interval like each other document.
    reads = len(bank.status_reads)
    await pipeline.track_once(NOW + timedelta(seconds=1))
    assert len(bank.status_reads) == reads
    bank.openclaw_request = real  # type: ignore[method-assign]
    await pipeline.track_once(NOW + TRACK_INTERVAL + timedelta(seconds=1))
    assert (await _retain(pipeline, broken))["done"] is True


async def test_a_document_without_a_check_goes_before_the_checked_documents(
    database: SqliteDatabase,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(intake_pipeline, "TRACK_DOCUMENTS", 1)
    bank = Bank()
    pipeline = _pipeline(database, bank)
    old = await _upload(database, _pages(1))
    await pipeline.run_once()
    # Hindsight still works on the first document, so each pass reads it again.
    bank.operations["op-1"] = "pending"
    await pipeline.track_once(NOW)
    new = await _upload(database, _pages(1, "b"), "More notes")
    await pipeline.run_once()
    # One document for each pass: the new document, and not the checked one.
    await pipeline.track_once(NOW + TRACK_INTERVAL + timedelta(seconds=1))
    assert (await _retain(pipeline, new))["done"] is True
    assert (await _retain(pipeline, old))["done"] is False
    statements: list[str] = []
    real = database.transaction

    def spy() -> Any:
        context = real()

        class Spy:
            async def __aenter__(self) -> Any:
                tx = await context.__aenter__()
                fetch = tx.fetchall

                async def fetchall(sql: str, *args: Any) -> Any:
                    statements.append(sql)
                    return await fetch(sql, *args)

                tx.fetchall = fetchall
                return tx

            async def __aexit__(self, *args: Any) -> Any:
                return await context.__aexit__(*args)

        return Spy()

    monkeypatch.setattr(database, "transaction", spy)
    await pipeline.track_once(NOW)
    # The order does not rely on where the database sorts NULL.
    assert "CASE WHEN p.checked_at IS NULL THEN 0 ELSE 1 END" in statements[0]


async def test_the_progress_task_runs_beside_the_publication_task(
    database: SqliteDatabase,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(intake_pipeline, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(intake_pipeline, "TRACK_INTERVAL", timedelta(0))
    bank = Bank()
    pipeline = _pipeline(database, bank)
    document = await _upload(database, _pages(2))
    pipeline.start()
    try:

        async def retained() -> None:
            while not (await _retain(pipeline, document) or {}).get("done"):
                await asyncio.sleep(0.01)

        await asyncio.wait_for(retained(), 10)
    finally:
        await pipeline.aclose()
    assert pipeline._task is None
    assert pipeline._tracker is None
    # A failed pass does not stop the task.
    failing = _pipeline(database, bank)

    async def broken(*_: Any) -> None:
        raise RuntimeError("no database")

    failing.track_once = broken  # type: ignore[method-assign]
    failing.start()
    await asyncio.sleep(0.05)
    assert failing._tracker is not None
    assert not failing._tracker.done()
    await failing.aclose()
