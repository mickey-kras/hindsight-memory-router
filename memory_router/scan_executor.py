from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import multiprocessing
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Sequence
from contextlib import suppress
from contextvars import ContextVar
from dataclasses import asdict
from functools import partial
from threading import BoundedSemaphore, Lock
from typing import Any, Literal, cast

from pebble import ProcessExpired, ProcessPool

from . import metrics, security_exceptions
from .errors import HttpError
from .facade_routes import (
    EXTENDED_RESPONSE_PROFILES,
    MAX_FACADE_RESPONSE_BYTES,
    FacadeResponseProfile,
)
from .hindsight import _HindsightRecallResult
from .logging import log_event
from .masking import MAX_MASK_SECONDS, MaskedBody, mask_retain_payload
from .observability import current_request_id
from .recall_structure import response_scan_view, result_scan_view
from .reference_scan import scan_reference_payload
from .security import (
    MAX_CORE_SCAN_SECONDS,
    MAX_FACADE_SCAN_SECONDS,
    MAX_QUERY_SCAN_SECONDS,
    SafetyResult,
    scan_facade_payload,
    scan_query_values,
    scan_recall_body,
    scan_recall_response,
    scan_recall_result,
    scan_retain_body,
)
from .security_exceptions import ScanException
from .security_provenance import ReviewedSpan

logger = logging.getLogger(__name__)
# One setting bounds both the worker processes and the admitted scans of this router process.
DEFAULT_SCAN_CONCURRENCY = 4
MAX_SCAN_CONCURRENCY = 16
FACADE_SCAN_TASK_SECONDS = MAX_FACADE_SCAN_SECONDS + 1.0
FACADE_SCAN_WAIT_SECONDS = FACADE_SCAN_TASK_SECONDS + 1.0
WAIT_FOR_SCAN_CAPACITY: ContextVar[bool] = ContextVar("wait_for_scan_capacity", default=False)
_SCAN_QUEUE_TIMEOUT = 2.0
_SCAN_QUEUE_MAX = 32
# A large response is scanned in segments on the free workers. One worker stays free
# for other requests. A segment is worth its fixed cost only above this size.
SEGMENT_SCAN_BYTES = 8 * 1024
MAX_SCAN_SEGMENTS = 8
# Digests of responses that had no finding. The same bytes, options and exceptions
# give the same result, so a repeated read does not scan again.
MAX_CLEAN_RESPONSES = 2048
_CLEAN_RESPONSES: OrderedDict[bytes, frozenset[str]] = OrderedDict()
_CLEAN_RESPONSES_LOCK = Lock()


class _ScannerShutdown(RuntimeError):
    pass


_SCANNER_SHUT_DOWN = "safety scanner shut down"
CORE_SCAN_TASK_SECONDS = MAX_CORE_SCAN_SECONDS + 1.0
QUERY_SCAN_TASK_SECONDS = MAX_CORE_SCAN_SECONDS + MAX_QUERY_SCAN_SECONDS + 1.0
ScanKind = Literal["request", "response", "recall", "retain_response", "reference", "mask"]


def _new_scan_executor() -> ProcessPool:
    return ProcessPool(
        max_workers=_SCAN_CONCURRENCY,
        context=cast(Any, multiprocessing.get_context("spawn")),
    )


_SCAN_EXECUTOR: ProcessPool | None = None
_SCAN_EXECUTOR_LOCK = Lock()
_SCAN_CONCURRENCY = DEFAULT_SCAN_CONCURRENCY
# Off by default: the extended profiles scan a response as an undeclared one.
_EXTENDED_RESPONSE_SHAPES = False
_SCAN_CAPACITY = BoundedSemaphore(value=_SCAN_CONCURRENCY)
_SCAN_GENERATION = 0
_SCAN_SHUTDOWN = False
_SCAN_FUTURES: set[Any] = set()
_SCAN_WAITERS: dict[asyncio.Event, asyncio.AbstractEventLoop] = {}


def scan_unavailable(
    message: str,
    *,
    error_kind: str,
    writer_id: str | None = None,
    kind: ScanKind = "response",
    error: Exception | None = None,
) -> HttpError:
    operation = "facade_scan" if kind == "response" else f"{kind}_scan"
    log_event(
        logger,
        "warning",
        f"{operation}_failed",
        request_id=current_request_id(),
        operation=operation,
        error_kind=error_kind,
        error=error,
        outcome="failed",
        route_class={"response": "openclaw", "retain_response": "memory"}.get(kind),
        writer_id=writer_id,
    )
    return HttpError(
        503,
        f"{operation}_unavailable",
        message,
        headers={"Retry-After": "1"},
    )


def _scan_generation() -> int:
    with _SCAN_EXECUTOR_LOCK:
        return _SCAN_GENERATION


def _scan_stopped(generation: int) -> bool:
    with _SCAN_EXECUTOR_LOCK:
        return _SCAN_SHUTDOWN or generation != _SCAN_GENERATION


def _get_scan_executor(expected_generation: int | None = None) -> ProcessPool:
    global _SCAN_EXECUTOR
    stale = None
    with _SCAN_EXECUTOR_LOCK:
        if _SCAN_SHUTDOWN:
            raise _ScannerShutdown(_SCANNER_SHUT_DOWN)
        if expected_generation is not None and expected_generation != _SCAN_GENERATION:
            raise _ScannerShutdown(_SCANNER_SHUT_DOWN)
        if _SCAN_EXECUTOR is None or not _SCAN_EXECUTOR.active:
            stale = _SCAN_EXECUTOR
            _SCAN_EXECUTOR = _new_scan_executor()
        executor = _SCAN_EXECUTOR
    if stale is not None:
        with suppress(Exception):
            stale.stop()  # type: ignore[no-untyped-call]
        with suppress(Exception):
            stale.join(timeout=5)
    return executor


async def _get_scan_executor_async(expected_generation: int) -> ProcessPool:
    return await asyncio.to_thread(_get_scan_executor, expected_generation)


def set_extended_response_shapes(enabled: bool) -> None:
    global _EXTENDED_RESPONSE_SHAPES
    _EXTENDED_RESPONSE_SHAPES = enabled


def start_scan_executor(concurrency: int = DEFAULT_SCAN_CONCURRENCY) -> None:
    global _SCAN_CAPACITY, _SCAN_CONCURRENCY, _SCAN_SHUTDOWN
    with _SCAN_EXECUTOR_LOCK:
        resizing = concurrency != _SCAN_CONCURRENCY and not _SCAN_SHUTDOWN
    if resizing:
        # A running pool keeps its worker count, so replace it together with its admission capacity.
        shutdown_scan_executor()
    with _SCAN_EXECUTOR_LOCK:
        restarting = _SCAN_SHUTDOWN
        _SCAN_SHUTDOWN = False
        _SCAN_CONCURRENCY = concurrency
        if restarting:
            _SCAN_CAPACITY = BoundedSemaphore(value=concurrency)
            _SCAN_FUTURES.clear()
    executor = _get_scan_executor()
    if not executor.active:
        raise RuntimeError("safety scanner failed to start")


def _acquire_scan_capacity(
    expected_generation: int | None = None,
) -> tuple[int, BoundedSemaphore] | None:
    with _SCAN_EXECUTOR_LOCK:
        if _SCAN_SHUTDOWN or (
            expected_generation is not None and expected_generation != _SCAN_GENERATION
        ):
            raise _ScannerShutdown(_SCANNER_SHUT_DOWN)
        capacity = _SCAN_CAPACITY
        if not capacity.acquire(blocking=False):
            return None
        return _SCAN_GENERATION, capacity


async def _wait_for_scan_capacity(generation: int) -> tuple[int, BoundedSemaphore] | None:
    loop = asyncio.get_running_loop()
    signal = asyncio.Event()
    with _SCAN_EXECUTOR_LOCK:
        if _SCAN_SHUTDOWN or generation != _SCAN_GENERATION:
            raise _ScannerShutdown(_SCANNER_SHUT_DOWN)
        if len(_SCAN_WAITERS) >= _SCAN_QUEUE_MAX:
            return None
        _SCAN_WAITERS[signal] = loop
    try:
        async with asyncio.timeout(_SCAN_QUEUE_TIMEOUT):
            while (admission := _acquire_scan_capacity(generation)) is None:
                await signal.wait()
                signal.clear()
            return admission
    except TimeoutError:
        if _scan_stopped(generation):
            raise _ScannerShutdown(_SCANNER_SHUT_DOWN) from None
        return None
    finally:
        with _SCAN_EXECUTOR_LOCK:
            _SCAN_WAITERS.pop(signal, None)


def _wake_scan_waiters() -> None:
    # Called under the executor lock, potentially from a Pebble worker callback.
    for signal, loop in _SCAN_WAITERS.items():
        with suppress(RuntimeError):
            loop.call_soon_threadsafe(signal.set)


def _release_scan_capacity(generation: int, capacity: BoundedSemaphore) -> None:
    with _SCAN_EXECUTOR_LOCK:
        capacity.release()
        if generation == _SCAN_GENERATION:
            _wake_scan_waiters()


def shutdown_scan_executor() -> None:
    global _SCAN_EXECUTOR, _SCAN_GENERATION, _SCAN_SHUTDOWN
    with _SCAN_EXECUTOR_LOCK:
        _SCAN_SHUTDOWN = True
        _SCAN_GENERATION += 1
        executor = _SCAN_EXECUTOR
        _SCAN_EXECUTOR = None
        futures = tuple(_SCAN_FUTURES)
        _wake_scan_waiters()
        _SCAN_WAITERS.clear()
    for future in futures:
        with suppress(Exception):
            future.cancel()
    if executor is not None:
        with suppress(Exception):
            executor.stop()  # type: ignore[no-untyped-call]
        with suppress(Exception):
            executor.join(timeout=5)


async def shutdown_scan_executor_async() -> None:
    await asyncio.to_thread(shutdown_scan_executor)


def _scanner_shutdown(writer_id: str | None, kind: ScanKind) -> HttpError:
    return scan_unavailable(
        f"{kind} safety scanner is shut down", error_kind="shutdown", writer_id=writer_id, kind=kind
    )


def _abandon_scan(future: Any) -> None:
    # Pebble stops the worker that picks up a cancelled task, so a task still
    # queued for a starting worker runs instead; its task timeout still bounds it.
    if future.running():
        future.cancel()


_Admission = tuple[int, BoundedSemaphore]


async def _admit_scan(writer_id: str | None, kind: ScanKind) -> _Admission:
    try:
        if WAIT_FOR_SCAN_CAPACITY.get():
            generation = _scan_generation()
            admission = _acquire_scan_capacity(generation)
            if admission is None:
                admission = await _wait_for_scan_capacity(generation)
        else:
            admission = _acquire_scan_capacity()
    except _ScannerShutdown as exc:
        raise _scanner_shutdown(writer_id, kind) from exc
    if admission is None:
        raise scan_unavailable(
            f"{kind} safety scanner is busy", error_kind="capacity", writer_id=writer_id, kind=kind
        )
    return admission


def _admit_spare_scans(generation: int, wanted: int) -> list[_Admission]:
    """Take free scan slots for more segments, and leave one slot free."""

    taken: list[_Admission] = []
    with suppress(_ScannerShutdown):
        while len(taken) <= wanted and (admission := _acquire_scan_capacity(generation)):
            taken.append(admission)
    if taken:
        _release_scan_capacity(*taken.pop())
    return taken


def _encoded(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode(
        "utf-8"
    )


async def _scan_in_worker(
    value: Any,
    *,
    kind: ScanKind,
    writer_id: str | None,
    admission: _Admission | None = None,
    waited_seconds: float = 0.0,
    **options: Any,
) -> SafetyResult:
    """Scan in a worker slot, and count the wait for the slot and the run in it.

    `waited_seconds` is the wait of a caller that took the slot before this call.
    """

    started = time.monotonic()
    admitted = admission or await _admit_scan(writer_id, kind)
    waited = time.monotonic()
    try:
        return await _scan_admitted(
            value, kind=kind, writer_id=writer_id, admission=admitted, **options
        )
    finally:
        metrics.record_scan(kind, waited_seconds + waited - started, time.monotonic() - waited)


async def _scan_admitted(  # NOSONAR
    value: Any,
    *,
    kind: ScanKind,
    task_seconds: float,
    wait_seconds: float,
    writer_id: str | None,
    separate_page_ids: bool = False,
    include_numbers: bool = False,
    profile: FacadeResponseProfile | None = None,
    max_response_bytes: int = MAX_FACADE_RESPONSE_BYTES,
    exceptions: Sequence[ScanException] = (),
    encoded: bytes | None = None,
    segment: tuple[int, int] | None = None,
    admission: _Admission,
) -> SafetyResult:
    generation, capacity = admission
    try:
        payload = _encoded(value) if encoded is None else encoded
        if kind in {"response", "retain_response"} and len(payload) > max_response_bytes:
            raise scan_unavailable(
                "response exceeded safety scan limits",
                error_kind="response-too-large",
                writer_id=writer_id,
                kind=kind,
            )
        executor = await _get_scan_executor_async(generation)
        scanner: Callable[..., Any] = {
            "response": scan_facade_payload,
            "retain_response": scan_facade_payload,
            "request": _scan_request_payload,
            "recall": _scan_recalled_payload,
            "reference": scan_reference_payload,
            "mask": mask_retain_payload,
        }[kind]
        if kind in {"response", "retain_response"} and (
            separate_page_ids
            or include_numbers
            or profile is not None
            or exceptions
            or segment is not None
        ):
            scanner = partial(
                _scan_response_payload,
                exceptions=[asdict(exception) for exception in exceptions],
                separate_page_ids=separate_page_ids,
                include_numbers=include_numbers,
                profile=profile,
                segment=segment,
            )
        future = executor.schedule(
            scanner,
            args=[payload],
            timeout=task_seconds,
        )
        with _SCAN_EXECUTOR_LOCK:
            if _SCAN_SHUTDOWN or generation != _SCAN_GENERATION:
                future.cancel()  # type: ignore[no-untyped-call]
                raise _ScannerShutdown(_SCANNER_SHUT_DOWN)
            _SCAN_FUTURES.add(future)
    except (HttpError, asyncio.CancelledError):
        _release_scan_capacity(generation, capacity)
        raise
    except _ScannerShutdown as exc:
        _release_scan_capacity(generation, capacity)
        raise _scanner_shutdown(writer_id, kind) from exc
    except Exception as exc:
        _release_scan_capacity(generation, capacity)
        raise scan_unavailable(
            f"{kind} safety scanner failed",
            error_kind="unexpected",
            error=exc,
            writer_id=writer_id,
            kind=kind,
        ) from exc

    def release(done: Any) -> None:
        with _SCAN_EXECUTOR_LOCK:
            _SCAN_FUTURES.discard(done)
        _release_scan_capacity(generation, capacity)

    future.add_done_callback(release)
    try:
        # Shielded: only _abandon_scan decides whether the Pebble task is cancelled.
        result: SafetyResult = await asyncio.wait_for(
            asyncio.shield(asyncio.wrap_future(future)), timeout=wait_seconds
        )
        return result
    except TimeoutError as exc:
        _abandon_scan(future)
        if _scan_stopped(generation):
            raise _scanner_shutdown(writer_id, kind) from exc
        raise scan_unavailable(
            f"{kind} safety scan timed out", error_kind="timeout", writer_id=writer_id, kind=kind
        ) from exc
    except asyncio.CancelledError as exc:  # NOSONAR
        _abandon_scan(future)
        if _scan_stopped(generation):
            raise _scanner_shutdown(writer_id, kind) from exc
        raise
    except ProcessExpired as exc:
        raise scan_unavailable(
            f"{kind} safety scanner worker failed",
            error_kind="worker-crash",
            writer_id=writer_id,
            kind=kind,
        ) from exc
    except Exception as exc:
        if _scan_stopped(generation):
            raise _scanner_shutdown(writer_id, kind) from exc
        raise scan_unavailable(
            f"{kind} safety scanner failed",
            error_kind="unexpected",
            error=exc,
            writer_id=writer_id,
            kind=kind,
        ) from exc


def _scan_response_payload(
    payload: bytes,
    *,
    exceptions: list[dict[str, str]],
    separate_page_ids: bool,
    include_numbers: bool,
    profile: FacadeResponseProfile | None,
    segment: tuple[int, int] | None = None,
) -> SafetyResult:
    """Scan a facade response with the exceptions of its bank. A read counts no use."""
    with security_exceptions.applied(ScanException(**exception) for exception in exceptions):
        return scan_facade_payload(
            payload,
            separate_page_ids=separate_page_ids,
            include_numbers=include_numbers,
            profile=profile,
            segment=segment,
        )


def _scan_request_payload(payload: bytes) -> SafetyResult:
    request = json.loads(payload)
    exceptions = [ScanException(**exception) for exception in request.get("exceptions", ())]
    with security_exceptions.applied(exceptions) as used:
        result = (
            scan_recall_body(request["body"])
            if request["operation"] == "recall"
            else scan_retain_body(request["body"])
        )
    result.waived = set(used)
    if request["query"] is not None:
        result.extend(scan_query_values(request["query"]))
    return result


async def scan_request(
    body: dict[str, Any],
    *,
    operation: Literal["retain", "recall"],
    writer_id: str | None = None,
    query: list[tuple[str, str]] | None = None,
    exceptions: Sequence[ScanException] = (),
) -> SafetyResult:
    task_seconds = QUERY_SCAN_TASK_SECONDS if query else CORE_SCAN_TASK_SECONDS
    request: dict[str, Any] = {"body": body, "operation": operation, "query": query}
    if exceptions:
        request["exceptions"] = [asdict(exception) for exception in exceptions]
    return await _scan_in_worker(
        request,
        kind="request",
        task_seconds=task_seconds,
        wait_seconds=task_seconds + 1.0,
        writer_id=writer_id,
    )


async def mask_request(body: dict[str, Any], *, writer_id: str | None = None) -> MaskedBody:
    """Mask a retain body in a scan worker: a long body must not block other requests."""
    task_seconds = MAX_MASK_SECONDS + 1.0
    result: object = await _scan_in_worker(
        body,
        kind="mask",
        task_seconds=task_seconds,
        wait_seconds=task_seconds + 1.0,
        writer_id=writer_id,
    )
    return cast(MaskedBody, result)


def _response_digest(encoded: bytes, options: object) -> bytes:
    digest = hashlib.sha256(repr(options).encode("utf-8"))
    digest.update(b"\0")
    digest.update(encoded)
    return digest.digest()


def _clean_response(digest: bytes) -> SafetyResult | None:
    with _CLEAN_RESPONSES_LOCK:
        transformations = _CLEAN_RESPONSES.get(digest)
        if transformations is None:
            return None
        _CLEAN_RESPONSES.move_to_end(digest)
    return SafetyResult(transformations=set(transformations))


def _remember_clean_response(digest: bytes, result: SafetyResult) -> None:
    if result.findings or result.waived:
        return
    with _CLEAN_RESPONSES_LOCK:
        _CLEAN_RESPONSES[digest] = frozenset(result.transformations)
        while len(_CLEAN_RESPONSES) > MAX_CLEAN_RESPONSES:
            _CLEAN_RESPONSES.popitem(last=False)


def forget_clean_responses() -> None:
    with _CLEAN_RESPONSES_LOCK:
        _CLEAN_RESPONSES.clear()


async def scan_facade_response(
    value: Any,
    *,
    writer_id: str | None = None,
    separate_page_ids: bool = False,
    include_numbers: bool = False,
    native_retain: bool = False,
    profile: FacadeResponseProfile | None = None,
    max_response_bytes: int = MAX_FACADE_RESPONSE_BYTES,
    exceptions: Sequence[ScanException] = (),
) -> SafetyResult:
    kind: ScanKind = "retain_response" if native_retain else "response"
    if profile in EXTENDED_RESPONSE_PROFILES and not _EXTENDED_RESPONSE_SHAPES:
        profile = None

    async def scan(
        encoded: bytes | None = None,
        segment: tuple[int, int] | None = None,
        admission: _Admission | None = None,
        waited_seconds: float = 0.0,
    ) -> SafetyResult:
        return await _scan_in_worker(
            value,
            waited_seconds=waited_seconds,
            exceptions=exceptions,
            kind=kind,
            task_seconds=FACADE_SCAN_TASK_SECONDS,
            wait_seconds=FACADE_SCAN_WAIT_SECONDS,
            writer_id=writer_id,
            separate_page_ids=separate_page_ids,
            include_numbers=include_numbers,
            profile=profile,
            max_response_bytes=max_response_bytes,
            encoded=encoded,
            segment=segment,
            admission=admission,
        )

    try:
        encoded = _encoded(value)
    except Exception:  # noqa: BLE001 - the worker path reports the failure.
        return await scan()
    digest = _response_digest(
        encoded,
        (
            kind,
            separate_page_ids,
            include_numbers,
            profile,
            max_response_bytes,
            sorted(repr(asdict(exception)) for exception in exceptions),
        ),
    )
    if (clean := _clean_response(digest)) is not None:
        metrics.record_clean_response_hit()
        return clean
    wanted = min(MAX_SCAN_SEGMENTS, len(encoded) // SEGMENT_SCAN_BYTES)
    if separate_page_ids or wanted < 2 or len(encoded) > max_response_bytes:
        result = await scan(encoded)
    else:
        result = await _scan_segments(scan, encoded, wanted, writer_id, kind)
    _remember_clean_response(digest, result)
    return result


async def _scan_segments(
    scan: Callable[..., Awaitable[SafetyResult]],
    encoded: bytes,
    wanted: int,
    writer_id: str | None,
    kind: ScanKind,
) -> SafetyResult:
    """Scan one response in segments on the free workers, in the order of one scan."""

    started = time.monotonic()
    first = await _admit_scan(writer_id, kind)
    # The first segment reports the wait of the request for its first slot.
    waited = time.monotonic() - started
    # A segment owns its slot from its first step. A request cancelled before that
    # step still holds the slot here, and releases it.
    unclaimed = [[admission] for admission in (first, *_admit_spare_scans(first[0], wanted - 1))]
    count = len(unclaimed)

    async def segment(index: int, holder: list[_Admission]) -> SafetyResult:
        return await scan(
            encoded,
            (index, count) if count > 1 else None,
            holder.pop(),
            0.0 if index else waited,
        )

    try:
        parts = await asyncio.gather(
            *(segment(index, holder) for index, holder in enumerate(unclaimed)),
            return_exceptions=True,
        )
    finally:
        for holder in unclaimed:
            if holder:
                _release_scan_capacity(*holder.pop())
    merged = SafetyResult()
    for part in parts:
        if isinstance(part, BaseException):
            raise part
        merged.extend(part)
    return merged


def _scan_recalled_payload(payload: bytes) -> SafetyResult:
    value = json.loads(payload)
    if value.get("reviewed_result_positions") is not None:
        return scan_recall_response(
            value["result"],
            reviewed_result_positions=frozenset(value["reviewed_result_positions"]),
            reviewed_supplemental=[
                ReviewedSpan(*span) for span in value["reviewed_supplemental"] or []
            ],
        )
    return scan_recall_result(value["result"], reviewed_stable=value["reviewed_stable"])


def recall_response_scan_input(value: dict[str, object]) -> dict[str, object]:
    results = cast(list[dict[str, object]], value.get("results", []))
    return response_scan_view(
        {
            **value,
            "results": [
                result.scan_view() if isinstance(result, _HindsightRecallResult) else result
                for result in results
            ],
        },
        include_numbers=True,
    )


async def scan_recalled(
    value: dict[str, Any],
    *,
    writer_id: str | None = None,
    reviewed_stable: bool = False,
    reviewed_result_positions: frozenset[int] | None = None,
    reviewed_supplemental: list[ReviewedSpan] | None = None,
    structure: Literal["result", "supplemental"] | None = None,
) -> SafetyResult:
    # A structural view needs a declared shape. An undeclared value stays fully scanned.
    scan_value: dict[str, object] = value
    if reviewed_result_positions is not None:
        scan_value = recall_response_scan_input(value)
    elif structure == "result":
        scan_value = cast(dict[str, object], result_scan_view(value))
    elif structure == "supplemental":
        scan_value = response_scan_view(value)
    # The combined response has the time budget of the facade response scan.
    combined = reviewed_result_positions is not None
    task_seconds = FACADE_SCAN_TASK_SECONDS if combined else CORE_SCAN_TASK_SECONDS
    return await _scan_in_worker(
        {
            "result": scan_value,
            "reviewed_stable": reviewed_stable,
            "reviewed_supplemental": [list(span) for span in reviewed_supplemental]
            if reviewed_supplemental
            else None,
            "reviewed_result_positions": sorted(reviewed_result_positions)
            if reviewed_result_positions is not None
            else None,
        },
        kind="recall",
        task_seconds=task_seconds,
        wait_seconds=task_seconds + 1.0,
        writer_id=writer_id,
    )


async def scan_reference_fields(fields: list[str], *, writer_id: str | None = None) -> SafetyResult:
    """Scan intake text fields with the reference profile (#1026)."""
    return await _scan_in_worker(
        {"fields": fields},
        kind="reference",
        task_seconds=CORE_SCAN_TASK_SECONDS,
        wait_seconds=CORE_SCAN_TASK_SECONDS + 1.0,
        writer_id=writer_id,
    )
