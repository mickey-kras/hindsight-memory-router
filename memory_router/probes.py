from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from fastapi.responses import Response

from .hindsight import HindsightGatewayError
from .logging import log_event
from .request_outcomes import RejectionResponse

logger = logging.getLogger(__name__)

_READINESS_FAILURE_LOG_INTERVAL_SECONDS = 60.0


class ReadinessLogState:
    def __init__(
        self,
        failure_event: str = "hindsight_readiness_failed",
        recovery_event: str = "hindsight_readiness_recovered",
        operation: str = "health",
    ) -> None:
        self.failure_event = failure_event
        self.recovery_event = recovery_event
        self.operation = operation
        self.healthy: bool | None = None
        self.last_failure_log: dict[str, float] = {}
        self.candidate: bool | None = None
        self.consecutive = 0

    def _stable_candidate(self, next_healthy: bool) -> bool:
        if self.candidate == next_healthy:
            self.consecutive += 1
        else:
            self.candidate = next_healthy
            self.consecutive = 1
        return self.consecutive >= 2

    def _upstream_method(self) -> str | None:
        return "GET" if self.operation == "health" else None

    def _record_recovery(self, duration_ms: float) -> None:
        if self.healthy is False:
            log_event(
                logger,
                "info",
                self.recovery_event,
                operation=self.operation,
                upstream_method=self._upstream_method(),
                outcome="healthy",
                operation_duration_ms=duration_ms,
                route_class="readiness",
            )
        self.healthy = True

    def _error_kind(self, error: Exception) -> str:
        if isinstance(error, HindsightGatewayError):
            return error.kind
        if isinstance(error, TimeoutError):
            return "timeout"
        if self.operation == "storage_health":
            return "storage"
        return "unexpected"

    def _record_failure(self, error: Exception, duration_ms: float) -> None:
        now = time.monotonic()
        error_kind = self._error_kind(error)
        last_failure_log = self.last_failure_log.get(error_kind)
        if (
            self.healthy is not False
            or last_failure_log is None
            or now - last_failure_log >= _READINESS_FAILURE_LOG_INTERVAL_SECONDS
        ):
            fields: dict[str, Any] = {
                "operation": self.operation,
                "upstream_method": self._upstream_method(),
                "error_kind": error_kind,
                "outcome": "unhealthy",
                "operation_duration_ms": duration_ms,
                "route_class": "readiness",
            }
            if isinstance(error, HindsightGatewayError):
                fields["upstream_status"] = error.upstream_status
            log_event(logger, "warning", self.failure_event, error=error, **fields)
            self.last_failure_log[error_kind] = now
        self.healthy = False

    def record(self, error: Exception | None, duration_ms: float) -> None:
        if not self._stable_candidate(error is None):
            return
        if error is None:
            self._record_recovery(duration_ms)
            return
        self._record_failure(error, duration_ms)


readiness_log_state = ReadinessLogState()
storage_readiness_log_state = ReadinessLogState(
    "storage_readiness_failed", "storage_readiness_recovered", "storage_health"
)
READINESS_CACHE_SECONDS = 1.0
CACHE_MAX_STALENESS_SECONDS = 5.0


@dataclass(frozen=True, slots=True)
class CachedProbe:
    created_at: float
    status_code: int
    body: bytes
    error_code: str | None = None


class ProbeCache:
    def __init__(self, fallback: dict[str, Any], *, fallback_error_code: str) -> None:
        self.cache: CachedProbe | None = None
        self.lock: asyncio.Lock | None = None
        self.fallback = fallback
        self.fallback_error_code = fallback_error_code

    async def get(self, refresh: Callable[[], Awaitable[Response]]) -> Response:
        now = time.monotonic()
        if self.cache is not None and now - self.cache.created_at < READINESS_CACHE_SECONDS:
            return cached_probe_response(self.cache)
        if self.lock is None:
            self.lock = asyncio.Lock()
        if self.lock.locked():
            if (
                self.cache is not None
                and now - self.cache.created_at <= CACHE_MAX_STALENESS_SECONDS
            ):
                return cached_probe_response(self.cache)
            return RejectionResponse(
                self.fallback, status_code=503, error_code=self.fallback_error_code
            )
        async with self.lock:
            now = time.monotonic()
            if self.cache is not None and now - self.cache.created_at < READINESS_CACHE_SECONDS:
                return cached_probe_response(self.cache)
            response = await refresh()
            self.cache = CachedProbe(
                time.monotonic(),
                response.status_code,
                bytes(response.body),
                response.error_code if isinstance(response, RejectionResponse) else None,
            )
            return response


readiness = ProbeCache(fallback={"status": "unhealthy"}, fallback_error_code="service_unavailable")
version = ProbeCache(
    fallback={
        "error": "hindsight_unavailable",
        "message": "Upstream memory service is unavailable",
    },
    fallback_error_code="hindsight_unavailable",
)


def cached_probe_response(cached: CachedProbe) -> Response:
    if cached.error_code is not None:
        return RejectionResponse(
            cached.body, status_code=cached.status_code, error_code=cached.error_code
        )
    return Response(
        content=cached.body, status_code=cached.status_code, media_type="application/json"
    )


@dataclass(frozen=True, slots=True)
class ProbeResult[T]:
    value: T | None
    error: Exception | None
    duration_ms: float

    @property
    def healthy(self) -> bool:
        return self.error is None


async def timed_probe[T](
    operation: Callable[[], Awaitable[T]], state: ReadinessLogState
) -> ProbeResult[T]:
    started = time.monotonic()
    value: T | None = None
    error: Exception | None = None
    try:
        value = await operation()
    except Exception as exc:
        error = exc
    duration_ms = round((time.monotonic() - started) * 1000, 3)
    state.record(error, duration_ms)
    return ProbeResult(value, error, duration_ms)
