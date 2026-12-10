from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from . import hardware_key_http, metrics, metrics_http, probes_http
from .admin import AdminActor, QuarantineAdminService
from .audit_sink import AuditSink, start_audit_sink
from .auth import (
    AuthFailureAuditor,
    admin_authorized,
    admin_token_recognized,
    admin_token_scope,
    router_authorized,
)
from .canonical import assert_json_depth, clean_json_body, reject_json_constant
from .config import (
    RouterSettings,
    assert_auth_environment,
    assert_no_private_key_environment,
    load_configured_principal_registry,
    load_registry,
    load_settings,
    secret_value,
    validate_settings,
    webauthn_settings,
)
from .connectors_admin import connectors_admin
from .db import Database, PostgresDatabase, create_backend, validate_storage
from .errors import HttpError, payload_too_large_error, rate_limit_error
from .hardware_key import HardwareKeyService, quarantine_recipients, start_hardware_key_mode
from .hindsight import HindsightGateway, HindsightGatewayError, hindsight_log_fields
from .human_auth import HumanAuth
from .human_auth_config import generation_for, load_human_config
from .human_auth_store import HumanAuthStore, refresh_policy
from .intake import Intake, configured_intake, intake_admin, intake_response
from .key_wrap import WrapProvider
from .lifecycle import cleanup_result, finish_before_cancelling, stop_task
from .limits import HindsightLimitConfig, HindsightLimits
from .logging import configure_logging, log_event
from .logging_contract import MaintenancePhase
from .maintenance import prune_events_before, sweep_expired
from .oauth_http import consent_response, start_oauth
from .oauth_server import CONSENT_PATH, OAuthServer
from .observability import current_request_id
from .paths import _decode_path_segment, _raw_pathname, _route_class
from .policy import RouterPolicy
from .principal_gate import (
    PrincipalAdminDeps,
    authenticate_principal,
    principal_admin_metadata_response,
    principal_token_present,
)
from .principals import PrincipalResolver, PrincipalSession, scope_limit_operation
from .quarantine_store import QuarantineLimits, QuarantineStore
from .rate_limit import (
    Bucket,
    ConcurrencyLeaseUnavailable,
    ConcurrencyLimiter,
    InMemoryConcurrencyLimiter,
    InMemoryRateLimiter,
    RateLimiter,
    rate_storage_unavailable,
)
from .repository import QuarantineRepository, parse_queue_filter, parse_queue_page
from .request_dispatch import EMPTY_BODY, AuthenticatedRequestDispatcher, DispatchDependencies
from .request_outcomes import RejectionResponse, RequestOutcomeMiddleware, request_outcome
from .review_repository import REVIEW_STALE_SECONDS, recover_interrupted
from .runtime_helpers import apply_network_labels, capacity_principals
from .runtime_helpers import build_wrap_provider as _build_wrap_provider
from .scan_executor import (
    WAIT_FOR_SCAN_CAPACITY,
    shutdown_scan_executor_async,
    start_scan_executor,
)
from .timestamps import iso_format, iso_now
from .warning_webhook import WarningWebhook, notify_warnings, warning_webhook

logger = logging.getLogger(__name__)
configure_logging()
_MAX_JSON_DEPTH = 64
_AUTH_AUDITOR_COMPONENT = "auth auditor"
_PRINCIPAL_RESOLVER_COMPONENT = "principal resolver"
_AUTHENTICATION_REQUIRED = {
    "error": "unauthorized",
    "message": "authentication required",
}


def _scope(method: str, path: str) -> str:
    if method == "GET":
        return "read"
    if method == "POST" and path == "/admin/quarantine/cleanup":
        return "cleanup"
    return "review"


def _require_runtime[T](value: T | None, component: str) -> T:
    if value is None:
        raise RuntimeError(f"memory-router runtime {component} is not initialized")
    return value


def _assert_json_depth(value: Any) -> None:
    try:
        assert_json_depth(value, max_depth=_MAX_JSON_DEPTH)
    except ValueError as exc:
        raise HttpError(400, "json_too_deep", "JSON nesting depth exceeds limit") from exc


class Runtime:
    def __init__(self, settings: RouterSettings | None = None) -> None:
        self.database: Database | None = None
        self.rate_limit_database: PostgresDatabase | None = None
        self.repository: QuarantineRepository | None = None
        self.hindsight: HindsightGateway | None = None
        self.wrap_provider: WrapProvider | None = None
        self.policy: RouterPolicy | None = None
        self.intake: Intake | None = None
        self.admin: QuarantineAdminService | None = None
        self.auditor: AuthFailureAuditor | None = None
        self.quarantine_limiter: RateLimiter = InMemoryRateLimiter()
        self.admin_limiter: RateLimiter = InMemoryRateLimiter()
        self.auth_limiter: RateLimiter = InMemoryRateLimiter()
        self.auth_prefilter = InMemoryRateLimiter()
        self.principal_limiter: RateLimiter = InMemoryRateLimiter()
        self.principal_concurrency_limiter: ConcurrencyLimiter = InMemoryConcurrencyLimiter()
        self.sweeper: asyncio.Task[None] | None = None
        self.warning_webhook: WarningWebhook | None = None
        self.settings: RouterSettings | None = None
        self.principal_resolver: PrincipalResolver | None = None
        self.human_auth: HumanAuth | None = None
        self.hardware_key: HardwareKeyService | None = None
        self.oauth: OAuthServer | None = None
        self.audit_sink: AuditSink | None = None
        self._lifecycle_lock = asyncio.Lock()
        if settings is None:
            self._apply_request_settings(RouterSettings.model_construct())
        else:
            self.configure(settings)
        self.review_stale_seconds = REVIEW_STALE_SECONDS

    def configure(self, settings: RouterSettings) -> None:
        self.settings = settings = validate_settings(settings)
        apply_network_labels(settings)
        self._apply_request_settings(settings)

    def _apply_request_settings(self, settings: RouterSettings) -> None:
        self.max_body_bytes = settings.memory_router_max_body_bytes
        self.scanner_concurrency = settings.memory_router_scanner_concurrency
        self.router_token = secret_value(settings.memory_router_token)
        self.allow_anonymous = settings.memory_router_allow_anonymous
        self.metrics_enabled = settings.memory_router_metrics_enabled
        registry = load_configured_principal_registry(settings)
        self.principal_resolver = PrincipalResolver(registry) if registry is not None else None
        self.admin_tokens = {
            "legacy": secret_value(settings.memory_router_admin_token),
            "read": secret_value(settings.memory_router_admin_read_token),
            "review": secret_value(settings.memory_router_admin_review_token),
            "cleanup": secret_value(settings.memory_router_admin_cleanup_token),
        }
        self.admin_read_max = settings.memory_router_admin_rate_limit_read_max
        self.admin_write_max = settings.memory_router_admin_rate_limit_write_max
        self.admin_window = settings.memory_router_admin_rate_limit_window_ms
        self.auth_failure_max = settings.memory_router_auth_failure_rate_limit_max
        self.auth_failure_window = settings.memory_router_auth_failure_rate_limit_window_ms

    async def start(self) -> None:
        async with self._lifecycle_lock:
            if self.database is not None:
                raise RuntimeError("memory-router runtime is already started")
            try:
                await self._start()
            except BaseException as error:
                if (cleanup_error := await cleanup_result(self._close())) is not None:
                    error.__cause__ = cleanup_error
                raise

    async def _start(self) -> None:
        settings = self.settings or load_settings()
        self.configure(settings)
        self.auth_prefilter = InMemoryRateLimiter()
        assert_no_private_key_environment()
        assert_auth_environment(settings)
        hindsight_timeout_ms = settings.hindsight_timeout_ms
        self.review_stale_seconds = max(
            REVIEW_STALE_SECONDS, (hindsight_timeout_ms + 999) // 1000 + 30
        )
        database_url = settings.quarantine_database_url
        backend = await create_backend(database_url)
        self.database = backend.database
        self.rate_limit_database = backend.rate_limit_database
        self.repository = QuarantineRepository(self.database)
        await validate_storage(self.database, database_url)
        self.audit_sink = start_audit_sink(settings, self.database)
        await recover_interrupted(self.repository, iso_now(), self.review_stale_seconds)
        self.hardware_key = await start_hardware_key_mode(
            self.database, webauthn_settings(settings), settings.public_edge_enabled
        )
        self.oauth = await start_oauth(
            self.database, settings, self.hardware_key, self.principal_resolver
        )
        self.quarantine_limiter = backend.rate_limiter
        self.admin_limiter = backend.create_limiter()
        self.auth_limiter = backend.create_limiter()
        self.principal_limiter = backend.create_limiter()
        self.principal_concurrency_limiter = (
            backend.concurrency_limiter or InMemoryConcurrencyLimiter()
        )
        if settings.memory_router_human_auth:
            resolver = _require_runtime(self.principal_resolver, _PRINCIPAL_RESOLVER_COMPONENT)
            human_config = load_human_config(settings.memory_router_human_auth, resolver.registry)
            human_store = HumanAuthStore(
                self.database,
                generation_for(human_config, resolver.registry),
                refresh_policy(human_config),
            )
            await human_store.initialize()
            self.human_auth = HumanAuth(
                human_config,
                human_store,
                resolver,
                self.principal_limiter,
                self.principal_concurrency_limiter,
            )
            resolver.human_authenticate = self.human_auth.authenticate
        self.wrap_provider = _build_wrap_provider(settings)
        hindsight = HindsightGateway(
            settings.hindsight_base_url,
            secret_value(settings.hindsight_api_key),
            hindsight_timeout_ms,
            settings.hindsight_max_response_bytes,
        )
        self.hindsight = hindsight
        hconfig = HindsightLimitConfig(
            retain_writer_max=settings.hindsight_retain_rate_limit_writer_max,
            retain_global_max=settings.hindsight_retain_rate_limit_global_max,
            recall_writer_max=settings.hindsight_recall_rate_limit_writer_max,
            recall_global_max=settings.hindsight_recall_rate_limit_global_max,
            rate_limit_window_ms=settings.hindsight_rate_limit_window_ms,
            max_retain_items=settings.hindsight_retain_max_items,
            max_retain_content_bytes=settings.hindsight_retain_max_content_bytes,
            max_recall_query_bytes=settings.hindsight_recall_max_query_bytes,
            max_recall_max_tokens=settings.hindsight_recall_max_tokens,
        )
        registry = load_registry(settings.memory_router_registry)
        principal_registry = self.principal_resolver.registry if self.principal_resolver else None
        retain_principals, read_principals = capacity_principals(principal_registry, registry)
        limits = QuarantineLimits(
            max_item_bytes=settings.quarantine_max_item_bytes,
            max_pending_items=settings.quarantine_max_pending_items,
            max_pending_items_per_writer=settings.quarantine_max_pending_items_per_writer,
            max_pending_items_per_bank=settings.quarantine_max_pending_items_per_bank,
            max_encrypted_bytes=settings.quarantine_max_encrypted_bytes,
            rate_limit_max=settings.quarantine_rate_limit_max,
            rate_limit_window_ms=settings.quarantine_rate_limit_window_ms,
            rate_limit_global_max=settings.quarantine_rate_limit_global_max,
            distinct_family_limit_max=settings.quarantine_distinct_family_limit_max,
            requarantine_ops_max=settings.quarantine_requarantine_ops_max,
            item_ttl_days=settings.quarantine_item_ttl_days,
            retain_principals=retain_principals,
            read_principals=read_principals,
        )
        store = QuarantineStore(
            settings.quarantine_public_key,
            self.repository,
            limits,
            self.quarantine_limiter,
            self.wrap_provider,
            *quarantine_recipients(self.hardware_key, settings.quarantine_pq_wrap),
        )
        hindsight_limits = HindsightLimits(hconfig, backend.create_limiter())
        self.intake = configured_intake(
            settings, principal_registry, registry, backend, hindsight, hconfig
        )
        if self.intake:
            self.intake.start()
        self.policy = RouterPolicy(registry, hindsight, hindsight_limits, store, self.repository)
        self.admin = QuarantineAdminService(
            self.repository,
            hindsight,
            registry,
            hindsight_limits,
            settings.quarantine_max_postpones,
            self.review_stale_seconds,
            self.principal_resolver,
            store.capacity,
            settings.quarantine_expiry_warning_days,
        )
        self.auditor = AuthFailureAuditor(store)
        interval = settings.quarantine_sweep_interval_seconds
        retention = settings.quarantine_event_retention_days
        export_path = settings.quarantine_event_export_path or None
        self.warning_webhook = warning_webhook(settings.quarantine_warning_webhook_url)
        if interval > 0:
            self.sweeper = asyncio.create_task(self._sweep_loop(interval, retention, export_path))

    async def stop(self) -> None:
        async with self._lifecycle_lock:
            await self._close()

    async def _close(self) -> None:
        resources = AsyncExitStack()
        if self.repository:
            resources.push_async_callback(self.repository.close)
        elif self.database:
            resources.push_async_callback(self.database.close)
        for item in (self.rate_limit_database, self.wrap_provider, self.hindsight, self.human_auth):
            if item:
                resources.push_async_callback(item.close)
        if self.sweeper:
            resources.push_async_callback(stop_task, self.sweeper)
        for service in (self.intake, self.audit_sink):
            if service:
                resources.push_async_callback(service.aclose)
        try:
            await finish_before_cancelling(resources.aclose())
        finally:
            self.sweeper = self.intake = self.hindsight = self.wrap_provider = None
            self.audit_sink = None
            self.rate_limit_database = self.database = self.repository = self.policy = None
            self.admin = self.auditor = self.human_auth = self.hardware_key = self.oauth = None

    async def _sweep_loop(
        self, interval: int, retention_days: int, export_path: str | None = None
    ) -> None:
        _require_runtime(self.repository, "repository")
        while True:
            await asyncio.sleep(interval)
            await self._sweep_once(retention_days, export_path)

    async def _sweep_once(self, retention_days: int, export_path: str | None) -> None:
        repository = _require_runtime(self.repository, "repository")
        at = iso_now()
        iteration_failed = False

        def report_failure(phase: MaintenancePhase, exc: Exception) -> None:
            nonlocal iteration_failed
            if not iteration_failed:
                metrics.record_sweeper_failure()
                iteration_failed = True
            log_event(
                logger,
                "error",
                "quarantine_sweeper_failed",
                operation="quarantine_maintenance",
                maintenance_phase=phase,
                error_kind="unexpected",
                error=exc,
                outcome="failed",
            )

        try:
            if self.human_auth is not None:
                await self.human_auth.store.prune()
        except Exception as exc:
            report_failure("session-prune", exc)

        phase: MaintenancePhase = "review-recovery"
        try:
            await recover_interrupted(repository, at, self.review_stale_seconds)
            # Expiry depends on recovery completing successfully in this iteration.
            phase = "expiry"
            await sweep_expired(repository, at)
        except Exception as exc:
            report_failure(phase, exc)

        if retention_days > 0:
            try:
                cutoff = iso_format(datetime.now(UTC) - timedelta(days=retention_days))
                await prune_events_before(repository, cutoff, at, export_path)
            except Exception as exc:
                report_failure("event-retention", exc)

        try:
            await notify_warnings(self.warning_webhook, self.admin, at)
        except Exception as exc:
            report_failure("warning-webhook", exc)


runtime = Runtime()


async def _cleanup_failed_start(*, runtime_started: bool, scanner_started: bool) -> None:
    if scanner_started:
        await _run_startup_cleanup(shutdown_scan_executor_async())
    if runtime_started:
        await _run_startup_cleanup(runtime.stop())


def _log_stop_failed(error: BaseException) -> None:
    log_event(
        logger,
        "error",
        "application_stop_failed",
        operation="shutdown",
        error_kind="unexpected",
        error=error,
        outcome="failed",
    )


async def _run_startup_cleanup(cleanup: Awaitable[None]) -> None:
    result = await cleanup_result(cleanup)
    if result is not None:
        _log_stop_failed(result)


async def _stop_runtime(*, reraise: bool) -> None:
    try:
        await runtime.stop()
    except BaseException as exc:
        _log_stop_failed(exc)
        if reraise:
            raise
    finally:
        await shutdown_scan_executor_async()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    runtime_started = False
    scanner_start_attempted = False
    try:
        await runtime.start()
        runtime_started = True
        scanner_start_attempted = True
        await finish_before_cancelling(
            asyncio.to_thread(start_scan_executor, runtime.scanner_concurrency)
        )
    except BaseException as exc:
        await _cleanup_failed_start(
            runtime_started=runtime_started,
            scanner_started=scanner_start_attempted,
        )
        log_event(
            logger,
            "error",
            "application_start_failed",
            operation="startup",
            error_kind="unexpected",
            error=exc,
            outcome="failed",
        )
        raise
    log_event(logger, "info", "application_started", operation="startup", outcome="healthy")
    try:
        yield
    except BaseException:
        await _stop_runtime(reraise=False)
        raise
    else:
        await _stop_runtime(reraise=True)


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(RequestOutcomeMiddleware, route_class=_route_class)


@app.exception_handler(HttpError)
async def http_error_handler(request: Request, exc: HttpError) -> JSONResponse:
    route_class = _route_class(request)
    if exc.status == 429:
        metrics.record_rate_limited(route_class)
    elif exc.status == 507:
        metrics.record_capacity_rejection(route_class)
    if isinstance(exc, HindsightGatewayError):
        log_event(
            logger,
            "warning",
            "hindsight_request_failed",
            **hindsight_log_fields(exc),
            error=exc,
            outcome="failed",
            route_class=route_class,
        )
    return RejectionResponse(
        exc.body(), status_code=exc.status, error_code=exc.code, headers=exc.headers
    )


@app.exception_handler(Exception)
async def unhandled_handler(request: Request, exc: Exception) -> JSONResponse:
    # Starlette handles unhandled exceptions outside application middleware.
    outcome = request_outcome(request.scope)
    if not outcome.response_started:
        outcome.error_code = "internal_error"
        log_event(
            logger,
            "error",
            "request_failed",
            error_kind="unexpected",
            error=exc,
            route_class=_route_class(request),
            **outcome.fields(request, 500),
        )
    return JSONResponse({"error": "internal error"}, status_code=500)


async def _json_body(
    request: Request, *, empty_as_none: bool = False, max_bytes: int | None = None
) -> Any:
    body_limit = (
        runtime.max_body_bytes if max_bytes is None else min(runtime.max_body_bytes, max_bytes)
    )
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > body_limit:
        raise payload_too_large_error()
    # The hardware-key admin gate reads the body before the admin handler does.
    cached: bytes | None = getattr(request.state, "memory_router_body", None)
    body = bytearray(cached or b"")
    if cached is None:
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > body_limit:
                raise payload_too_large_error()
        request.state.memory_router_body = bytes(body)
    elif len(body) > body_limit:
        raise payload_too_large_error()
    if not body:
        return EMPTY_BODY if empty_as_none else {}
    try:
        value = json.loads(bytes(body), parse_constant=reject_json_constant)
    except (ValueError, RecursionError) as exc:
        raise HttpError(400, "invalid_json", "invalid JSON body") from exc
    _assert_json_depth(value)
    return await clean_json_body(value, len(body))


async def _auth_failure_rate(route_group: str) -> None:
    try:
        await runtime.auth_prefilter.consume_many(
            [
                Bucket(
                    f"auth-failure:{route_group}",
                    runtime.auth_failure_max,
                    runtime.auth_failure_window,
                )
            ]
        )
        await runtime.auth_limiter.consume_many(
            [
                Bucket(
                    f"auth-failure:{route_group}",
                    runtime.auth_failure_max,
                    runtime.auth_failure_window,
                )
            ]
        )
    except HttpError as exc:
        if exc.status != 429:
            raise
        raise rate_limit_error(
            code="auth_rate_limited", message="too many authentication failures"
        ) from exc
    except Exception as exc:
        raise rate_storage_unavailable(logger, "auth", exc) from exc


async def _principal_rate(session: PrincipalSession, scope: str, route_class: str) -> None:
    operation = scope_limit_operation(scope)
    limit = session.limits[operation]
    try:
        await runtime.principal_limiter.consume_many(
            [
                Bucket(
                    f"principal:{session.principal_id}:{operation}",
                    limit.rate_limit_max,
                    limit.rate_limit_window_ms,
                )
            ]
        )
    except HttpError as exc:
        if exc.status != 429:
            raise
        retry_after = max(1, (limit.rate_limit_window_ms + 999) // 1000)
        log_event(
            logger,
            "warning",
            "principal_throttled",
            request_id=current_request_id(),
            operation="authorize",
            error_kind="rate-limit",
            http_status=429,
            outcome="degraded",
            route_class=route_class,
            principal=session.principal_id,
            scope=scope,
        )
        raise rate_limit_error(
            code="principal_rate_limited",
            message="too many requests for principal",
            headers={"retry-after": str(retry_after)},
        ) from exc
    except Exception as exc:
        log_event(
            logger,
            "error",
            "principal_rate_unavailable",
            request_id=current_request_id(),
            operation="consume-principal-rate",
            error_kind="storage",
            error=exc,
            http_status=503,
            outcome="degraded",
            route_class=route_class,
            principal=session.principal_id,
            scope=scope,
        )
        raise HttpError(
            503,
            "principal_rate_unavailable",
            "principal rate control is temporarily unavailable",
            headers={"retry-after": "1"},
        ) from exc


async def _with_principal_concurrency[T](
    request: Request,
    session: PrincipalSession,
    scope: str,
    operation: Callable[[], Awaitable[T]],
) -> T:
    operation_name = scope_limit_operation(scope)
    bucket = f"{session.principal_id}:{operation_name}"
    interactive_read = request.method == "GET"
    scan_admission = WAIT_FOR_SCAN_CAPACITY.set(interactive_read)
    try:
        return await runtime.principal_concurrency_limiter.run(
            bucket, session.limits[operation_name].concurrency_max, operation, wait=interactive_read
        )
    except HttpError as exc:
        if exc.code != "principal_concurrency_limited":
            raise
        log_event(
            logger,
            "warning",
            "principal_throttled",
            request_id=current_request_id(),
            operation="authorize",
            error_kind="rate-limit",
            http_status=429,
            outcome="degraded",
            route_class=_route_class(request),
            principal=session.principal_id,
            scope=scope,
        )
        raise rate_limit_error(
            code="principal_concurrency_limited",
            message="too many concurrent requests for principal",
            headers=exc.headers,
        ) from exc
    except ConcurrencyLeaseUnavailable as exc:
        log_event(
            logger,
            "error",
            "principal_concurrency_unavailable",
            request_id=current_request_id(),
            operation="manage-concurrency-lease",
            error_kind="storage",
            error=exc,
            http_status=503,
            outcome="degraded",
            route_class=_route_class(request),
            principal=session.principal_id,
            scope=scope,
        )
        raise HttpError(
            503,
            "principal_concurrency_unavailable",
            "principal concurrency control is temporarily unavailable",
            headers={"retry-after": "1"},
        ) from exc
    finally:
        WAIT_FOR_SCAN_CAPACITY.reset(scan_admission)


async def _router_auth(request: Request) -> bool:
    if router_authorized(
        request.headers.get("authorization"), runtime.router_token, runtime.allow_anonymous
    ):
        return True
    auditor = _require_runtime(runtime.auditor, _AUTH_AUDITOR_COMPONENT)
    route_class = _route_class(request)
    auditor.log_failure(route_class)
    await _auth_failure_rate("router")
    await auditor.persist("router", route_class)
    return False


async def _admin_auth(request: Request, scope: str) -> bool:
    authorization = request.headers.get("authorization")
    if admin_authorized(authorization, scope, runtime.admin_tokens):
        return True
    auditor = _require_runtime(runtime.auditor, _AUTH_AUDITOR_COMPONENT)
    route_class = _route_class(request)
    recognized = admin_token_recognized(authorization, runtime.admin_tokens)
    auditor.log_failure(route_class)
    await _auth_failure_rate("admin")
    if not recognized:
        await auditor.persist("admin", route_class)
    return False


async def _admin_rate(method: str) -> None:
    request_class = "read" if method in {"GET", "HEAD"} else "write"
    maximum = runtime.admin_read_max if request_class == "read" else runtime.admin_write_max
    try:
        await runtime.admin_limiter.consume_many(
            [Bucket(f"admin:{request_class}", maximum, runtime.admin_window)]
        )
    except HttpError as exc:
        if exc.status != 429:
            raise
        raise rate_limit_error(
            code="admin_rate_limited", message=f"too many admin {request_class} requests"
        ) from exc
    except Exception as exc:
        raise rate_storage_unavailable(logger, "admin", exc) from exc


def _probes_deps() -> probes_http.ProbesDeps:
    return probes_http.ProbesDeps(
        repository=runtime.repository,
        hindsight=runtime.hindsight,
        router_token=runtime.router_token,
        allow_anonymous=runtime.allow_anonymous,
        resolver=runtime.principal_resolver,
        auditor=runtime.auditor,
        auth_failure_rate=_auth_failure_rate,
    )


@app.get("/health/live")
async def health_live() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/health")
@app.get("/health/ready")
async def health_ready(request: Request) -> Response:
    return await probes_http.readiness_probe_response(request, _probes_deps())


@app.get("/ready")
async def ready(request: Request) -> Response:
    return await probes_http.readiness_probe_response(request, _probes_deps())


async def _admin_queue_response(
    request: Request, admin: QuarantineAdminService, scoped_banks: tuple[str, ...] | None = None
) -> Response:
    limit, offset = parse_queue_page(request.query_params)
    filter_ = parse_queue_filter(request.query_params)
    if scoped_banks is not None:
        filter_ = filter_.with_bank_scope(scoped_banks)
    return JSONResponse(
        await admin.list_queue(limit, offset, filter_ if filter_.active() else None)
    )


async def _admin_body(request: Request, action: str) -> dict[str, Any]:
    body = await _json_body(request)
    if not isinstance(body, dict):
        raise HttpError(400, "invalid_request", f"{action} body must be an object")
    return body


async def _approve_item_response(
    request: Request, admin: QuarantineAdminService, item_id: str, actor: AdminActor
) -> Response:
    body = await _admin_body(request, "approve")
    return JSONResponse(await admin.approve(item_id, body, actor))


async def _reevaluate_item_response(
    request: Request, admin: QuarantineAdminService, item_id: str, actor: AdminActor
) -> Response:
    result = await admin.reevaluate(item_id, await _admin_body(request, "reevaluate"), actor)
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


async def _optional_review_hash(request: Request, action: str) -> str | None:
    body = await _admin_body(request, action)
    if "expected_sha256" not in body:
        return None
    expected_sha256 = body["expected_sha256"]
    if not isinstance(expected_sha256, str) or not expected_sha256:
        raise HttpError(400, "invalid_request", "expected_sha256 must be a non-empty string")
    return expected_sha256


async def _reject_item_response(
    request: Request, admin: QuarantineAdminService, item_id: str, actor: AdminActor
) -> Response:
    expected_sha256 = await _optional_review_hash(request, "reject")
    return JSONResponse(await admin.reject(item_id, actor, expected_sha256=expected_sha256))


async def _revoke_item_response(
    request: Request, admin: QuarantineAdminService, item_id: str, actor: AdminActor
) -> Response:
    return JSONResponse(await admin.revoke(item_id, actor))


async def _postpone_item_response(
    request: Request, admin: QuarantineAdminService, item_id: str, actor: AdminActor
) -> Response:
    expected_sha256 = await _optional_review_hash(request, "postpone")
    return JSONResponse(await admin.postpone(item_id, actor, expected_sha256=expected_sha256))


async def _reconcile_item_response(
    request: Request, admin: QuarantineAdminService, item_id: str, actor: AdminActor
) -> Response:
    body = await _admin_body(request, "reconcile")
    return JSONResponse(await admin.reconcile(item_id, body, actor))


type _ItemAction = Callable[[Request, QuarantineAdminService, str, AdminActor], Awaitable[Response]]
_ADMIN_ITEM_ACTIONS: dict[str, _ItemAction] = {
    "revoke": _revoke_item_response,
    "approve": _approve_item_response,
    "reject": _reject_item_response,
    "postpone": _postpone_item_response,
    "reconcile": _reconcile_item_response,
    "reevaluate": _reevaluate_item_response,
}


async def _admin_item_response(
    request: Request,
    admin: QuarantineAdminService,
    method: str,
    match: re.Match[str],
    actor: AdminActor,
) -> Response | None:
    item_id = _decode_path_segment(match.group(1))
    action = match.group(2)
    if method == "GET" and action is None:
        return JSONResponse(await admin.read_item(item_id))
    if method == "POST" and action in {
        "approve",
        "postpone",
        "reconcile",
        "reevaluate",
        "reject",
        "revoke",
    }:
        return await _ADMIN_ITEM_ACTIONS[action](request, admin, item_id, actor)
    return None


async def _authorized_admin_response(
    request: Request,
    admin: QuarantineAdminService,
    pathname: str,
    method: str,
    actor: AdminActor,
) -> Response:
    if method == "GET" and pathname == "/admin/quarantine/queue":
        return await _admin_queue_response(request, admin)
    if method == "GET" and pathname == "/admin/quarantine/stats":
        return JSONResponse(await admin.stats())
    if method == "POST" and pathname == "/admin/quarantine/cleanup":
        return JSONResponse(await admin.cleanup(await _admin_body(request, "cleanup"), actor))
    if method == "POST" and pathname in {
        "/admin/quarantine/bulk/approve",
        "/admin/quarantine/bulk/reject",
        "/admin/quarantine/bulk/postpone",
    }:
        action = pathname.rsplit("/", 1)[1]
        return JSONResponse(await admin.bulk(action, await _admin_body(request, "bulk"), actor))
    match = re.fullmatch(
        r"/admin/quarantine/items/([^/]+)(?:/(approve|reject|postpone|reconcile|revoke|reevaluate))?",
        pathname,
    )
    if match is not None:
        response = await _admin_item_response(request, admin, method, match, actor)
        if response is not None:
            return response
    return RejectionResponse(
        {"error": "admin_endpoint_not_found"},
        status_code=404,
        error_code="admin_endpoint_not_found",
    )


async def _principal_admin_response(request: Request, pathname: str, method: str) -> Response:
    deps = PrincipalAdminDeps(
        resolver=_require_runtime(runtime.principal_resolver, _PRINCIPAL_RESOLVER_COMPONENT),
        auditor=_require_runtime(runtime.auditor, _AUTH_AUDITOR_COMPONENT),
        admin=_require_runtime(runtime.admin, "admin service"),
        on_auth_failure=lambda: _auth_failure_rate("admin"),
        principal_rate=_principal_rate,
        queue_response=_admin_queue_response,
    )
    return await principal_admin_metadata_response(request, pathname, method, deps)


def _console_deps(service: HardwareKeyService) -> hardware_key_http.ConsoleDeps:
    return hardware_key_http.ConsoleDeps(
        service=service,
        repository=_require_runtime(runtime.repository, "repository"),
        auditor=_require_runtime(runtime.auditor, _AUTH_AUDITOR_COMPONENT),
        json_body=_json_body,
        admin_auth=_admin_auth,
        admin_rate=_admin_rate,
        auth_failure_rate=_auth_failure_rate,
    )


async def _token_admin_actor(request: Request, pathname: str, method: str) -> AdminActor | Response:
    authorization = request.headers.get("authorization")
    scope = _scope(method, pathname)
    if not admin_authorized(authorization, scope, runtime.admin_tokens):
        if runtime.principal_resolver is not None and principal_token_present(authorization):
            return await _principal_admin_response(request, pathname, method)
        if not await _admin_auth(request, scope):
            return JSONResponse(_AUTHENTICATION_REQUIRED, status_code=401)
    token_scope = admin_token_scope(authorization, scope, runtime.admin_tokens)
    if token_scope is None:
        raise RuntimeError("admin request authorized without a matching admin token slot")
    await _admin_rate(method)
    return AdminActor(token_scope=token_scope)


async def _dispatch_admin(request: Request, pathname: str, method: str) -> Response | None:
    if not pathname.startswith("/admin/"):
        return None
    if runtime.hardware_key is not None and runtime.hardware_key.mode:
        # Hardware-key mode: no admin or principal bearer token reaches the admin service.
        actor = await hardware_key_http.admin_gate(
            request, pathname, method, _console_deps(runtime.hardware_key)
        )
    else:
        actor = await _token_admin_actor(request, pathname, method)
    if isinstance(actor, Response):
        return actor
    admin = _require_runtime(runtime.admin, "admin service")
    response = await intake_admin(request, pathname, actor, runtime.intake, _json_body)
    response = response or await connectors_admin(request, pathname, actor, runtime.oauth)
    response = response or await _authorized_admin_response(request, admin, pathname, method, actor)
    if actor.token_scope == "legacy":  # noqa: S105  # nosec B105 - token scope label, not a credential
        response.headers["Deprecation"] = "true"
    return response


async def _dispatch_metrics(request: Request, pathname: str, method: str) -> Response | None:
    if not metrics_http.metrics_route_enabled(pathname, method, runtime.metrics_enabled):
        return None
    return await metrics_http.metrics_endpoint_response(
        request,
        metrics_http.MetricsDeps(
            admin_tokens=runtime.admin_tokens,
            resolver=runtime.principal_resolver,
            auditor=_require_runtime(runtime.auditor, _AUTH_AUDITOR_COMPONENT),
            repository=_require_runtime(runtime.repository, "repository"),
            admin_auth=_admin_auth,
            admin_rate=_admin_rate,
            principal_rate=_principal_rate,
            auth_failure_rate=_auth_failure_rate,
            warnings=runtime.admin.warnings if runtime.admin is not None else None,
        ),
    )


async def _dispatch_human_or_console(request: Request, pathname: str) -> Response | None:
    if pathname.startswith("/auth/human/"):
        if runtime.human_auth is None:
            return JSONResponse(
                {"error": "not_found"}, status_code=404, headers={"Cache-Control": "no-store"}
            )
        return await runtime.human_auth.dispatch(request, pathname[len("/auth/human/") :])
    if pathname.startswith(CONSENT_PATH) and runtime.oauth is not None:
        return await consent_response(request, pathname, runtime.oauth)
    if pathname.startswith(hardware_key_http.CONSOLE_PREFIX) and runtime.hardware_key is not None:
        return await hardware_key_http.console_response(
            request,
            pathname[len(hardware_key_http.CONSOLE_PREFIX) :],
            _console_deps(runtime.hardware_key),
        )
    return None


@app.api_route(
    "/{path:path}",
    methods=["GET", "POST", "PATCH", "PUT", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"],
)
async def dispatch(path: str, request: Request) -> Response:
    del path
    pathname = _raw_pathname(request)
    method = request.method
    early_response = await _dispatch_human_or_console(request, pathname)
    if early_response is None:
        early_response = await _dispatch_admin(request, pathname, method)
    if early_response is None:
        early_response = await _dispatch_metrics(request, pathname, method)
    if early_response is None:
        early_response = await intake_response(request, pathname, runtime.intake)
    if early_response is not None:
        return early_response

    route_class = _route_class(request)
    principal: PrincipalSession | None = None
    if runtime.principal_resolver is not None:
        principal = await authenticate_principal(
            request,
            resolver=_require_runtime(runtime.principal_resolver, _PRINCIPAL_RESOLVER_COMPONENT),
            auditor=_require_runtime(runtime.auditor, _AUTH_AUDITOR_COMPONENT),
            route_class=route_class,
            on_failure=lambda: _auth_failure_rate("router"),
        )
        if principal is None:
            return JSONResponse(_AUTHENTICATION_REQUIRED, status_code=401)
    elif not await _router_auth(request):
        return JSONResponse(_AUTHENTICATION_REQUIRED, status_code=401)
    if method == "GET" and pathname == "/version":
        response = await probes_http.version_response(runtime.hindsight)
    else:
        response = await AuthenticatedRequestDispatcher(
            DispatchDependencies(
                policy=_require_runtime(runtime.policy, "router policy"),
                resolver=runtime.principal_resolver,
                hindsight=runtime.hindsight,
                json_body=_json_body,
                principal_rate=_principal_rate,
                concurrency=_with_principal_concurrency,
                decode_path_segment=_decode_path_segment,
                intake=runtime.intake,
            )
        ).dispatch(request, pathname, method, principal, route_class)
    if principal is None and runtime.router_token is not None:
        response.headers["Deprecation"] = "true"
    return response
