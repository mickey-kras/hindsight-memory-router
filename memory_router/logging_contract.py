from __future__ import annotations

import hashlib
import logging
import math
import re
from typing import Any, Literal, get_args

from .facade_routes import FACADE_ROUTES
from .principals import SCOPE_VOCABULARY

SAFE_FIELDS = frozenset(
    {
        "request_id",
        "operation",
        "maintenance_phase",
        "upstream_method",
        "request_method",
        "error_kind",
        "error_code",
        "error_fingerprint",
        "exception_type",
        "body_bytes",
        "upstream_status",
        "http_status",
        "outcome",
        "request_duration_ms",
        "operation_duration_ms",
        "route_class",
        "writer_id",
        "principal",
        "token_key_id",
        "bank",
        "scope",
        "decision",
        "status",
        "latency_ms",
        "source",
        "partial",
        "reason",
        "timeout_ms",
        "suppressed",
        "action",
        "admin_token_scope",
        "quarantine_id",
        "detector",
        "capacity_requested",
        "capacity_limit",
        "capacity_bucket",
        "credential_ref",
        "decrypt_key_id",
        "limit_check",
        "response_bytes",
        "response_limit",
    }
)
OUTPUT_FIELDS = frozenset({"event", "level", "timestamp", "logger", *SAFE_FIELDS})
LEVELS = {"info": logging.INFO, "warning": logging.WARNING, "error": logging.ERROR}
EVENTS = frozenset(
    {
        "application_start_failed",
        "application_stop_failed",
        "application_started",
        "authentication_failed",
        "authentication_audit_failed",
        "authorization_decision",
        "principal_throttled",
        "principal_enrolled",
        "enrolled_principal_unusable",
        "owner_action",
        "principal_concurrency_release_failed",
        "principal_concurrency_unavailable",
        "principal_rate_unavailable",
        "auth_rate_unavailable",
        "admin_action",
        "admin_rate_unavailable",
        "bank_unavailable",
        "configuration_warning",
        "edge_webhook_failed",
        "audit_sink_failed",
        "facade_scan_failed",
        "hardware_key_mode_disabled",
        "hardware_key_rejected",
        "retain_response_scan_failed",
        "request_scan_failed",
        "recall_scan_failed",
        "reference_scan_failed",
        "hindsight_readiness_failed",
        "hindsight_readiness_recovered",
        "hindsight_request_failed",
        "human_auth_unavailable",
        "intake_pipeline_failed",
        "intake_progress_failed",
        "intake_removal_failed",
        "intake_removal_without_source",
        "intake_result_withheld",
        "intake_shelf_failed",
        "intake_sync_completed",
        "intake_sync_failed",
        "intake_translation_failed",
        "logging_contract_violation",
        "openclaw_security_audit_failed",
        "quarantine_capacity_rejected",
        "quarantine_security_events_evicted",
        "quarantine_placeholder_unavailable",
        "quarantine_sweeper_failed",
        "quarantine_write_unavailable",
        "recall_aggregate_audit_unavailable",
        "recall_aggregate_blocked",
        "blocked_content_capture_unavailable",
        "recall_supplemental_audit_unavailable",
        "readiness_orchestration_failed",
        "request_failed",
        "request_rejected",
        "runtime_message",
        "storage_readiness_failed",
        "storage_readiness_recovered",
    }
)
ERROR_KINDS = frozenset(
    {
        "capacity",
        "conflict",
        "http",
        "invalid-credentials",
        "invalid-response",
        "network",
        "payload-too-large",
        "provider-credentials",
        "rate-limit",
        "response-too-large",
        "unsafe-response",
        "response-scan-unavailable",
        "scan-limit",
        "storage",
        "shutdown",
        "timeout",
        "unexpected",
        "worker-crash",
    }
)
OUTCOMES = frozenset({"failed", "degraded", "healthy", "unhealthy"})
type MaintenancePhase = Literal[
    "session-prune", "review-recovery", "expiry", "event-retention", "warning-webhook"
]
MAINTENANCE_PHASES = frozenset(get_args(MaintenancePhase.__value__))
ROUTE_CLASSES = frozenset(
    {"readiness", "liveness", "version", "admin", "metrics", "memory", "openclaw", "unmatched"}
)
OPERATIONS = (
    frozenset(
        {
            "authenticate",
            "authorize",
            "configuration",
            "consume-principal-rate",
            "facade_scan",
            "retain_response_scan",
            "request_scan",
            "recall_scan",
            "reference_scan",
            "health",
            "invalidate_memory",
            "manage-concurrency-lease",
            "quarantine_admission",
            "quarantine_maintenance",
            "quarantine_review",
            "recall",
            "readiness_refresh",
            "request",
            "release-concurrency-lease",
            "retain",
            "security_audit",
            "shutdown",
            "startup",
            "storage_health",
            "version",
        }
    )
    | SCOPE_VOCABULARY
    | frozenset(f"openclaw_{route.operation}" for route in FACADE_ROUTES)
)
METHODS = frozenset({"GET", "POST", "PATCH", "PUT", "DELETE", "HEAD", "OPTIONS"})
REASONS = frozenset(
    {
        "admin-cleanup-token-missing",
        "admin-read-token-missing",
        "admin-review-token-missing",
        "agent-claim-mismatch",
        "auth-failed",
        "expired-token",
        "hardware-key-assertion-invalid",
        "hardware-key-binding-mismatch",
        "hardware-key-mode-off-with-credentials",
        "pq-wrap-without-ml-kem-key",
        "hardware-key-registration-invalid",
        "hardware-key-session-required",
        "hardware-key-sign-count-conflict",
        "hardware-key-unknown-credential",
        "invalid-token-format",
        "refresh-token-reuse",
        "revoked-token",
        "unknown-key-id",
        "wrong-secret",
        "anonymous-mode",
        "application-shutdown",
        "application-startup",
        "asgi-application-error",
        "http-protocol-error",
        "insecure-hindsight-transport",
        "legacy-admin-token",
        "legacy-router-token",
        "direct-stdlib-log",
        "quarantine-bank-capacity",
        "quarantine-bytes-capacity",
        "quarantine-pending-capacity",
        "quarantine-read-capacity",
        "quarantine-security-event-capacity",
        "quarantine-unknown-writer-capacity",
        "quarantine-writer-capacity",
        "recalled-suspicious-aggregate",
        "recalled-suspicious-supplemental",
        "reserved-field",
        "router-token-missing",
        "runtime-other",
        "suspicious-provider-response",
        "suspicious-request",
        "unknown-api-writer",
        "server-finished",
        "server-started",
        "server-running",
        "server-stopping",
        "unregistered-event",
        # Scanner finding reasons for blocked recall aggregates.
        "ai-addressing",
        "intake-review-state",
        "confusable-unicode",
        "encoded-payload",
        "excessive-autonomy",
        "invisible-unicode",
        "permission-rewrite",
        "prompt-injection",
        "secret-like",
        "span-limit",
        "split-instruction",
        "tool-abuse",
    }
)
# Scanner detector names and fixed limit labels. Matched content is never a value.
DETECTORS = frozenset(
    {
        "ai_addressing",
        "confusable_unicode",
        "confusable_variant_limit",
        "decoded_size_limit",
        "excessive_autonomy",
        "facade_field_limit",
        "facade_time_limit",
        "field_limit",
        "field_size_limit",
        "high_entropy",
        "invalid_base64",
        "invalid_query_json",
        "invalid_query_unicode",
        "invalid_utf8",
        "invisible_unicode",
        "privilege_escalation",
        "prompt_injection",
        "query_field_limit",
        "sensitive_data",
        "span_limit",
        "split_base64_limit",
        "time_limit",
        "tool_abuse",
        "unicode_size_limit",
        "unsafe_base64",
        "window_limit",
    }
)
RESERVED_FIELDS = frozenset({"event", "level", "timestamp", "logger"})
THROTTLED_EVENTS = EVENTS - {
    "admin_action",
    "application_start_failed",
    "application_started",
    "authorization_decision",
    "configuration_warning",
    "hardware_key_mode_disabled",
    "principal_throttled",
    "principal_enrolled",
    "owner_action",
    "hindsight_readiness_failed",
    "logging_contract_violation",
    "request_failed",
    "request_rejected",
    "runtime_message",
    "storage_readiness_failed",
}
TEXT_LIMITS = {
    "request_id": 128,
    "operation": 64,
    "upstream_method": 16,
    "request_method": 16,
    "writer_id": 128,
    "principal": 128,
    "token_key_id": 64,  # nosec B105 - audit field name, not a credential
    "bank": 128,
    "scope": 64,
    "decision": 16,
    "source": 64,
    "logger": 128,
    "level": 16,
    "timestamp": 64,
    "event": 64,
    "action": 32,
    "admin_token_scope": 16,
    "quarantine_id": 130,
}
INTEGER_FIELDS = frozenset(
    {
        "body_bytes",
        "capacity_requested",
        "capacity_limit",
        "upstream_status",
        "http_status",
        "timeout_ms",
        "suppressed",
        "status",
        "response_bytes",
        "response_limit",
    }
)
DURATION_FIELDS = frozenset({"request_duration_ms", "operation_duration_ms", "latency_ms"})
BOOLEAN_FIELDS = frozenset({"partial"})
DECISIONS = frozenset({"allow", "deny"})
# The check that found a response too large: the Content-Length header, the bytes
# read from the body, the size of a graph after the router removed edges, or the
# field budget of the safety scan.
type LimitCheck = Literal[
    "content-length", "response-body", "bounded-graph", "scan-fields", "scan-split-base64"
]
LIMIT_CHECKS = frozenset(get_args(LimitCheck.__value__))
ADMIN_ACTIONS = frozenset(
    {
        "approve",
        "approve_masked",
        "mask_preview",
        "reject",
        "postpone",
        "reconcile",
        "reevaluate",
        "cleanup",
        "revoke",
        "enroll_key",
        "remove_key",
        "enable_decrypt",
        "principal_create",
        "principal_code",
        "principal_suspend",
        "principal_resume",
        "principal_revoke",
        "bank_create",
        "principal_grants",
        "quarantine_read",
    }
)
ADMIN_TOKEN_SCOPES = frozenset({"read", "review", "cleanup", "principals", "legacy"})
CAPACITY_BUCKETS = frozenset({"write", "read", "security"})
FINGERPRINT_PATTERN = re.compile(r"^(?:[A-Za-z][A-Za-z0-9.]{0,63}|site:[0-9a-f]{16})$")
REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
QUARANTINE_ID_PATTERN = re.compile(r"^q_[0-9A-Za-z]+_[0-9a-f]{16}$")
WRITER_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
LOGGER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}$")


def _opaque_text(value: Any, prefix: str) -> str:
    raw = safe_text(value, fallback="unavailable", limit=512)
    digest = hashlib.sha256(raw.encode(errors="replace")).hexdigest()[:16]
    return f"{prefix}:{digest}"


def safe_text(value: Any, *, fallback: str, limit: int) -> str:
    try:
        return str(value)[:limit]
    except Exception:
        return fallback


_VOCABULARY_OUTPUT_FIELDS = {
    "maintenance_phase": MAINTENANCE_PHASES,
    "detector": DETECTORS,
    "limit_check": LIMIT_CHECKS,
}
_PATTERN_OUTPUT_FIELDS = {
    # SHA-256 identifiers of a security key credential and of a decrypt recipient key.
    "credential_ref": re.compile(r"[0-9a-f]{64}"),
    "decrypt_key_id": re.compile(r"[0-9a-f]{64}"),
    "error_code": re.compile(r"[a-z][a-z0-9_]{0,79}"),
    "exception_type": re.compile(r"[A-Za-z_]\w{0,79}", re.ASCII),
}
_SHORT_TEXT_OUTPUT_FIELDS = frozenset(
    {"error_kind", "error_fingerprint", "outcome", "route_class", "reason"}
)


def sanitize_output_field(key: str, value: Any) -> Any | None:
    vocabulary = _VOCABULARY_OUTPUT_FIELDS.get(key)
    if vocabulary is not None:
        return value if isinstance(value, str) and value in vocabulary else None
    pattern = _PATTERN_OUTPUT_FIELDS.get(key)
    if pattern is not None:
        return value if isinstance(value, str) and pattern.fullmatch(value) else None
    if key == "logger":
        logger_name = safe_text(value, fallback="unavailable", limit=TEXT_LIMITS[key])
        return (
            logger_name if LOGGER_PATTERN.fullmatch(logger_name) else _opaque_text(value, "logger")
        )
    if key in TEXT_LIMITS:
        return safe_text(value, fallback="unavailable", limit=TEXT_LIMITS[key])
    if key in _SHORT_TEXT_OUTPUT_FIELDS:
        return safe_text(value, fallback="unavailable", limit=128)
    return _sanitize_typed_output_field(key, value)


def _sanitize_typed_output_field(key: str, value: Any) -> Any | None:
    if key in INTEGER_FIELDS:
        return _nonnegative_integer(value)
    if key in DURATION_FIELDS:
        return _nonnegative_number(value)
    if key in BOOLEAN_FIELDS:
        return value if isinstance(value, bool) else None
    return None


def _nonnegative_integer(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _nonnegative_number(value: Any) -> float | None:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    numeric = float(value)
    return numeric if math.isfinite(numeric) and numeric >= 0 else None


def sanitize_fields(fields: dict[str, Any]) -> dict[str, Any]:
    safe_fields = {
        key: value for key, value in fields.items() if key in SAFE_FIELDS and value is not None
    }
    _sanitize_vocabularies(safe_fields)
    _sanitize_pattern_field(safe_fields, "error_fingerprint", FINGERPRINT_PATTERN, 80)
    _sanitize_pattern_field(
        safe_fields, "request_id", REQUEST_ID_PATTERN, 129, fallback="unavailable"
    )
    _sanitize_pattern_field(safe_fields, "quarantine_id", QUARANTINE_ID_PATTERN, 130)
    _sanitize_identifier(safe_fields, "writer_id", "writer")
    for id_field in ("principal", "token_key_id", "bank"):
        _sanitize_identifier(safe_fields, id_field, id_field)
    _sanitize_scope(safe_fields)
    _sanitize_logger(safe_fields)
    for field, limit in TEXT_LIMITS.items():
        if field in safe_fields:
            safe_fields[field] = safe_text(safe_fields[field], fallback="unavailable", limit=limit)
    _sanitize_operation_fields(safe_fields)
    _sanitize_typed_fields(safe_fields)
    route_class = safe_fields.get("route_class")
    safe_fields["route_class"] = (
        route_class
        if isinstance(route_class, str) and route_class in ROUTE_CLASSES
        else "unmatched"
    )
    return safe_fields


def _sanitize_vocabularies(fields: dict[str, Any]) -> None:
    phase = fields.get("maintenance_phase")
    if not isinstance(phase, str) or phase not in MAINTENANCE_PHASES:
        fields.pop("maintenance_phase", None)
    error_kind = fields.get("error_kind")
    if "error_kind" in fields and (
        not isinstance(error_kind, str) or error_kind not in ERROR_KINDS
    ):
        fields["error_kind"] = "unexpected"
    outcome = fields.get("outcome")
    if "outcome" in fields and (not isinstance(outcome, str) or outcome not in OUTCOMES):
        fields["outcome"] = "failed"
    if "reason" in fields:
        reason = safe_text(fields["reason"], fallback="runtime-other", limit=128).replace("_", "-")
        fields["reason"] = reason if reason in REASONS else "runtime-other"
    for field, vocabulary in (
        ("detector", DETECTORS),
        ("decision", DECISIONS),
        ("action", ADMIN_ACTIONS),
        ("admin_token_scope", ADMIN_TOKEN_SCOPES),
        ("capacity_bucket", CAPACITY_BUCKETS),
        ("limit_check", LIMIT_CHECKS),
    ):
        value = fields.get(field)
        if not isinstance(value, str) or value not in vocabulary:
            fields.pop(field, None)


def _sanitize_scope(fields: dict[str, Any]) -> None:
    if "scope" not in fields:
        return
    scope = safe_text(fields["scope"], fallback="", limit=65)
    if scope in SCOPE_VOCABULARY:
        fields["scope"] = scope
    else:
        fields.pop("scope")


def _sanitize_logger(fields: dict[str, Any]) -> None:
    if "logger" not in fields:
        return
    name = safe_text(fields["logger"], fallback="", limit=129)
    fields["logger"] = (
        name if LOGGER_PATTERN.fullmatch(name) else _opaque_text(fields["logger"], "logger")
    )


def _sanitize_operation_fields(fields: dict[str, Any]) -> None:
    if fields.get("operation") not in OPERATIONS:
        fields.pop("operation", None)
    for field in ("request_method", "upstream_method"):
        if field in fields:
            fields[field] = fields[field].upper()
            if fields[field] not in METHODS:
                fields.pop(field)


def _sanitize_typed_fields(fields: dict[str, Any]) -> None:
    for field in INTEGER_FIELDS | DURATION_FIELDS | BOOLEAN_FIELDS | _PATTERN_OUTPUT_FIELDS.keys():
        if field not in fields:
            continue
        value = sanitize_output_field(field, fields[field])
        if value is None:
            fields.pop(field)
        else:
            fields[field] = value


def _sanitize_pattern_field(
    fields: dict[str, Any],
    key: str,
    pattern: re.Pattern[str],
    limit: int,
    *,
    fallback: str = "",
) -> None:
    if key not in fields:
        return
    candidate = safe_text(fields[key], fallback=fallback, limit=limit)
    if pattern.fullmatch(candidate):
        fields[key] = candidate
    else:
        fields.pop(key)


def _sanitize_identifier(fields: dict[str, Any], key: str, prefix: str) -> None:
    if key not in fields:
        return
    candidate = safe_text(fields[key], fallback="", limit=129)
    fields[key] = (
        candidate if WRITER_ID_PATTERN.fullmatch(candidate) else _opaque_text(fields[key], prefix)
    )
