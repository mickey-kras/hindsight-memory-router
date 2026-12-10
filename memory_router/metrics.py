from __future__ import annotations

import threading
from collections.abc import Mapping

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

AUTH_FAILURES_TOTAL = "memory_router_auth_failures_total"
RATE_LIMITED_TOTAL = "memory_router_rate_limited_responses_total"
CAPACITY_REJECTIONS_TOTAL = "memory_router_quarantine_capacity_rejections_total"
ADMISSION_CAPACITY_REJECTIONS_TOTAL = "memory_router_quarantine_admission_capacity_rejections_total"
RECALL_DEGRADED_BANKS_TOTAL = "memory_router_recall_degraded_banks_total"
SWEEPER_FAILURES_TOTAL = "memory_router_sweeper_failures_total"
REVIEW_SIDE_EFFECT_STARTED_ITEMS = "memory_router_review_side_effect_started_items"
PRINCIPALS_NEAR_PENDING_CAP = "memory_router_quarantine_principals_near_pending_cap"
ITEMS_EXPIRING_SOON = "memory_router_quarantine_items_expiring_soon"
INTAKE_SYNC_RUNS_TOTAL = "memory_router_intake_sync_runs_total"
INTAKE_SYNC_ITEMS_TOTAL = "memory_router_intake_sync_items_total"

SCANS_TOTAL = "memory_router_scans_total"
SCAN_WAIT_MS_TOTAL = "memory_router_scan_wait_milliseconds_total"
SCAN_RUN_MS_TOTAL = "memory_router_scan_run_milliseconds_total"
CLEAN_RESPONSE_HITS_TOTAL = "memory_router_clean_response_hits_total"
HINDSIGHT_REQUESTS_TOTAL = "memory_router_hindsight_requests_total"
HINDSIGHT_MS_TOTAL = "memory_router_hindsight_milliseconds_total"

_DEFINITIONS = (
    (SCANS_TOTAL, "counter", "Safety scans by kind. A segment of a response counts as one scan."),
    (SCAN_WAIT_MS_TOTAL, "counter", "Time that safety scans waited for a scanner slot, by kind."),
    (SCAN_RUN_MS_TOTAL, "counter", "Time that safety scans ran in a scanner slot, by kind."),
    (CLEAN_RESPONSE_HITS_TOTAL, "counter", "Clean facade responses served without a new scan."),
    (HINDSIGHT_REQUESTS_TOTAL, "counter", "Requests to Hindsight by HTTP method."),
    (HINDSIGHT_MS_TOTAL, "counter", "Time of the requests to Hindsight by HTTP method."),
    (AUTH_FAILURES_TOTAL, "counter", "Authentication failures by route class."),
    (RATE_LIMITED_TOTAL, "counter", "HTTP 429 rate-limit responses by route class."),
    (
        CAPACITY_REJECTIONS_TOTAL,
        "counter",
        "Quarantine admissions rejected with HTTP 507 by route class.",
    ),
    (
        ADMISSION_CAPACITY_REJECTIONS_TOTAL,
        "counter",
        "Quarantine admissions rejected by capacity scope, including degraded operations.",
    ),
    (
        RECALL_DEGRADED_BANKS_TOTAL,
        "counter",
        "Failed or degraded Hindsight recall bank calls.",
    ),
    (SWEEPER_FAILURES_TOTAL, "counter", "Quarantine sweeper iterations that failed."),
    (
        REVIEW_SIDE_EFFECT_STARTED_ITEMS,
        "gauge",
        "Quarantine items waiting for review side-effect reconciliation.",
    ),
    (
        PRINCIPALS_NEAR_PENDING_CAP,
        "gauge",
        "Principals at or above 80 percent of their pending quarantine limit by capacity bucket.",
    ),
    (
        ITEMS_EXPIRING_SOON,
        "gauge",
        "Pending quarantine items that expire in the warning period by capacity bucket.",
    ),
    (INTAKE_SYNC_RUNS_TOTAL, "counter", "Pull source sync runs by source and outcome."),
    (
        INTAKE_SYNC_ITEMS_TOTAL,
        "counter",
        "Pull source items by source and change: added, updated, unchanged, removed, failed.",
    ),
)

_lock = threading.Lock()
_values: dict[tuple[str, tuple[tuple[str, str], ...]], int] = {}


def record_auth_failure(route_class: str) -> None:
    _increment(AUTH_FAILURES_TOTAL, (("route_class", route_class),))


def record_rate_limited(route_class: str) -> None:
    _increment(RATE_LIMITED_TOTAL, (("route_class", route_class),))


def record_capacity_rejection(route_class: str) -> None:
    _increment(CAPACITY_REJECTIONS_TOTAL, (("route_class", route_class),))


def record_admission_capacity_rejection(scope: str) -> None:
    _increment(ADMISSION_CAPACITY_REJECTIONS_TOTAL, (("scope", scope),))


def record_recall_degraded_bank() -> None:
    _increment(RECALL_DEGRADED_BANKS_TOTAL, ())


def record_sweeper_failure() -> None:
    _increment(SWEEPER_FAILURES_TOTAL, ())


def set_review_side_effect_started(count: int) -> None:
    with _lock:
        _values[(REVIEW_SIDE_EFFECT_STARTED_ITEMS, ())] = count


def set_quarantine_warnings(near_cap: Mapping[str, int], expiring: Mapping[str, int]) -> None:
    """Counts by capacity bucket only: a writer label would have unbounded cardinality."""
    with _lock:
        for bucket, count in near_cap.items():
            _values[(PRINCIPALS_NEAR_PENDING_CAP, (("bucket", bucket),))] = count
        for bucket, count in expiring.items():
            _values[(ITEMS_EXPIRING_SOON, (("bucket", bucket),))] = count


def record_intake_sync(source: str, outcome: str, counts: Mapping[str, int]) -> None:
    """Source ids come from the intake config, so the label set is bounded."""
    _increment(INTAKE_SYNC_RUNS_TOTAL, (("outcome", outcome), ("source", source)))
    with _lock:
        for change, count in counts.items():
            if change != "listed" and count:
                key = (INTAKE_SYNC_ITEMS_TOTAL, (("change", change), ("source", source)))
                _values[key] = _values.get(key, 0) + count


def record_scan(kind: str, wait_seconds: float, run_seconds: float) -> None:
    labels = (("kind", kind),)
    _add(SCANS_TOTAL, labels, 1)
    _add(SCAN_WAIT_MS_TOTAL, labels, round(wait_seconds * 1000))
    _add(SCAN_RUN_MS_TOTAL, labels, round(run_seconds * 1000))


def record_clean_response_hit() -> None:
    _add(CLEAN_RESPONSE_HITS_TOTAL, (), 1)


def record_hindsight_request(method: str, seconds: float) -> None:
    labels = (("method", method),)
    _add(HINDSIGHT_REQUESTS_TOTAL, labels, 1)
    _add(HINDSIGHT_MS_TOTAL, labels, round(seconds * 1000))


def render() -> str:
    with _lock:
        snapshot = sorted(_values.items())
    lines: list[str] = []
    for name, kind, help_text in _DEFINITIONS:
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {kind}")
        for (metric, labels), value in snapshot:
            if metric == name:
                lines.append(f"{name}{_label_text(labels)} {value}")
    return "\n".join(lines) + "\n"


def reset() -> None:
    with _lock:
        _values.clear()


def _increment(name: str, labels: tuple[tuple[str, str], ...]) -> None:
    _add(name, labels, 1)


def _add(name: str, labels: tuple[tuple[str, str], ...], amount: int) -> None:
    with _lock:
        key = (name, labels)
        _values[key] = _values.get(key, 0) + amount


def _label_text(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    rendered = ",".join(f'{key}="{_escape(value)}"' for key, value in labels)
    return "{" + rendered + "}"


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
