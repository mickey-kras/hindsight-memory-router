"""Scan the verified plaintext of a held item again with the current rules.

The caller supplies plaintext that already matched the stored digest. Nothing
here forwards to Hindsight or keeps the plaintext. The stored record holds
vocabulary values only, never matched text or a payload pointer.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, TypedDict

from .blocked_exceptions import scanner_policy_digest
from .envelope import SUSPICIOUS_PROVIDER_RESPONSE_REASONS, SUSPICIOUS_REQUEST_REASONS
from .errors import HttpError
from .facade_routes import MAX_FACADE_RESPONSE_BYTES, FacadeRoute, facade_route
from .quarantine_findings import ScanLocation
from .scan_executor import scan_facade_response, scan_recalled, scan_request
from .security_models import SafetyResult
from .validation import parse_retain_body

MAX_REEVALUATION_FINDINGS = 32


class ReevaluationFinding(TypedDict):
    matched: str
    reason: str


class Reevaluation(TypedDict):
    would_pass: bool
    evaluated_at: str
    # Digest of the content that was scanned; a changed item drops the record.
    sha256: str
    scanner_policy: str
    findings: list[ReevaluationFinding]


def reevaluation_record(scan: SafetyResult, sha256: str, at: str) -> Reevaluation:
    findings: list[ReevaluationFinding] = []
    for finding in scan.findings:
        # A detector can report matched text as its label; keep the detector name instead.
        entry: ReevaluationFinding = {
            "matched": finding.detector or finding.matched,
            "reason": finding.reason,
        }
        if entry not in findings and len(findings) < MAX_REEVALUATION_FINDINGS:
            findings.append(entry)
    return {
        "would_pass": scan.safe,
        "evaluated_at": at,
        "sha256": sha256,
        "scanner_policy": scanner_policy_digest(),
        "findings": findings,
    }


def _unsupported(message: str) -> HttpError:
    return HttpError(409, "invalid_review_action", message)


def _payload_mismatch() -> HttpError:
    return HttpError(
        409, "invalid_quarantine_payload", "quarantine payload does not match the item kind"
    )


def _facade_route(context: object) -> FacadeRoute | None:
    """The facade route a blocked-content capture recorded; None for a capture without one."""
    if not isinstance(context, dict) or "template" not in context:
        return None
    try:
        return facade_route(str(context.get("method")), str(context["template"]))
    except KeyError as exc:
        raise _unsupported("the facade route of this item no longer exists") from exc


async def _scan_request_capture(
    payload: dict[str, Any], writer_id: str | None
) -> tuple[SafetyResult, ScanLocation]:
    evidence = payload.get("request")
    route = _facade_route(payload.get("context"))
    if not isinstance(evidence, dict) or route is None:
        raise _payload_mismatch()
    operation = route.request_scan
    query = evidence.get("query")
    pairs = (
        [(str(entry.get("key")), str(entry.get("value"))) for entry in query]
        if isinstance(query, list) and all(isinstance(entry, dict) for entry in query)
        else []
    )
    scan = await scan_request(
        {key: value for key, value in evidence.items() if key not in {"resource", "query"}},
        operation=operation,
        writer_id=writer_id,
        query=pairs,
    )
    return scan, ScanLocation(operation, "/request", evidence)


async def _scan_response_capture(
    payload: dict[str, Any], writer_id: str | None
) -> tuple[SafetyResult, ScanLocation]:
    if "response" not in payload:
        raise _payload_mismatch()
    value = payload["response"]
    route = _facade_route(payload.get("context"))
    scan = await scan_facade_response(
        value,
        writer_id=writer_id,
        separate_page_ids=bool(
            route is not None and route.method == "POST" and route.template == "pages"
        ),
        profile=route.response_profile if route is not None else None,
        max_response_bytes=(
            route.response_limit_bytes if route is not None else MAX_FACADE_RESPONSE_BYTES
        ),
    )
    return scan, ScanLocation("facade_response", "/response", value)


async def _scan_recalled_aggregate(
    payload: dict[str, Any], writer_id: str | None
) -> tuple[SafetyResult, ScanLocation]:
    response = payload.get("response")
    if not isinstance(response, dict):
        raise _payload_mismatch()
    # The stored payload does not record reviewed positions, so no result is exempt.
    scan = await scan_recalled(response, writer_id=writer_id, reviewed_result_positions=frozenset())
    return scan, ScanLocation("recalled_response", "/response", response)


async def _scan_recalled_supplemental(
    payload: dict[str, Any], writer_id: str | None
) -> tuple[SafetyResult, ScanLocation]:
    field, key = payload.get("field"), payload.get("entry_key")
    if not isinstance(field, str) or "entry" not in payload or not isinstance(key, str | None):
        raise _payload_mismatch()
    value = payload["entry"]
    evidence = {field: value} if key is None else {field: {key: value}}
    scan = await scan_recalled(evidence, writer_id=writer_id, structure="supplemental")
    suffix = "" if key is None else f".{key}"
    return scan, ScanLocation(f"recalled_memory.{field}{suffix}", "/entry", value)


_BLOCKED_CONTENT_SCANS: dict[
    str,
    Callable[[dict[str, Any], str | None], Awaitable[tuple[SafetyResult, ScanLocation]]],
] = {
    **dict.fromkeys(SUSPICIOUS_REQUEST_REASONS, _scan_request_capture),
    **dict.fromkeys(SUSPICIOUS_PROVIDER_RESPONSE_REASONS, _scan_response_capture),
    "recalled_suspicious_aggregate": _scan_recalled_aggregate,
    "recalled_suspicious_supplemental": _scan_recalled_supplemental,
}


async def _scan_blocked_content(
    reason: object, payload: dict[str, Any], writer_id: str | None
) -> tuple[SafetyResult, ScanLocation]:
    scan = _BLOCKED_CONTENT_SCANS.get(reason) if isinstance(reason, str) else None
    if scan is None:
        raise _unsupported("this blocked content cannot be scanned again")
    return await scan(payload, writer_id)


async def rescan(item: dict[str, Any], payload: object) -> tuple[SafetyResult, ScanLocation]:
    """Run the scan that holds this item kind, on the decrypted payload."""
    if not isinstance(payload, dict):
        raise _payload_mismatch()
    writer_id = item.get("writer_id")
    kind = item["kind"]
    if kind == "retain_request" and payload.get("action") == "retain":
        body = parse_retain_body(payload.get("body"))
        scan = await scan_request(body, operation="retain", writer_id=writer_id)
        return scan, ScanLocation("retain", "/body", body)
    if kind == "recall_request" and payload.get("action") == "recall":
        query = payload.get("body")
        if not isinstance(query, dict):
            raise _payload_mismatch()
        scan = await scan_request(query, operation="recall", writer_id=writer_id)
        return scan, ScanLocation("recall", "/body", query)
    if kind == "recalled_memory" and payload.get("action") == "recalled_memory":
        result = payload.get("result")
        if not isinstance(result, dict):
            raise _payload_mismatch()
        scan = await scan_recalled(result, writer_id=writer_id, structure="result")
        return scan, ScanLocation("recalled_memory", "/result", result)
    if kind == "blocked_content":
        return await _scan_blocked_content(item.get("reason"), payload, writer_id)
    if kind == "security_event":
        raise _unsupported("a security event holds no content to scan again")
    raise _payload_mismatch()
