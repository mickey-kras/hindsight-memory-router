from __future__ import annotations

import logging
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from .blocked_exceptions import AUTHORIZATION_CONTEXT, ordered_content_digest, ordered_content_json
from .canonical import canonical_json, sha256_hex
from .envelope import SUSPICIOUS_PROVIDER_RESPONSE_REASONS
from .logging import log_event
from .observability import current_request_id
from .quarantine_findings import ScanLocation, quarantine_scan_findings
from .review_capture import contains_credentials
from .security_models import SafetyResult

if TYPE_CHECKING:
    from .policy import RouterPolicy

logger = logging.getLogger(__name__)


def log_blocked_aggregate(writer_id: str, scan: SafetyResult) -> None:
    # The logging contract keeps only vocabulary values, never matched content.
    findings = list(
        dict.fromkeys(
            (finding.reason, finding.detector or finding.matched) for finding in scan.findings
        )
    )
    for reason, detector in findings:
        log_event(
            logger,
            "warning",
            "recall_aggregate_blocked",
            request_id=current_request_id(),
            operation="recall",
            outcome="degraded",
            route_class="memory",
            writer_id=writer_id,
            reason=reason,
            detector=detector,
        )


def blocked_content_key(
    policy: RouterPolicy,
    scope: tuple[str, str, str, str | None],
    payload: dict[str, Any],
    scan: SafetyResult,
    scanner_policy: Callable[[], str],
) -> str | None:
    writer_id, source, reason, bank_id = scope
    if any(finding.reason == "span_limit" for finding in scan.findings):
        return None
    if contains_credentials(payload, getattr(policy.hindsight, "api_key", None)):
        return None
    context = payload.get("context", {})
    if context.get("credential_bearing"):
        return None
    if len(canonical_json(payload).encode()) > getattr(
        getattr(policy.store, "limits", None), "max_item_bytes", 1_048_576
    ):
        return None
    authorization = AUTHORIZATION_CONTEXT.get()
    if authorization is None:
        writer = policy.registry.writers.get(writer_id)
        if writer is None:
            return None
        authorization = {"legacy_writer": writer.model_dump(mode="json")}
    return sha256_hex(
        canonical_json(
            {
                "principal": writer_id,
                "source": source,
                "reason": reason,
                "bank": bank_id,
                "payload_sha256": ordered_content_digest(payload),
                "authorization": authorization,
                "scanner_policy": scanner_policy(),
                "findings": [
                    {
                        "matched": f.matched,
                        "reason": f.reason,
                        "detector": f.detector,
                        "hits": list(f.hits),
                    }
                    for f in scan.findings
                ],
            }
        )
    )


async def capture_blocked_content(
    policy: RouterPolicy,
    scope: tuple[str, str, str, str | None],
    payload: dict[str, Any],
    scan: SafetyResult | None,
    scanner_policy: Callable[[], str],
    *,
    location: ScanLocation | None = None,
) -> bool:
    """Store the blocked content with its findings as one reviewable item.

    Return False when the router cannot store the content. The caller then records
    a security event, so the block always leaves a record.
    """
    writer_id, source, reason, bank_id = scope
    try:
        limit = next(
            (
                finding
                for finding in (scan.findings if scan else ())
                if finding.reason == "span_limit"
            ),
            None,
        )
        if limit is not None:
            policy._log_degradation(
                "blocked_content_capture_unavailable",
                {
                    "writer_id": writer_id,
                    "security_category": reason,
                    "error_kind": "scan-limit",
                    "detector": limit.matched,
                },
            )
            return False
        context = payload.get("context", {})
        if contains_credentials(payload, getattr(policy.hindsight, "api_key", None)) or context.get(
            "credential_bearing"
        ):
            policy._log_degradation(
                "blocked_content_capture_unavailable",
                {
                    "writer_id": writer_id,
                    "security_category": reason,
                    "error_kind": "provider-credentials",
                },
            )
            return False
        exception_key = (
            policy.blocked_content_key(writer_id, source, reason, bank_id, payload, scan)
            if scan is not None
            else None
        )
        if reason in {
            "recalled_suspicious_aggregate",
            "recalled_suspicious_supplemental",
            *SUSPICIOUS_PROVIDER_RESPONSE_REASONS,
        }:
            evidence = payload.get("response", payload.get("entry"))
            if (
                reason == "recalled_suspicious_supplemental"
                and payload.get("entry_key") is not None
            ):
                evidence = {payload["entry_key"]: evidence}
            if contains_credentials(evidence, getattr(policy.hindsight, "api_key", None)):
                policy._log_degradation(
                    "blocked_content_capture_unavailable",
                    {
                        "writer_id": writer_id,
                        "security_category": reason,
                        "error_kind": "provider-credentials",
                    },
                )
                return False
        review_banks = context.get("bank_ids", [bank_id] if bank_id is not None else [])
        await policy.quarantine_security_event(
            {
                "writerId": writer_id,
                "source": source,
                "kind": "blocked_content",
                "sourceContentSha256": exception_key,
                # One reviewable item per exact decision; repeats refresh it.
                **({"dedupeKey": f"blocked-content:{exception_key}"} if exception_key else {}),
                "reviewBanks": review_banks,
                "reason": reason,
                "bankId": bank_id,
                "payload": {
                    **payload,
                    "ordered_payload_json": ordered_content_json(payload),
                    "principal_id": writer_id,
                    "authorization_scope": {"bank_id": bank_id, "source": source},
                    "decision_scope": "exact_content_and_context"
                    if exception_key
                    else "classification_only",
                    "policy": scanner_policy(),
                },
                "scanFindings": quarantine_scan_findings(scan, location),
            }
        )
    except Exception as exc:
        policy._log_degradation(
            "blocked_content_capture_unavailable",
            {"writer_id": writer_id, "security_category": reason},
            exc,
        )
        return False
    return True
