"""Preview and confirm the masked version of a held write.

The router masks the exact plaintext again for each request. The reviewer confirms
the digest of the masked body, so the stored text is the text of the preview.
"""

from __future__ import annotations

import hmac
import re
from typing import Any

from .errors import HttpError
from .quarantine_findings import ScanLocation
from .repository import REVIEW_SIDE_EFFECT_COMPLETED
from .scan_executor import mask_request, scan_request
from .validation import parse_retain_body

_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_MASKABLE_REASONS = frozenset({"suspicious_content", "scan_incomplete"})


def parse_masked_sha256(body: dict[str, Any]) -> str:
    value = body.get("masked_sha256")
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise HttpError(400, "invalid_request", "masked_sha256 must be a lowercase SHA-256 hex")
    return value


def assert_maskable(item: dict[str, Any]) -> None:
    if item["kind"] != "retain_request" or item.get("reason") not in _MASKABLE_REASONS:
        raise HttpError(
            409, "invalid_review_action", "only a write held for its content can be masked"
        )
    if item["status"] == REVIEW_SIDE_EFFECT_COMPLETED:
        # The write is already in Hindsight; a mask cannot change what it stored.
        raise HttpError(
            409, "invalid_review_action", "the write is complete; finalize the original approval"
        )


def mask_incomplete() -> HttpError:
    return HttpError(
        409, "mask_incomplete", "the masked content still has findings, so the item stays held"
    )


async def preview_mask(item: dict[str, Any], payload: object) -> dict[str, Any]:
    if not isinstance(payload, dict) or payload.get("action") != "retain":
        raise HttpError(
            409, "invalid_quarantine_payload", "masking requires a retain request payload"
        )
    writer_id = item.get("writer_id")
    masked = await mask_request(parse_retain_body(payload.get("body")), writer_id=writer_id)
    scan = await scan_request(masked.body, operation="retain", writer_id=writer_id)
    return {
        "would_pass": scan.safe,
        "masked_sha256": masked.sha256,
        "counts": masked.counts,
        "replacements": masked.replacements,
        # What a mask does not solve; matched text goes only to the caller with the plaintext.
        "remaining_findings": ScanLocation("retain", "/body", masked.body).findings(scan),
    }


async def confirmed_mask(
    body: dict[str, Any], writer_id: str, expected_sha256: str
) -> tuple[dict[str, Any], dict[str, int]]:
    masked = await mask_request(body, writer_id=writer_id)
    if not masked.counts:
        raise HttpError(409, "mask_not_applicable", "no value in this item can be masked")
    if not hmac.compare_digest(masked.sha256, expected_sha256):
        raise HttpError(
            409, "mask_changed", "the masked content differs from the preview; preview it again"
        )
    return masked.body, masked.counts
