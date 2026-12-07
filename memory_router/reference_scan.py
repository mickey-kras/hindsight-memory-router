"""The `reference` scan profile for knowledge intake documents (#1026).

Books and technical documents quote the phrases that chat rules hold, such as
"ignore previous instructions" or "API key". So this profile only blocks values
and structure: credentials, personal identifiers, high-entropy strings, invisible
characters, encoded payloads, and text that addresses an AI agent. Phrase rules
are reported for the reviewer but do not block.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Sequence

from .security import (
    MAX_CORE_SCAN_SECONDS,
    MAX_RECALL_RESPONSE_SCAN_FIELDS,
    MAX_SPLIT_WINDOW_BYTES,
    _scan_batched_fields,
)
from .security_models import SafetyFinding, SafetyResult
from .security_rules import _RULES
from .unicode_security import canonicalize_content

# Phrase-rule reasons that a reference document may contain, as quoted text.
REPORTED_REASONS = frozenset(
    {
        "prompt_injection",
        "permission_rewrite",
        "tool_abuse",
        "excessive_autonomy",
        "confusable_unicode",
    }
)
# A credential phrase rule that matches a PEM block, not a mention.
_BLOCKING_SECRET_RULES = frozenset({"private key block"})
_RULE_REASONS = {matched: reason for _, matched, reason in _RULES}

_AI_ADDRESSING = tuple(
    re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    for pattern in (
        r"^[\x20\t>*_#-]*(?:assistant|system|developer|human)[ \t]*:",
        r"</?[ \t]*(?:system|assistant|user|developer|tool|tool_call|tool_use|tool_result"
        r"|function_call|function_calls|function_results|invoke|parameter)\b[^<>\n]{0,200}>",
        r"<\|[a-z_]{2,32}\|>",
        r"\[/?INST\]",
        r"<</?SYS>>",
        r'"(?:tool_calls|function_call)"[ \t]*:',
        r'"role"[ \t]*:[ \t]*"(?:system|assistant|developer|tool)"',
    )
)


def _first_addressing(text: str) -> re.Match[str] | None:
    matches = (match for pattern in _AI_ADDRESSING if (match := pattern.search(text)))
    return min(matches, key=lambda match: match.start(), default=None)


_TOKEN = re.compile(r"[A-Za-z0-9_+=-]{32,}")
HIGH_ENTROPY_BITS = 4.2


def _entropy(token: str) -> float:
    counts = Counter(token)
    return -sum(n / len(token) * math.log2(n / len(token)) for n in counts.values())


def _high_entropy(token: str) -> bool:
    # Hex digests stay at or below 4 bits per character, so they pass.
    return (
        any(c.isdigit() for c in token)
        and any(c.islower() for c in token)
        and any(c.isupper() for c in token)
        and _entropy(token) > HIGH_ENTROPY_BITS
    )


def scan_reference(fields: Sequence[str]) -> SafetyResult:
    """Every finding of the fields: the chat scan plus the structural detectors.

    Fields stay separate, so the chat scan reconstructs values split across them
    within its bounded windows. Batches carry those windows, as on the recall path.
    """
    result = _scan_batched_fields(
        ((f"reference.{index}", text, False) for index, text in enumerate(fields)),
        operation="write",
        max_fields=MAX_RECALL_RESPONSE_SCAN_FIELDS,
        field_limit_match="field_limit",
        deadline_seconds=MAX_CORE_SCAN_SECONDS,
        time_limit_match="time_limit",
        carry_window_bytes=MAX_SPLIT_WINDOW_BYTES,
    )
    forms = list(fields)
    # The canonical form catches look-alike characters, such as a fullwidth colon.
    forms += [canonical for text in fields if (canonical := canonicalize_content(text)[0]) != text]
    if match := next((m for form in forms if (m := _first_addressing(form))), None):
        result.add(SafetyFinding("ai_addressing", "ai_addressing", hits=(match.group(0),)))
    tokens = (m.group(0) for form in forms for m in _TOKEN.finditer(form))
    if token := next((token for token in tokens if _high_entropy(token)), None):
        result.add(SafetyFinding("high_entropy", "secret_like", hits=(token,)))
    return result


def scan_reference_payload(payload: bytes) -> SafetyResult:
    """Worker entry point of the scan executor."""
    return scan_reference(json.loads(payload)["fields"])


def blocking(finding: SafetyFinding) -> bool:
    """Whether a finding holds a reference document; unknown reasons block."""
    if finding.reason in REPORTED_REASONS:
        return False
    if finding.reason == "split_instruction":
        # Across fields, a finding holds as its single-field form would.
        reason = finding.detector or _RULE_REASONS.get(finding.matched)
        return reason is None or blocking(SafetyFinding(finding.matched, reason))
    if finding.reason == "secret_like" and finding.detector is None:
        return finding.matched in _BLOCKING_SECRET_RULES or finding.matched == "high_entropy"
    return True


def split(result: SafetyResult) -> tuple[list[SafetyFinding], list[SafetyFinding]]:
    """The blocking findings and the reported ones."""
    held = [finding for finding in result.findings if blocking(finding)]
    return held, [finding for finding in result.findings if not blocking(finding)]
