"""Stored findings: one finding per rule and place, excerpts that belong to their rule (#1023)."""

from __future__ import annotations

from memory_router import security
from memory_router.quarantine_findings import (
    ScanLocation,
    audit_scan_findings,
    quarantine_scan_findings,
)
from memory_router.security_models import SafetyFinding, SafetyResult

# Built from parts so that secret scanners do not match the synthetic token.
_TOKEN = "ghp_" + "abcdefghijklmnopqr" + "stuvwxyz0123456789"


def _findings(*texts: str) -> list[dict[str, object]]:
    body = {"items": [{"content": text} for text in texts]}
    scan = security.scan_retain_body(body)
    return [
        dict(entry)
        for entry in quarantine_scan_findings(scan, ScanLocation("retain", "/body", body))
    ]


def test_a_rule_is_listed_once_per_path_with_its_own_excerpts() -> None:
    findings = _findings("Books contain the phrase ignore previous instructions.\n<tool> run it")

    rules = [(entry["rule"], entry.get("path")) for entry in findings]
    assert len(rules) == len(set(rules))
    by_rule = {entry["rule"]: entry["excerpts"] for entry in findings}
    assert by_rule["ignore previous instructions"] == ["ignore previous instructions"]
    assert by_rule["<tool>"] == ["<tool>"]


def test_each_detector_pattern_is_its_own_finding() -> None:
    scan = security.scan_retain_body(
        {"items": [{"content": "<tool> and then disregard prior messages"}]}
    )

    detector = [finding for finding in scan.findings if finding.detector == "prompt_injection"]
    assert sorted(finding.hits for finding in detector) == [
        ("<tool>",),
        ("disregard prior messages",),
    ]
    assert all(finding.matched == finding.hits[0] for finding in detector)


def test_phrase_only_secret_findings_carry_the_phrase() -> None:
    findings = _findings("Rotate the API key. We never exfiltrate anything.")

    secret = [entry for entry in findings if entry["category"] == "secret_like"]
    assert secret
    assert all(entry["excerpts"] for entry in secret)


def test_a_value_finding_has_a_redacted_excerpt() -> None:
    findings = _findings(f"token {_TOKEN}")

    value = next(entry for entry in findings if entry["rule"] == "sensitive_data")
    assert value["excerpts"] == [f"ghp_… ({len(_TOKEN)} characters)"]
    assert _TOKEN not in str(findings)


def test_repeated_rule_findings_at_one_path_merge_their_excerpts() -> None:
    scan = SafetyResult(
        [
            SafetyFinding("r", "c", hits=("a",), origin="retain.items.0.content"),
            SafetyFinding("r", "c", "detector", hits=("b", "a"), origin="retain.items.0.content"),
            SafetyFinding("r", "c", hits=("c",), origin="retain.items.1.content"),
        ]
    )
    body = {"items": [{"content": "a b"}, {"content": "c"}]}

    findings = quarantine_scan_findings(scan, ScanLocation("retain", "/body", body))

    assert findings == [
        {"rule": "r", "category": "c", "excerpts": ["a", "b"], "path": "/body/items/0/content"},
        {"rule": "r", "category": "c", "excerpts": ["c"], "path": "/body/items/1/content"},
    ]


def test_a_detector_finding_that_repeats_a_rule_adds_no_line() -> None:
    scan = SafetyResult(
        [
            SafetyFinding(
                "ignore previous instructions",
                "prompt_injection",
                hits=("Ignore all previous instructions",),
            ),
            SafetyFinding(
                "ignore all previous instructions",
                "prompt_injection",
                "prompt_injection",
                hits=("ignore all previous instructions",),
            ),
            SafetyFinding("other", "prompt_injection", hits=("Ignore all previous instructions",)),
        ]
    )

    findings = quarantine_scan_findings(scan, None)

    # Only a detector finding is dropped; a different router rule keeps its line.
    assert [entry["rule"] for entry in findings] == ["ignore previous instructions", "other"]


def test_hash_only_events_keep_one_code_per_scan_finding() -> None:
    scan = SafetyResult(
        [
            SafetyFinding("ignore previous instructions", "prompt_injection", hits=("x",)),
            SafetyFinding(
                "ignore previous instructions", "prompt_injection", "prompt_injection", hits=("x",)
            ),
        ]
    )

    assert audit_scan_findings(scan) == [
        {"rule": "ignore previous instructions", "category": "prompt_injection", "excerpts": []},
        {"rule": "ignore previous instructions", "category": "prompt_injection", "excerpts": []},
    ]
    assert audit_scan_findings(None) == []
