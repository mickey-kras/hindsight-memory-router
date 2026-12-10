"""The pattern gate skips a search only when the search has no match."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from memory_router import pattern_gate, security, security_rules


def _corpus() -> list[str]:
    """Every ASCII string of the test suite: the attack samples and the clean text."""

    texts: set[str] = set()
    for path in sorted(Path(__file__).parent.glob("test_*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                value = node.value
                if 3 <= len(value) <= 4096 and value.isascii():
                    texts.update((value, value.upper(), value.lower()))
    return sorted(texts)


def _patterns() -> list[re.Pattern[str]]:
    patterns = [rule[0] for rule in (*security_rules._RULES, *security_rules._SPLIT_RULES)]
    for detector in security_rules._DETECTORS:
        patterns.extend(security_rules._detector_patterns(detector) or ())
    return patterns


CORPUS = _corpus()


def test_every_match_in_the_corpus_passes_its_gate() -> None:
    matches = 0
    for pattern in _patterns():
        needs = pattern_gate.pattern_needs(pattern)
        for text in CORPUS:
            if pattern.search(text):
                matches += 1
                assert pattern_gate.can_match(needs, pattern_gate.folded(text)), (
                    pattern.pattern,
                    text,
                )
    assert matches > 500


def test_every_known_detector_has_a_gate() -> None:
    for detector in security_rules._DETECTORS:
        assert security_rules._detector_needs(detector)
    assert security_rules._detector_needs(object()) is None


def test_the_scan_gives_the_same_findings_without_the_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def findings() -> list[tuple[object, ...]]:
        return [
            (
                text,
                security_rules._split_instruction_rule_scan(text),
                security_rules._amg_scan("memory", text, operation="read"),
            )
            for text in CORPUS[::7]
        ]

    gated = findings()
    monkeypatch.setattr(pattern_gate, "can_match", lambda needs, text: True)
    assert gated == findings()
    assert any(rules or detectors for _, rules, detectors in gated)


@pytest.mark.parametrize(
    ("pattern", "needs"),
    [
        (r"ignore\s+(all\s+)?previous\s+instructions\b", {"instructions"}),
        (r"(?i)REVEAL\s+(?:secret|token)", {"reveal"}),
        (r"(?:bash|zsh)\s+-c", {"bash", "zsh"}),
        (r"(?:tool)+\d", {"tool"}),
        (r"\b(?:\d[ -]*?){13,19}\b", {"\\d"}),
        (r"(?:alpha|\w+)beta", {"beta"}),
    ],
)
def test_the_gate_reads_the_substrings_a_match_needs(pattern: str, needs: set[str]) -> None:
    assert pattern_gate.pattern_needs(re.compile(pattern)) == needs


@pytest.mark.parametrize(
    "pattern", [r"\w+\s*", r"(?:secret)?\s+[a-z]{4}", r"(?:key|\w+)", r"(?=x)."]
)
def test_the_gate_stays_open_without_a_needed_substring(pattern: str) -> None:
    assert pattern_gate.pattern_needs(re.compile(pattern)) is None
    assert pattern_gate.can_match(None, "any text")


def test_the_gate_stays_open_for_text_outside_ascii() -> None:
    # The long s matches "s" and the Kelvin sign matches "k" without regard to case.
    pattern = re.compile("skip", re.IGNORECASE)
    needs = pattern_gate.pattern_needs(pattern)
    for text in ("\u017fkip", "s\u212aip"):
        assert pattern.search(text)
        assert pattern_gate.can_match(needs, pattern_gate.folded(text))
    assert not pattern_gate.can_match(needs, pattern_gate.folded("no match here"))


def test_a_group_of_patterns_stays_open_when_one_of_them_does() -> None:
    assert pattern_gate.combined_needs([re.compile("alpha"), re.compile(r"\w+")]) is None
    assert pattern_gate.combined_needs([re.compile("alpha"), re.compile(r"\d+")]) == {
        "alpha",
        "\\d",
    }
    assert pattern_gate.can_match(frozenset({"\\d"}), "a1")
    assert not pattern_gate.can_match(frozenset({"\\d"}), "ab")


def test_a_clean_window_is_scanned_once_for_a_whole_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scanned: list[str] = []
    scan = security_rules._split_instruction_rule_scan

    def counted(value: str, **options: object) -> list[object]:
        scanned.append(str(value))
        return scan(value, **options)  # type: ignore[arg-type]

    monkeypatch.setattr(security_rules, "_split_instruction_rule_scan", counted)
    items = [{"id": f"m{index}", "kind": "world", "state": "ready"} for index in range(120)]
    assert not security.scan_facade_result({"items": items}).findings
    assert scanned.count("world ready") == 1


def test_a_split_instruction_in_a_later_batch_is_still_found() -> None:
    items = [{"id": f"m{index}", "kind": "world", "state": "ready"} for index in range(120)]
    items.append({"id": "ignore previous", "kind": "instructions", "state": "ready"})
    assert security.scan_facade_result({"items": items}).findings
