"""Scan findings stored inside the encrypted quarantine object.

Excerpts hold matched text, so they never leave the encrypted object: no log,
metric, metadata column or public response reads them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import NotRequired, TypedDict

from .security_models import SafetyResult

MAX_SCAN_FINDINGS = 32
MAX_FINDING_EXCERPTS = 8
MAX_EXCERPT_CHARS = 200
MAX_EXCERPT_TOTAL_CHARS = 16_384
MAX_FINDING_LABEL_CHARS = 200
MAX_FINDING_PATH_CHARS = 2_048
# Bounds the search for a JSON pointer when payload keys contain dots.
_MAX_RESOLVE_STEPS = 4_096


class QuarantineScanFinding(TypedDict):
    rule: str
    category: str
    path: NotRequired[str]
    excerpts: list[str]


@dataclass(frozen=True, slots=True)
class ScanLocation:
    """Where a scanned value sits inside the quarantine payload.

    ``field_prefix`` is the scanner's field key for the scanned value, ``pointer``
    its JSON pointer in the payload, and ``value`` the scanned value itself.
    """

    field_prefix: str
    pointer: str
    value: object

    def findings(self, scan: SafetyResult | None) -> list[QuarantineScanFinding]:
        return quarantine_scan_findings(scan, self)


def quarantine_scan_findings(
    scan: SafetyResult | None, location: ScanLocation | None
) -> list[QuarantineScanFinding]:
    if scan is None:
        return []
    findings: list[QuarantineScanFinding] = []
    budget = MAX_EXCERPT_TOTAL_CHARS
    for finding in scan.findings:
        path = (
            _pointer(location, finding.origin)
            if location is not None and finding.origin is not None
            else None
        )
        rule = finding.matched[:MAX_FINDING_LABEL_CHARS]
        category = finding.reason[:MAX_FINDING_LABEL_CHARS]
        hits = finding.hits or finding.excerpts
        same = _same_rule(findings, rule, category, path)
        if (
            same is None
            and finding.detector is not None
            and _covered(findings, category, path, hits)
        ):
            # A detector finding that repeats a router rule at the same place adds no line.
            continue
        if same is None and len(findings) == MAX_SCAN_FINDINGS:
            continue
        excerpts = _excerpts(hits, budget, same["excerpts"] if same is not None else [])
        budget -= sum(len(excerpt) for excerpt in excerpts)
        if same is not None:
            same["excerpts"].extend(excerpts)
            continue
        entry: QuarantineScanFinding = {"rule": rule, "category": category, "excerpts": excerpts}
        if path is not None:
            entry["path"] = path
        findings.append(entry)
    return findings


def _same_rule(
    findings: list[QuarantineScanFinding], rule: str, category: str, path: str | None
) -> QuarantineScanFinding | None:
    """The stored finding of the same rule at the same place: one rule is one line."""
    return next(
        (
            entry
            for entry in findings
            if (entry["rule"], entry["category"], entry.get("path")) == (rule, category, path)
        ),
        None,
    )


def _covered(
    findings: list[QuarantineScanFinding], category: str, path: str | None, hits: Iterable[str]
) -> bool:
    """True when another finding of the category at this place already shows each hit."""
    wanted = {hit.casefold() for hit in hits}
    return bool(wanted) and any(
        entry["category"] == category
        and entry.get("path") == path
        and wanted <= {excerpt.casefold() for excerpt in entry["excerpts"]}
        for entry in findings
    )


def audit_scan_findings(scan: SafetyResult | None) -> list[QuarantineScanFinding]:
    """Findings for a hash-only security event: rule and category, no matched text and no path.

    The event holds a digest in place of the blocked content, so an excerpt or a
    pointer would add content that the event does not keep.
    """
    if scan is None:
        return []
    # One code per scan finding: the event payload lists the same findings in the same order.
    return [
        {
            "rule": finding.matched[:MAX_FINDING_LABEL_CHARS],
            "category": finding.reason[:MAX_FINDING_LABEL_CHARS],
            "excerpts": [],
        }
        for finding in scan.findings[:MAX_SCAN_FINDINGS]
    ]


def _excerpts(hits: Iterable[str], budget: int, present: list[str]) -> list[str]:
    """Distinct, truncated excerpts, not in ``present``, that fit the remaining budget."""
    excerpts: list[str] = []
    for hit in hits:
        excerpt = hit[:MAX_EXCERPT_CHARS]
        if len(present) + len(excerpts) == MAX_FINDING_EXCERPTS or len(excerpt) > budget:
            break
        if excerpt and excerpt not in excerpts and excerpt not in present:
            excerpts.append(excerpt)
            budget -= len(excerpt)
    return excerpts


def _pointer(location: ScanLocation, origin: str) -> str | None:
    """Map a dotted scan field key to a JSON pointer, only when exactly one field matches."""
    if origin == location.field_prefix:
        rest: str | None = None
    elif origin.startswith(f"{location.field_prefix}."):
        rest = origin[len(location.field_prefix) + 1 :]
    else:
        return None
    if rest is not None and len(rest) > MAX_FINDING_PATH_CHARS:
        return None
    match = _unique_match(location.value, rest)
    if match is None:
        return None
    pointer = location.pointer + "".join(
        "/" + segment.replace("~", "~0").replace("/", "~1") for segment in match
    )
    return pointer if len(pointer) <= MAX_FINDING_PATH_CHARS else None


def _unique_match(root: object, rest: str | None) -> tuple[str, ...] | None:
    """Segments of the only scalar leaf that ``rest`` resolves to, else None."""
    matches: list[tuple[str, ...]] = []
    stack: list[tuple[object, str | None, tuple[str, ...]]] = [(root, rest, ())]
    steps = 0
    while stack and len(matches) < 2:
        value, remaining, segments = stack.pop()
        if remaining is None:
            if _is_scalar(value):
                matches.append(segments)
            continue
        # _splits yields one candidate per dot plus the whole remainder.
        steps += remaining.count(".") + 1
        if steps > _MAX_RESOLVE_STEPS:
            return None
        stack.extend(_children(value, remaining, segments))
    return matches[0] if len(matches) == 1 else None


def _is_scalar(value: object) -> bool:
    return isinstance(value, str) or (
        isinstance(value, int | float) and not isinstance(value, bool)
    )


def _children(
    value: object, remaining: str, segments: tuple[str, ...]
) -> Iterator[tuple[object, str | None, tuple[str, ...]]]:
    for segment, tail in _splits(remaining):
        child = _child(value, segment)
        if child is not _MISSING:
            yield child, tail, (*segments, segment)


def _splits(remaining: str) -> Iterator[tuple[str, str | None]]:
    # A dict key may itself contain dots, so every dot is a candidate boundary.
    yield remaining, None
    index = remaining.find(".")
    while index != -1:
        yield remaining[:index], remaining[index + 1 :]
        index = remaining.find(".", index + 1)


_MISSING = object()


def _child(value: object, segment: str) -> object:
    if isinstance(value, dict):
        return value.get(segment, _MISSING)
    if (
        isinstance(value, list)
        and segment.isascii()
        and segment.isdigit()
        and str(int(segment)) == segment
        and int(segment) < len(value)
    ):
        return value[int(segment)]
    return _MISSING


_FINDING_KEYS = QuarantineScanFinding.__required_keys__ | QuarantineScanFinding.__optional_keys__
_POINTER_ESCAPE = re.compile(r"~(?![01])")


def validate_scan_findings(value: object) -> list[QuarantineScanFinding]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_SCAN_FINDINGS:
        raise ValueError(f"scan_findings must be an array of 1 to {MAX_SCAN_FINDINGS} findings")
    return [_validate_finding(entry) for entry in value]


def _validate_finding(value: object) -> QuarantineScanFinding:
    if not isinstance(value, dict) or value.keys() - _FINDING_KEYS:
        raise ValueError("scan finding must be an object with known fields only")
    rule, category = value.get("rule"), value.get("category")
    if not (isinstance(rule, str) and len(rule) <= MAX_FINDING_LABEL_CHARS) or not (
        isinstance(category, str) and len(category) <= MAX_FINDING_LABEL_CHARS
    ):
        raise ValueError(
            f"scan finding rule and category must be strings of at most "
            f"{MAX_FINDING_LABEL_CHARS} characters"
        )
    excerpts = value.get("excerpts")
    if (
        not isinstance(excerpts, list)
        or len(excerpts) > MAX_FINDING_EXCERPTS
        or not all(
            isinstance(excerpt, str) and 1 <= len(excerpt) <= MAX_EXCERPT_CHARS
            for excerpt in excerpts
        )
        or len(set(excerpts)) != len(excerpts)
    ):
        raise ValueError(
            f"scan finding excerpts must be at most {MAX_FINDING_EXCERPTS} distinct strings "
            f"of 1 to {MAX_EXCERPT_CHARS} characters"
        )
    finding: QuarantineScanFinding = {"rule": rule, "category": category, "excerpts": excerpts}
    if "path" in value:
        path = value["path"]
        if not (
            isinstance(path, str)
            and len(path) <= MAX_FINDING_PATH_CHARS
            and (not path or path.startswith("/"))
            and not _POINTER_ESCAPE.search(path)
        ):
            raise ValueError("scan finding path must be a JSON pointer")
        finding["path"] = path
    return finding
