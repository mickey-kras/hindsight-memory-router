"""Scoped false-positive exceptions applied inside one retain scan.

An exception names a finding category, a rule, and the SHA-256 of one literal
excerpt for one writer, so no held text is stored in the clear. A finding is
waived only when every hit of its rule in the scanned value is an excerpt that
an active exception names. Credential categories are never
waived. The scan records which exceptions it used, so the caller can count them.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace

from memory_router.canonical import sha256_hex
from memory_router.security_models import SafetyFinding

# Only rules that match instructions or tags can be waived, never a credential.
WAIVABLE_REASONS = frozenset({"prompt_injection", "permission_rewrite"})
MAX_EXCERPT_CHARS = 200
# The rule of an exception from a detector finding, whose label is matched text.
DETECTOR_RULE = "detector"


@dataclass(frozen=True, slots=True)
class ScanException:
    exception_id: str
    category: str
    rule: str
    excerpt_sha256: str

    def names(self, finding: SafetyFinding) -> bool:
        # A detector repeats a rule hit at the same place, so a rule exception names
        # it too; the excerpt digests still decide.
        if finding.reason not in WAIVABLE_REASONS or self.category != finding.reason:
            return False
        if self.rule == DETECTOR_RULE:
            return finding.detector is not None
        return finding.detector is not None or self.rule == finding.matched


@dataclass(slots=True)
class _ScanState:
    exceptions: tuple[ScanException, ...]
    used: set[str] = field(default_factory=set)
    waived: set[tuple[str, str]] = field(default_factory=set)

    def names_any(self, finding: SafetyFinding) -> bool:
        return any(exception.names(finding) for exception in self.exceptions)


_STATE: ContextVar[_ScanState | None] = ContextVar("scan_exceptions", default=None)


@contextmanager
def applied(exceptions: Iterable[ScanException]) -> Iterator[set[str]]:
    """Apply exceptions to the scans in this block and yield the ids they used."""
    state = _ScanState(tuple(exceptions))
    token = _STATE.set(state)
    try:
        yield state.used
    finally:
        _STATE.reset(token)


def identity(finding: SafetyFinding) -> tuple[str, str]:
    return ("detector", finding.detector) if finding.detector else ("rule", finding.matched)


def waive(
    findings: list[SafetyFinding], rescan: Callable[[], list[SafetyFinding]]
) -> list[SafetyFinding]:
    """Drop the findings that active exceptions cover and record the exceptions used.

    A scan keeps the first hit of each pattern, so the value is rescanned with
    every hit before a finding is dropped.
    """
    state = _STATE.get()
    if state is None or not any(state.names_any(finding) for finding in findings):
        return findings
    held: list[SafetyFinding] = []
    complete = rescan()
    for finding in findings:
        others = (o.hits for o in complete if identity(o) == identity(finding))
        hits = tuple(dict.fromkeys(finding.hits + tuple(hit for o in others for hit in o)))
        if not covers(finding, hits):
            # The reviewer sees every hit, so the next exception can name the rest.
            held.append(replace(finding, hits=hits) if state.names_any(finding) else finding)
            continue
        state.waived.add(identity(finding))
    return held


def waived(finding: SafetyFinding) -> bool:
    """Whether a field scan already waived this finding's rule."""
    state = _STATE.get()
    return state is not None and identity(finding) in state.waived


def named(finding: SafetyFinding) -> bool:
    """Whether an active exception names the rule of this finding."""
    state = _STATE.get()
    return state is not None and state.names_any(finding)


def covers(finding: SafetyFinding, hits: Iterable[str]) -> bool:
    """Whether exceptions cover every hit; the exceptions that do are recorded as used."""
    state = _STATE.get()
    hits = set(hits)
    if state is None or not hits:
        return False
    named = [exception for exception in state.exceptions if exception.names(finding)]
    excepted = {exception.excerpt_sha256 for exception in named}
    # A hit at the end of a field can take the space of the field join with it.
    digests = {
        digest if digest in excepted else sha256_hex(hit.strip())
        for hit, digest in ((hit, sha256_hex(hit)) for hit in hits)
    }
    if not digests <= excepted:
        return False
    state.used.update(e.exception_id for e in named if e.excerpt_sha256 in digests)
    return True
