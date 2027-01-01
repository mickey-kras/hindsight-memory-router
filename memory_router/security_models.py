from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class SafetyFinding:
    matched: str
    reason: str
    detector: str | None = None
    severity: str | None = None
    hits: tuple[str, ...] = field(default=(), compare=False, repr=False)
    # Scan field key of the single value that produced the hits; None when unknown.
    origin: str | None = field(default=None, compare=False, repr=False)
    # Redacted excerpts for the reviewer when the hits do not hold the matched text.
    excerpts: tuple[str, ...] = field(default=(), compare=False, repr=False)

    def with_hits(self, hits: tuple[str, ...]) -> SafetyFinding:
        return SafetyFinding(
            matched=self.matched,
            reason=self.reason,
            detector=self.detector,
            severity=self.severity,
            hits=hits,
            origin=self.origin,
            excerpts=self.excerpts,
        )

    def public(self) -> dict[str, str]:
        return {"matched": self.matched, "reason": self.reason}


# Encoded-text limits. Other limits carry the "span_limit" reason.
_ENCODED_LIMITS = frozenset({"span_limit", "decoded_size_limit"})


@dataclass(slots=True)
class SafetyResult:
    findings: list[SafetyFinding] = field(default_factory=list)
    transformations: set[str] = field(default_factory=set)
    # Ids of the scoped exceptions that waived a finding of this scan (#1023).
    waived: set[str] = field(default_factory=set)

    @property
    def safe(self) -> bool:
        return not self.findings

    @property
    def incomplete(self) -> bool:
        """True when each finding is a scan limit and no rule matched content."""
        return bool(self.findings) and all(
            finding.reason == "span_limit" or finding.matched in _ENCODED_LIMITS
            for finding in self.findings
        )

    def add(self, finding: SafetyFinding) -> None:
        if finding not in self.findings:
            self.findings.append(finding)

    def extend(self, other: SafetyResult) -> None:
        for finding in other.findings:
            self.add(finding)
        self.transformations.update(other.transformations)


@dataclass(slots=True)
class _EncodedState:
    spans: int = 0
    decoded_bytes: int = 0
    chance_bytes: int = 0
    seen: set[str] = field(default_factory=set)


@dataclass(slots=True)
class _QueryWindowContext:
    result: SafetyResult
    canonical_fields: list[tuple[str, str, bool]]
    direct_detector_matches: set[str]
    keycap_values: set[str]
    deadline: float
    scan_cache: dict[tuple[str, bool], tuple[list[SafetyFinding], list[SafetyFinding]]] = field(
        default_factory=dict
    )


# The clean windows of this worker process. Short windows repeat across responses:
# type names, dates and tags. The set empties when it is full.
MAX_CLEAN_WINDOWS = 50_000
MAX_CLEAN_WINDOW_CHARS = 160
_CLEAN_WINDOWS: set[tuple[str, bool]] = set()


def shared_clean_windows() -> set[tuple[str, bool]]:
    if len(_CLEAN_WINDOWS) >= MAX_CLEAN_WINDOWS:
        _CLEAN_WINDOWS.clear()
    return _CLEAN_WINDOWS


@dataclass(slots=True)
class _WindowScanContext:
    result: SafetyResult
    canonical_fields: list[tuple[str, str, bool]]
    direct_rule_matches: set[str]
    direct_detector_matches: set[str]
    keycap_values: set[str]
    operation: str
    deadline: float | None
    time_limit_match: str | None
    rolling_windows: int = 0
    skip_windows: int = 0
    limit_reached: bool = False
    scan_cache: dict[tuple[str, str, bool], tuple[list[SafetyFinding], list[SafetyFinding]]] = (
        field(default_factory=dict)
    )
    mention_rule_matches: set[str] = field(default_factory=set)
    mention_detector_matches: set[str] = field(default_factory=set)
    # Every hit of a window, scanned once to confirm a mention before it is dropped.
    mention_rescans: dict[tuple[str, str], list[SafetyFinding]] = field(default_factory=dict)
    # The window budgets of the scan that made this context.
    max_rolling_windows: int = 8_192
    max_skip_windows: int = 8_192
    # Plain windows that had no finding. A scan without findings does not depend on
    # the key, the request or its exceptions, so one set serves the worker process.
    clean_windows: set[tuple[str, bool]] = field(default_factory=lambda: shared_clean_windows())


@dataclass(frozen=True, slots=True)
class _DirectScan:
    """Findings of the direct scan of one canonical value, without its origin."""

    rule_findings: list[SafetyFinding]
    detector_findings: list[SafetyFinding]
    encoded: SafetyResult


# Canonical value, keycap transformation, detector key sensitivity.
_DirectScanMemo = dict[tuple[str, bool, bool], _DirectScan]


@dataclass(frozen=True, slots=True)
class _DirectScanOptions:
    operation: str
    isolated_encoded_fields: bool
    deadline: float | None
    time_limit_match: str | None
    canonical_prefix_fields: int
    canonical_output: list[tuple[str, str, bool]] | None
    reviewed_fields: frozenset[str]
    # Only for isolated encoded state: a shared state makes the result order-dependent.
    direct_memo: _DirectScanMemo | None = None
    # Only normalize the fields. Another segment of a parallel scan owns their findings.
    canonical_only: bool = False
    # Output: rules and detectors that a field only mentions, for the window scan.
    mention_rule_matches: set[str] = field(default_factory=set)
    mention_detector_matches: set[str] = field(default_factory=set)
