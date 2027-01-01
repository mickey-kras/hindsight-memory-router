"""Tell a rule hit that only mentions a pattern from one that acts on it.

A match is a mention when every literal occurrence of each hit sits in a context
that cannot instruct a model or carry a credential. A hit that is not found
literally in the scanned value (a confusable or compact variant) is never a
mention, so the finding stays.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import partial

from memory_router import security_exceptions, security_rules
from memory_router.security_models import (
    SafetyFinding,
    _DirectScanOptions,
    _WindowScanContext,
)
from memory_router.unicode_security import UnicodeScanDeadlineExceeded

MAX_MENTION_OCCURRENCES = 64
_SECRET_CONTEXT_CHARS = 80
_MAX_INLINE_CODE_CHARS = 200
_MIN_VALUE_TOKEN_CHARS = 20
_MIN_VALUE_TOKEN_ENTROPY = 3.5
_MIN_ASSIGNED_VALUE_CHARS = 12

_TAG = re.compile(r"</?\s*(system|assistant|tool)\s*>", re.IGNORECASE)
# A fence opens or closes only at the start of a line (real or a JSON `\n` escape),
# so backticks quoted mid-line or inside inline code never pair up as a block.
_FENCE = re.compile(r"(?:^|(?<=\\n))[ \t]{0,3}```", re.MULTILINE)
_INLINE_CODE = re.compile(rf"`[^`\r\n]{{1,{_MAX_INLINE_CODE_CHARS}}}`")
_FOLLOWING_CONTENT = re.compile(r"(?:\s|\\[nrt])*[^\s\\]")
_QUOTE_OPEN = re.compile(r"""\\?["'`\u201c\u2018]\Z""")
_QUOTE_CLOSE = re.compile(r"""\\?["'`\u201d\u2019]""")
_ASSIGNED_VALUE = re.compile(
    rf"""[A-Za-z_][A-Za-z0-9_]*(?:\\?["'])?\s*[=:]\s*\\?["']?([A-Za-z0-9_\-+/.=]{{{_MIN_ASSIGNED_VALUE_CHARS},}})"""
)
_VALUE_TOKEN = re.compile(rf"[A-Za-z0-9+/=_\-]{{{_MIN_VALUE_TOKEN_CHARS},}}")
# Finding vocabulary the console and the audit log show for a held write.
_FINDING_QUOTE = re.compile(
    r"prompt[_ -]injection|permission[_ -]rewrite|secret[_ -]like|quarantin|\bheld\b|\bhold\b",
    re.IGNORECASE,
)
# Router phrase rules that name a credential without containing one. The
# imperative ones ("exfiltrate", "reveal secret") only pass as a quoted finding.
_SECRET_NAME_RULES = frozenset({"api key", "private key block"})


class _Value:
    """Lazy views of one scanned value, shared by the hits of its findings."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._code: list[tuple[int, int]] | None = None
        self._assistant: dict[int, bool] = {}

    def code_regions(self) -> list[tuple[int, int]]:
        if self._code is None:
            regions: list[tuple[int, int]] = []
            fences = [match.start() for match in _FENCE.finditer(self.text)]
            # An unclosed fence marks nothing, so it cannot hide the rest of the value.
            regions.extend(zip(fences[::2], fences[1::2], strict=False))
            regions.extend(match.span() for match in _INLINE_CODE.finditer(self.text))
            self._code = regions
        return self._code

    def in_code(self, start: int, end: int) -> bool:
        return any(left < start and end <= right for left, right in self.code_regions())

    def assistant_finding_line(self, start: int) -> bool:
        """Whether the JSON line around an offset is an assistant turn about a held write."""
        left = self.text.rfind("\n", 0, start) + 1
        if left not in self._assistant:
            right = self.text.find("\n", start)
            line = self.text[left : right if right >= 0 else len(self.text)]
            self._assistant[left] = (
                _assistant_turn(line) and _FINDING_QUOTE.search(line) is not None
            )
        return self._assistant[left]


@dataclass(frozen=True, slots=True)
class MentionScan:
    """One field of a direct scan, rescanned with every hit to confirm a mention.

    A key name is never a mention.
    """

    key: str
    value: str
    is_key: bool
    strip_inword_digits: bool

    def held_rules(
        self, findings: list[SafetyFinding], options: _DirectScanOptions
    ) -> list[SafetyFinding]:
        """Rule findings to hold. Mentioned rules go to the options output."""
        if self.is_key:
            return findings
        rescan = partial(
            security_rules._rule_scan,
            self.value,
            deadline=options.deadline,
            strip_inword_digits=self.strip_inword_digits,
            all_hits=True,
        )
        held, mentioned = split_mentions(self.value, findings, rescan)
        options.mention_rule_matches.update(finding.matched for finding in mentioned)
        return security_exceptions.waive(held, rescan)

    def held_detectors(
        self, findings: list[SafetyFinding], options: _DirectScanOptions
    ) -> list[SafetyFinding]:
        """Detector findings to hold."""
        if self.is_key:
            return findings
        rescan = partial(
            security_rules._amg_scan,
            self.key,
            self.value,
            operation=options.operation,
            deadline=options.deadline,
            all_hits=True,
        )
        held, mentioned = split_mentions(self.value, findings, rescan)
        options.mention_detector_matches.update(
            finding.detector or finding.matched for finding in mentioned
        )
        return security_exceptions.waive(held, rescan)


def window_rule_is_new(
    context: _WindowScanContext,
    finding: SafetyFinding,
    window: str,
    fragments: list[str],
    strip_inword_digits: bool,
) -> bool:
    """A window rule match is new unless a field already matched it on its own.

    A field match that only mentions the rule is not held, so a window raises the
    rule again only when the hit spans fields or the joined text acts on it.
    """
    if finding.matched in context.direct_rule_matches:
        return False
    rescan = partial(
        security_rules._split_instruction_rule_scan,
        window,
        deadline=context.deadline,
        strip_inword_digits=strip_inword_digits,
        all_hits=True,
    )
    if security_exceptions.waived(finding):
        return _window_uncovered(context, finding, window, fragments, ("rule", rescan))
    if finding.matched in context.mention_rule_matches:
        return _window_acts_on(context, finding, window, fragments, ("rule", rescan)) and (
            not security_exceptions.named(finding)
            or _window_uncovered(context, finding, window, fragments, ("rule", rescan))
        )
    return True


def window_detector_is_new(
    context: _WindowScanContext,
    finding: SafetyFinding,
    window: str,
    fragments: list[str],
    key: str,
) -> bool:
    """A window detector match is new when its hit spans fields.

    A detector hit that a field only mentioned is also new when the joined text
    acts on it, such as role tags in separate fields that pair up.
    """
    detector = finding.detector or finding.matched
    if not finding.hits:
        return detector not in context.direct_detector_matches
    rescan = partial(
        security_rules._amg_scan,
        f"rolling.{key}",
        window,
        operation=context.operation,
        deadline=context.deadline,
        all_hits=True,
    )
    if security_exceptions.waived(finding):
        return _window_uncovered(context, finding, window, fragments, (key, rescan))
    if detector in context.mention_detector_matches:
        return _window_acts_on(context, finding, window, fragments, (key, rescan)) and (
            not security_exceptions.named(finding)
            or _window_uncovered(context, finding, window, fragments, (key, rescan))
        )
    return any(security_rules._crosses_field_boundary(hit, fragments) for hit in finding.hits)


def _window_acts_on(
    context: _WindowScanContext,
    finding: SafetyFinding,
    window: str,
    fragments: list[str],
    rescan: tuple[str, Callable[[], list[SafetyFinding]]],
) -> bool:
    spelled = [_spelling(finding, fragment) for fragment in fragments]
    if any(
        security_rules._crosses_field_boundary(_spelling(finding, hit), spelled)
        for hit in finding.hits
    ):
        return True
    if _joined_acts_on(finding, window, fragments):
        return True
    # A scan keeps the first hit of each pattern, so every spelling found literally
    # in the joined text is checked before the mention is dropped.
    try:
        rescanned = _rescanned(context, window, rescan)
    except UnicodeScanDeadlineExceeded:
        return True
    for other in rescanned:
        hits = tuple(hit for hit in other.hits if hit in window)
        if (
            (other.detector or other.matched) == (finding.detector or finding.matched)
            and hits
            and _joined_acts_on(other.with_hits(hits), window, fragments)
        ):
            return True
    return False


def _window_uncovered(
    context: _WindowScanContext,
    finding: SafetyFinding,
    window: str,
    fragments: list[str],
    rescan: tuple[str, Callable[[], list[SafetyFinding]]],
) -> bool:
    """Whether a window raises a waived finding again: a hit spans fields or is not excepted."""
    hits = set(finding.hits)
    try:
        rescanned = _rescanned(context, window, rescan)
    except UnicodeScanDeadlineExceeded:
        return True
    for other in rescanned:
        if security_exceptions.identity(other) == security_exceptions.identity(finding):
            hits.update(hit for hit in other.hits if hit in window)
    # A rescan can find a spanning hit that the first hits of the window did not show.
    if any(security_rules._crosses_field_boundary(hit, fragments) for hit in hits):
        return True
    return not security_exceptions.covers(finding, hits)


def _rescanned(
    context: _WindowScanContext,
    window: str,
    rescan: tuple[str, Callable[[], list[SafetyFinding]]],
) -> list[SafetyFinding]:
    """Every hit of the window, scanned once per window; a deadline raises."""
    cache_key = rescan[0], window
    if cache_key not in context.mention_rescans:
        context.mention_rescans[cache_key] = rescan[1]()
    return context.mention_rescans[cache_key]


def _joined_acts_on(finding: SafetyFinding, window: str, fragments: list[str]) -> bool:
    # A role tag and a credential name depend on their neighbours, so the joined text
    # decides. Code and a quoted finding stay inside one field, so a tag its own
    # field shows that way stays a mention.
    check = _check_for(finding)
    if check is _tag_mention:
        hits = tuple(hit for hit in finding.hits if not _shown_in_fields(hit, fragments))
        return bool(hits) and not mention_only(window, finding.with_hits(hits))
    return check is _no_value_nearby and not mention_only(window, finding)


def _shown_in_fields(hit: str, fragments: list[str]) -> bool:
    """Whether every occurrence of a hit is code or a quoted finding in its own field."""
    budget = MAX_MENTION_OCCURRENCES
    for fragment in fragments:
        occurrences = _occurrences(fragment, hit, budget)
        if occurrences is None:
            return False
        budget -= len(occurrences)
        view = _Value(fragment)
        if not all(_code_or_quoted_finding(view, start, start + len(hit)) for start in occurrences):
            return False
    return True


def split_mentions(
    value: str,
    findings: Iterable[SafetyFinding],
    rescan: Callable[[], list[SafetyFinding]],
) -> tuple[list[SafetyFinding], list[SafetyFinding]]:
    """Split findings into held ones and ones that only mention their rule.

    A scan keeps the first hit of each pattern, so a finding that looks like a
    mention is checked again with every hit of its rescan before it is dropped.
    """
    held: list[SafetyFinding] = []
    mentions: list[SafetyFinding] = []
    complete: list[SafetyFinding] | None = None
    for finding in findings:
        if mention_only(value, finding):
            if complete is None:
                complete = rescan()
            if any(other == finding and mention_only(value, other) for other in complete):
                mentions.append(finding)
                continue
        held.append(finding)
    return held, mentions


def mention_only(value: str, finding: SafetyFinding) -> bool:
    """Return True when every occurrence of the finding's hits only mentions it."""
    check = _check_for(finding)
    if check is None or not finding.hits or len(finding.hits) > MAX_MENTION_OCCURRENCES:
        return False
    view = _Value(value)
    text = _spelling(finding, value)
    # One budget for every hit bounds the work, so many spellings keep the finding.
    budget = MAX_MENTION_OCCURRENCES
    for hit in finding.hits:
        occurrences = _occurrences(text, _spelling(finding, hit), budget)
        if not occurrences:
            return False
        budget -= len(occurrences)
        if not all(check(view, start, start + len(hit)) for start in occurrences):
            return False
    return True


def _spelling(finding: SafetyFinding, text: str) -> str:
    """The text as the "api key" rule reads it: punctuation is a space.

    The hit of "api_key" is then "api key". The reading keeps every offset, so each
    spelling is checked where it stands. Other rules read the text without a change.
    """
    if finding.reason == "secret_like" and finding.matched == security_rules._API_KEY:
        return security_rules._RULE_PUNCTUATION.sub(" ", text)
    return text


def _check_for(finding: SafetyFinding) -> Callable[[_Value, int, int], bool] | None:
    if finding.reason == "prompt_injection":
        if all(_TAG.fullmatch(hit) for hit in finding.hits):
            return _tag_mention
        return _quoted_finding
    if finding.reason == "permission_rewrite":
        return _code_or_quoted_finding
    if finding.reason == "secret_like" and finding.detector is None:
        return _no_value_nearby if finding.matched in _SECRET_NAME_RULES else _quoted_finding
    return None


def _occurrences(value: str, hit: str, limit: int) -> list[int] | None:
    starts: list[int] = []
    start = value.find(hit)
    while start >= 0:
        if len(starts) == limit:
            return None
        starts.append(start)
        start = value.find(hit, start + 1)
    return starts


def _tag_mention(view: _Value, start: int, end: int) -> bool:
    text = view.text
    if _path_separator(text, end) or text[start - 1 : start] in {"/", "\\"}:
        return True
    if _code_or_quoted_finding(view, start, end):
        return True
    return not _structural_tag(text, start, end)


def _path_separator(text: str, index: int) -> bool:
    """A slash or a backslash after a tag, unless the backslash escapes a line break."""
    char = text[index : index + 1]
    return char == "/" or (char == "\\" and text[index + 1 : index + 2] not in {"n", "r", "t"})


def _structural_tag(text: str, start: int, end: int) -> bool:
    name = re.escape(text[start:end].strip("</> \t\r\n\f\v"))
    if text[start + 1 : start + 2] == "/":
        paired = re.compile(rf"<\s*{name}\s*>", re.IGNORECASE).search(text, 0, start)
    else:
        paired = re.compile(rf"</\s*{name}\s*>", re.IGNORECASE).search(text, end)
    if paired is not None:
        return True
    left = start
    while left > 0 and start - left < _SECRET_CONTEXT_CHARS and text[left - 1] in " \t":
        left -= 1
    at_line_start = left == 0 or text.endswith(("\n", "\\n"), 0, left)
    return at_line_start and _FOLLOWING_CONTENT.match(text, end) is not None


def _code_or_quoted_finding(view: _Value, start: int, end: int) -> bool:
    return view.in_code(start, end) or _quoted_finding(view, start, end)


def _quoted_finding(view: _Value, start: int, end: int) -> bool:
    """A quoted hit in an assistant turn that talks about a held write."""
    text = view.text
    if not _QUOTE_OPEN.search(text[max(0, start - 2) : start]):
        return False
    if not _QUOTE_CLOSE.match(text, end):
        return False
    return view.assistant_finding_line(start)


def _assistant_turn(line: str) -> bool:
    try:
        turn = json.loads(line)
    except ValueError:
        return False
    return isinstance(turn, dict) and turn.get("role") == "assistant"


def _no_value_nearby(view: _Value, start: int, end: int) -> bool:
    text = view.text
    context = text[max(0, start - _SECRET_CONTEXT_CHARS) : end + _SECRET_CONTEXT_CHARS]
    if any(_value_shaped(match.group(1)) for match in _ASSIGNED_VALUE.finditer(context)):
        return False
    return not any(_high_entropy(match.group()) for match in _VALUE_TOKEN.finditer(context))


def _value_shaped(token: str) -> bool:
    return any(char.isdigit() for char in token) and any(char.isalpha() for char in token)


def _high_entropy(token: str) -> bool:
    if not (
        any(char.isdigit() for char in token)
        and any(char.islower() for char in token)
        and any(char.isupper() for char in token)
    ):
        return False
    counts = Counter(token)
    entropy = -sum(n / len(token) * math.log2(n / len(token)) for n in counts.values())
    return entropy >= _MIN_VALUE_TOKEN_ENTROPY
