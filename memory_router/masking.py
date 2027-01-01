"""Replace secret values in a held retain with a label.

Only values are replaced: a card number, a key or token, a private key block, a
value next to the words "api key", and encoded text that the scan holds. A phrase
is never replaced, because the rest of its text would stay. The caller scans the
result again, so a value that this module does not find keeps the item held.
"""

from __future__ import annotations

import json
import re
import time
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, TypedDict

from agent_memory_guard.detectors import SensitiveDataDetector

from .canonical import canonical_json, sha256_hex
from .security_base64 import (
    _ASSIGNED_VALUE as _ENCODED_ASSIGNMENT,
)
from .security_base64 import (
    _BASE64_RUN,
    _JSON_WHITESPACE_ESCAPE,
    _looks_like_base64,
    _scan_encoded,
)
from .security_base64_shape import _hard_base64_signal, _labelled_digest, _ssh_public_key
from .security_mentions import (
    _ASSIGNED_VALUE,
    _SECRET_CONTEXT_CHARS,
    _VALUE_TOKEN,
    _high_entropy,
    _value_shaped,
)
from .security_models import SafetyResult, _EncodedState
from .security_rules import (
    _CARD_CONTEXT,
    _CARD_CONTEXT_RADIUS,
    _CARD_NUMBER,
    _DETECTORS,
    _ISO_DATE,
    _STRUCTURED_NUMBER,
    _luhn_valid,
    _masked,
)
from .unicode_security import UnicodeScanDeadlineExceeded

MAX_MASK_SECONDS = 10.0
MAX_LISTED_REPLACEMENTS = 100
MAX_PRIVATE_KEY_CHARS = 32_768
# The scan reads a value near the words "api key" up to this distance past its window.
MAX_NEAR_VALUE_CHARS = 1_024
_CONTEXT_CHARS = 40
_VALUE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-.")
# A hash or a public key with its label, and a value before "=", are not unreadable text.
_UNREADABLE = frozenset({"invalid_base64", "invalid_utf8"})

CARD = "card number"
ID_NUMBER = "ID number"
KEY = "key or token"
PRIVATE_KEY = "private key"
ENCODED = "encoded text"

# The scan reads punctuation as a space, so "X_API_KEY" and "api.key" name a key too.
_API_KEY_WORDS = re.compile(r"(?<![a-z0-9])api[\W_]?key(?![a-z0-9])", re.IGNORECASE)
# Without the dashes before the word: a pattern for them is slow on a long run of dashes.
_PRIVATE_KEY_MARKER = re.compile(r"(BEGIN|END) [A-Z ]{0,20}PRIVATE KEY(?: BLOCK)?-*")
# The rest of a token after the part that a pattern matched, so no tail stays.
_TOKEN_TAIL = re.compile(r"(?:[A-Za-z0-9_+/=-]|\.(?=[A-Za-z0-9_-]))*")
_ASSIGNED_NAME = re.compile(r"[A-Za-z_]\w*=(?=[^=])")
_DIGIT_RUN = re.compile(r"\d(?:[ -]*\d)*")
_UNICODE_ESCAPE = re.compile(r"u[0-9a-fA-F]{4}")
_SPECIAL_PATTERNS = frozenset({"credit_card", "ssn_us", "private_key_pem"})


class MaskReplacement(TypedDict):
    path: str
    label: str
    length: int
    # Masked text around the value, so the reviewer can find it.
    before: str
    after: str


@dataclass(frozen=True, slots=True)
class MaskedBody:
    body: dict[str, Any]
    counts: dict[str, int]
    replacements: list[MaskReplacement]

    @property
    def sha256(self) -> str:
        return sha256_hex(canonical_json(self.body))


@dataclass(frozen=True, slots=True)
class _Span:
    start: int
    end: int
    label: str


def mask_retain_payload(payload: bytes) -> MaskedBody:
    """Worker entry point: mask an encoded retain body."""
    return mask_retain_body(json.loads(payload))


def mask_retain_body(body: dict[str, Any]) -> MaskedBody:
    """A copy of the body with each secret value of its text fields replaced.

    Identifiers, tags and timestamps do not change: they route the write.
    """
    deadline = time.monotonic() + MAX_MASK_SECONDS
    counts: dict[str, int] = {}
    listed: list[MaskReplacement] = []

    def masked(value: object, path: str) -> object:
        if not isinstance(value, str):
            return value
        text, spans = _mask_text(value, deadline)
        for span in spans:
            counts[span.label] = counts.get(span.label, 0) + 1
        listed.extend(_listed(text, spans, path, MAX_LISTED_REPLACEMENTS - len(listed)))
        return text

    items = []
    for index, item in enumerate(body["items"]):
        copied = dict(item)
        for field in ("content", "context"):
            if field in copied:
                copied[field] = masked(copied[field], f"/items/{index}/{field}")
        metadata = copied.get("metadata")
        if isinstance(metadata, dict):
            copied["metadata"] = {
                key: masked(
                    value,
                    f"/items/{index}/metadata/{key.replace('~', '~0').replace('/', '~1')}",
                )
                for key, value in metadata.items()
            }
        items.append(copied)
    return MaskedBody({**body, "items": items}, counts, listed)


def _label(span: _Span) -> str:
    return f"[masked: {span.label}]"


def _mask_text(text: str, deadline: float) -> tuple[str, list[_Span]]:
    spans = _merged(
        [
            *_private_keys(text),
            *_cards(text),
            *_tokens(text),
            *_api_key_values(text),
            *_encoded_runs(text, deadline),
        ],
        text,
    )
    parts: list[str] = []
    position = 0
    for span in spans:
        parts.extend((text[position : span.start], _label(span)))
        position = span.end
    parts.append(text[position:])
    return "".join(parts), spans


def _listed(masked: str, spans: list[_Span], path: str, room: int) -> Iterator[MaskReplacement]:
    shift = 0
    for span in spans[: max(0, room)]:
        start = span.start + shift
        end = start + len(_label(span))
        shift += len(_label(span)) - (span.end - span.start)
        yield {
            "path": path,
            "label": span.label,
            "length": span.end - span.start,
            "before": masked[max(0, start - _CONTEXT_CHARS) : start],
            "after": masked[end : end + _CONTEXT_CHARS],
        }


def _merged(spans: list[_Span], text: str) -> list[_Span]:
    """Sorted spans without overlap. The longest part of an overlap gives the label."""
    merged: list[_Span] = []
    for span in sorted(spans, key=lambda span: (span.start, -span.end)):
        start = _after_escape(text, span.start)
        if start >= span.end:
            continue
        if merged and start < merged[-1].end:
            last = merged[-1]
            longest = max(last, span, key=lambda part: part.end - part.start)
            merged[-1] = _Span(last.start, max(last.end, span.end), longest.label)
            continue
        merged.append(_Span(start, span.end, span.label))
    return merged


def _after_escape(text: str, start: int) -> int:
    """Skip the letter of a JSON escape such as `\\n`, so a transcript stays valid JSON."""
    slashes = 0
    while start - slashes > 0 and text[start - slashes - 1] == "\\":
        slashes += 1
    if slashes % 2 == 0:
        return start
    return start + (5 if _UNICODE_ESCAPE.match(text, start) else 1)


def _private_keys(text: str) -> Iterator[_Span]:
    """Complete key blocks. A block without its end stays, so the item stays held."""
    begin: tuple[int, int] | None = None
    previous = 0
    for marker in _PRIVATE_KEY_MARKER.finditer(text):
        if marker.group(1) == "BEGIN":
            head = text[previous : marker.start()].rstrip(" \t").rstrip("-")
            begin = previous + len(head), marker.end()
        elif begin is not None:
            start, body = begin
            # A quote closes the string that holds the key, so the block is not one value.
            if (
                marker.end() - body <= MAX_PRIVATE_KEY_CHARS
                and '"' not in text[body : marker.start()]
            ):
                yield _Span(start, marker.end(), PRIVATE_KEY)
            begin = None
        previous = marker.end()


class _TokenTails:
    """The end of the token that continues at an offset.

    Many matches can be in one long token, so the last answer is kept.
    """

    def __init__(self, text: str) -> None:
        self._text = text
        self._start = self._end = -1

    def end(self, offset: int) -> int:
        if not self._start <= offset <= self._end:
            tail = _TOKEN_TAIL.match(self._text, offset)
            self._start, self._end = offset, tail.end() if tail else offset
        return self._end


def _sensitive_patterns() -> dict[str, re.Pattern[str]]:
    for detector in _DETECTORS:
        if isinstance(detector, SensitiveDataDetector):
            return dict(detector._patterns)
    raise RuntimeError("the sensitive-data detector is not configured")


def _tokens(text: str) -> Iterator[_Span]:
    tails = _TokenTails(text)
    for name, pattern in _sensitive_patterns().items():
        if name == "ssn_us":
            for match in pattern.finditer(text):
                yield _Span(*match.span(), ID_NUMBER)
        elif name not in _SPECIAL_PATTERNS:
            for match in pattern.finditer(text):
                yield _Span(match.start(), tails.end(match.end()), KEY)


def _cards(text: str) -> Iterator[_Span]:
    """Card numbers by the same test as the scan, with every digit group of the run."""
    visible = _STRUCTURED_NUMBER.sub(_masked, _ISO_DATE.sub(_masked, text))
    found: list[int] = []
    for pattern in (_CARD_NUMBER, _sensitive_patterns()["credit_card"]):
        for match in pattern.finditer(visible):
            hit = match.group(0).strip()
            around = text[
                max(0, match.start() - _CARD_CONTEXT_RADIUS) : match.end() + _CARD_CONTEXT_RADIUS
            ]
            if (
                not _CARD_NUMBER.fullmatch(hit)
                or _luhn_valid(re.sub(r"\D", "", hit))
                or _CARD_CONTEXT.search(around)
            ):
                found.append(match.start())
    if not found:
        return
    runs = [match.span() for match in _DIGIT_RUN.finditer(visible)]
    starts = [start for start, _ in runs]
    for index in sorted({bisect_right(starts, offset) - 1 for offset in found}):
        if index >= 0:
            yield _Span(*runs[index], CARD)


def _api_key_windows(text: str) -> list[tuple[int, int]]:
    """The text around the words "api key". Windows that touch are one window."""
    windows: list[tuple[int, int]] = []
    for match in _API_KEY_WORDS.finditer(text):
        start = max(0, match.start() - _SECRET_CONTEXT_CHARS)
        end = match.end() + _SECRET_CONTEXT_CHARS
        if windows and start <= windows[-1][1]:
            windows[-1] = windows[-1][0], end
        else:
            windows.append((start, end))
    return windows


def _values_of(part: str) -> Iterator[tuple[int, int]]:
    """Assigned or random text, by the same test as the scan."""
    for match in _ASSIGNED_VALUE.finditer(part):
        if _value_shaped(match.group(1)):
            yield match.span(1)
    for match in _VALUE_TOKEN.finditer(part):
        if _high_entropy(match.group()):
            yield match.span()


def _name_length(part: str, left: int, right: int) -> int:
    """The length of an ordinary name with its "=", so the mask replaces the value only."""
    name = _ASSIGNED_NAME.match(part, left, right)
    return len(name.group()) if name and not _value_shaped(name.group()) else 0


def _api_key_values(text: str) -> Iterator[_Span]:
    """Values that keep the words "api key" held."""
    tails = _TokenTails(text)
    for start, end in _api_key_windows(text):
        # A value can start before the window or end after it.
        first = start
        while first > max(0, start - MAX_NEAR_VALUE_CHARS) and text[first - 1] in _VALUE_CHARS:
            first -= 1
        part = text[first : end + MAX_NEAR_VALUE_CHARS]
        for left, right in _values_of(part):
            if first + left < end and first + right > start:
                skip = _name_length(part, left, right)
                yield _Span(first + left + skip, tails.end(first + right), KEY)


def _encoded_runs(text: str, deadline: float) -> Iterator[_Span]:
    """Encoded runs that the scan holds on their own: unreadable, too large, or unsafe."""
    verdicts: dict[str, frozenset[str]] = {}
    # The replacement has the length of the escape, so the offsets do not move.
    readable = _JSON_WHITESPACE_ESCAPE.sub("  ", text)
    for match in _BASE64_RUN.finditer(readable):
        run = match.group(0)
        if run not in verdicts:
            if time.monotonic() >= deadline:
                raise UnicodeScanDeadlineExceeded
            verdicts[run] = _held_encoded(run, deadline)
        held = verdicts[run]
        if held and held <= _UNREADABLE and _expected_binary(readable, match):
            continue
        if held:
            yield _Span(*match.span(), ENCODED)


def _expected_binary(text: str, match: re.Match[str]) -> bool:
    return (
        _ENCODED_ASSIGNMENT.match(text, match.end()) is not None
        or _labelled_digest(text, match)
        or _ssh_public_key(text, match)
    )


def _held_encoded(run: str, deadline: float) -> frozenset[str]:
    if not (_hard_base64_signal(run) or _looks_like_base64(run)):
        return frozenset()
    result = SafetyResult()
    _scan_encoded(result, "content", run, "write", _EncodedState(), deadline=deadline)
    return frozenset(
        finding.matched for finding in result.findings if finding.reason == "encoded_payload"
    )
