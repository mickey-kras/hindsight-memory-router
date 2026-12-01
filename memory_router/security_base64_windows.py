"""Windowed Base64 checks for fields over the split-Base64 part limit."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from collections.abc import Iterable, Iterator
from typing import Literal

from . import security_base64 as b64
from .security_provenance import ReviewedText, slice_text

MAX_TRAILING_CHARS = 64
SourceKind = Literal["field", "leading", "trailing"]
MAX_TRAILING_STARTS = 8


def _text_span(value: str, parts: list[re.Match[str]], first: int, last: int) -> str:
    begin, end = parts[first].start(), parts[last].end()
    return slice_text(value, begin, end) if isinstance(value, ReviewedText) else value[begin:end]


def _overlap_scan_exhausted(parts: list[re.Match[str]], *, deadline: float | None) -> bool:
    """Whether a chain exceeds the overlap or the scan runs out of time."""
    chain = ""
    start = 0
    for index, match in enumerate(parts):
        if index % 64 == 0 and deadline is not None and b64._monotonic() >= deadline:
            return True
        part = match.group(0)
        if not chain:
            start = index
        advanced, decodable = b64._advance_base64_prefix(chain, part)
        if chain and advanced == part:
            start = index
        if decodable and index - start + 1 > b64.MAX_SPLIT_BASE64_WINDOW_OVERLAP:
            return True
        chain = advanced
    return False


def _field_parts(value: str, *, deadline: float | None) -> tuple[list[re.Match[str]], bool]:
    """Return a field's Base64-alphabet parts; ([], True) once the deadline passes."""
    parts: list[re.Match[str]] = []
    for index, match in enumerate(b64._BASE64_PARTS.finditer(value), start=1):
        if index % 1_024 == 0 and deadline is not None and b64._monotonic() >= deadline:
            return [], True
        if not b64._base64_part_is_label(value, match):
            parts.append(match)
    return parts, False


def _long_field_parts(
    value: str, *, deadline: float | None
) -> tuple[list[re.Match[str]], bool] | None:
    """Return the parts of a field over MAX_SPLIT_BASE64_FIELDS parts; None if shorter."""
    parts, timed_out = _field_parts(value, deadline=deadline)
    if timed_out:
        return [], True
    if len(parts) <= b64.MAX_SPLIT_BASE64_FIELDS:
        return None
    return parts, _overlap_scan_exhausted(parts, deadline=deadline)


def _possible_text_edge(sample: str) -> bool:
    """Can this bounded slice lie inside a Base64-encoded UTF-8 stream?

    The neighboring field can supply the beginning of a Base64 quantum or UTF-8
    character. Check each quantum alignment and allow an incomplete character at
    either end. Invalid interior bytes rule out that alignment.
    """
    for offset in range(4):
        chunk = sample[offset:]
        try:
            raw = base64.b64decode(chunk[: len(chunk) // 4 * 4], validate=True)
        except binascii.Error:
            continue
        start = 0
        while start < min(len(raw), 3) and raw[start] & 0xC0 == 0x80:
            start += 1
        try:
            codecs.utf_8_decode(raw[start:], "strict", False)
        except UnicodeDecodeError:
            continue
        return True
    return False


def _trailing_fragments(value: str, parts: list[re.Match[str]]) -> tuple[list[str], bool]:
    """Plausible Base64 suffixes that end a field after prose, as a payload's first piece.

    Every suffix start within MAX_TRAILING_CHARS is checked on its own: viability is not
    kept while prepending parts ("ub3Jl" is not viable, "aWdub3Jl" is). Empty when the
    whole field is a viable Base64 prefix: it then joins the next field itself.
    """
    if len(parts) < 2 or (
        len(parts) <= b64.MAX_SPLIT_BASE64_FIELDS
        and b64._viable_base64_prefix("".join(match.group(0) for match in parts))
    ):
        return [], False
    suffix = ""
    starts: list[int] = []
    exhausted = False
    for index in range(len(parts) - 1, -1, -1):
        part = parts[index].group(0)
        # Padding can only end the piece: an independently encoded one ("aWdub3JlIA==").
        if "=" in part and index != len(parts) - 1:
            break
        if len(part) + len(suffix) > MAX_TRAILING_CHARS:
            exhausted = _possible_text_edge(
                (part[-MAX_TRAILING_CHARS:] + suffix)[-MAX_TRAILING_CHARS:]
            )
            break
        suffix = part + suffix
        viable = (
            b64._decode_base64_fragment(suffix) is not None
            if "=" in suffix
            else b64._viable_base64_prefix(suffix)
        )
        if len(suffix) >= 4 and viable and b64._plausible_base64_fragment(suffix):
            starts.append(index)
    fragments = [
        _text_span(value, parts, start, len(parts) - 1) for start in starts[-MAX_TRAILING_STARTS:]
    ]
    return fragments, exhausted or len(starts) > MAX_TRAILING_STARTS


def _leading_fragments(value: str, parts: list[re.Match[str]]) -> tuple[list[str], bool]:
    """Plausible Base64 prefixes that start a field before prose, as a payload's last piece.

    Empty when the whole field is a viable Base64 prefix: it then joins the earlier field.
    """
    if len(parts) < 2 or (
        len(parts) <= b64.MAX_SPLIT_BASE64_FIELDS
        and b64._viable_base64_prefix("".join(match.group(0) for match in parts))
    ):
        return [], False
    prefix = ""
    ends: list[int] = []
    exhausted = False
    for index, match in enumerate(parts):
        part = match.group(0)
        if len(prefix) + len(part) > MAX_TRAILING_CHARS:
            exhausted |= _possible_text_edge(
                (prefix + part[:MAX_TRAILING_CHARS])[:MAX_TRAILING_CHARS]
            )
            break
        prefix += part
        if len(prefix) >= 4 and b64._plausible_base64_fragment(prefix):
            if len(ends) < MAX_TRAILING_STARTS:
                ends.append(index)
            elif _possible_text_edge(prefix):
                exhausted = True
        if "=" in part:
            break
    return [_text_span(value, parts, 0, end) for end in ends], exhausted


def _base64_sources(
    fields: Iterable[tuple[str, str, bool]], *, deadline: float | None
) -> Iterator[tuple[str, bool, SourceKind]]:
    """Yield (text, exhausted, kind) per field; a long field yields its first and last
    window. A field that starts or ends in Base64 parts next to prose also yields those
    parts ("leading" before the field, "trailing" after it), so a payload split across
    the field boundary is reassembled.
    """
    previous_start = False
    previous_tail_limit = False
    for _, canonical, _ in fields:
        parts, timed_out = _field_parts(canonical, deadline=deadline)
        if timed_out:
            yield "", True, "field"
            continue
        heads, head_exhausted = _leading_fragments(canonical, parts)
        tails, tail_exhausted = _trailing_fragments(canonical, parts)
        # An omitted edge needs an opposite piece. A lone field cannot form a seam.
        whole = (
            "".join(part.group(0) for part in parts)
            if len(parts) <= b64.MAX_SPLIT_BASE64_FIELDS
            else ""
        )
        edge_exhausted = (head_exhausted and previous_start) or (
            previous_tail_limit
            and (
                head_exhausted
                or bool(heads)
                or bool(whole and _possible_text_edge(whole[:MAX_TRAILING_CHARS]))
            )
        )
        previous_start = (
            tail_exhausted
            or bool(tails)
            or bool(
                whole
                and (b64._viable_base64_prefix(whole) or b64._lossy_viable_base64_prefix(whole))
            )
        )
        previous_tail_limit = tail_exhausted
        for leading in heads:
            yield leading, False, "leading"
        if len(parts) <= b64.MAX_SPLIT_BASE64_FIELDS:
            yield canonical, edge_exhausted, "field"
        else:
            last = len(parts) - 1
            exhausted = _overlap_scan_exhausted(parts, deadline=deadline)
            head = _text_span(canonical, parts, 0, b64.MAX_SPLIT_BASE64_FIELDS - 1)
            yield head, exhausted or edge_exhausted, "field"
            tail = _text_span(canonical, parts, last - b64.MAX_SPLIT_BASE64_FIELDS + 1, last)
            yield tail, False, "field"
        for trailing in tails:
            yield trailing, False, "trailing"


def _recover_windowed_edge_fragments(
    value: str, *, deadline: float | None
) -> tuple[tuple[str, ...], bool]:
    long_field = _long_field_parts(value, deadline=deadline)
    if long_field is None:
        return b64._recover_base64_edge_fragments(value, deadline=deadline)
    parts, fail_closed = long_field
    if not parts:
        return (), True
    step = b64.MAX_SPLIT_BASE64_RECOVERY_WINDOW - b64.MAX_SPLIT_BASE64_WINDOW_OVERLAP
    found: dict[str, None] = {}
    # The windows of one field share MAX_SPLIT_BASE64_WINDOW_BUDGETS elimination budgets.
    budget = b64._RecoveryBudget(scale=b64.MAX_SPLIT_BASE64_WINDOW_BUDGETS)
    for first in range(0, len(parts) - b64.MAX_SPLIT_BASE64_WINDOW_OVERLAP, step):
        if deadline is not None and b64._monotonic() >= deadline:
            return tuple(found), True
        last = min(first + b64.MAX_SPLIT_BASE64_RECOVERY_WINDOW, len(parts)) - 1
        window = _text_span(value, parts, first, last)
        recovered, window_fail_closed = b64._recover_base64_edge_fragments(
            window, deadline=deadline, budget=budget
        )
        # Each window also gets the normalization checks of a field within the part limit.
        fragment, window_exhausted = b64._normalized_base64_fragment(window, deadline=deadline)
        fail_closed |= window_fail_closed or window_exhausted
        fail_closed |= fragment is not None and b64._alphabet_separator_split_is_suspicious(
            fragment
        )
        found.update(dict.fromkeys(recovered))
    return tuple(found), fail_closed
