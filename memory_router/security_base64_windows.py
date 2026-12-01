"""Windowed Base64 checks for fields over the split-Base64 part limit."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from . import security_base64 as b64
from .security_provenance import ReviewedText, slice_text

MAX_TRAILING_CHARS = 64
MAX_TRAILING_STARTS = 8


def _text_span(value: str, parts: list[re.Match[str]], first: int, last: int) -> str:
    begin, end = parts[first].start(), parts[last].end()
    return slice_text(value, begin, end) if isinstance(value, ReviewedText) else value[begin:end]


def _chain_exceeds_window_overlap(parts: list[re.Match[str]]) -> bool:
    """Whether a decodable part chain is too long to lie wholly inside one window."""
    chain = ""
    start = 0
    for index, match in enumerate(parts):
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
    return parts, _chain_exceeds_window_overlap(parts)


def _trailing_fragments(value: str, parts: list[re.Match[str]]) -> list[str]:
    """Plausible Base64 suffixes that end a field after prose, as a payload's first piece.

    Every suffix start within MAX_TRAILING_CHARS is checked on its own: viability is not
    kept while prepending parts ("ub3Jl" is not viable, "aWdub3Jl" is). Empty when the
    whole field is a viable Base64 prefix: it then joins the next field itself.
    """
    if len(parts) < 2 or (
        len(parts) <= b64.MAX_SPLIT_BASE64_FIELDS
        and b64._viable_base64_prefix("".join(match.group(0) for match in parts))
    ):
        return []
    suffix = ""
    starts: list[int] = []
    for index in range(len(parts) - 1, -1, -1):
        part = parts[index].group(0)
        if "=" in part or len(part) + len(suffix) > MAX_TRAILING_CHARS:
            break
        suffix = part + suffix
        if (
            len(suffix) >= 4
            and b64._viable_base64_prefix(suffix)
            and b64._plausible_base64_fragment(suffix)
        ):
            starts.append(index)
    return [
        _text_span(value, parts, start, len(parts) - 1) for start in starts[-MAX_TRAILING_STARTS:]
    ]


def _base64_sources(
    fields: Iterable[tuple[str, str, bool]], *, deadline: float | None
) -> Iterator[tuple[str, bool, bool]]:
    """Yield (text, exhausted, trailing) per field; a long field yields its first and last
    window. A field that ends in Base64 parts after prose also yields those parts, marked
    trailing, so a payload that starts there and continues in the next field is reassembled.
    """
    for _, canonical, _ in fields:
        parts, timed_out = _field_parts(canonical, deadline=deadline)
        if timed_out:
            yield "", True, False
            continue
        if len(parts) <= b64.MAX_SPLIT_BASE64_FIELDS:
            yield canonical, False, False
        else:
            last = len(parts) - 1
            exhausted = _chain_exceeds_window_overlap(parts)
            yield _text_span(canonical, parts, 0, b64.MAX_SPLIT_BASE64_FIELDS - 1), exhausted, False
            tail = _text_span(canonical, parts, last - b64.MAX_SPLIT_BASE64_FIELDS + 1, last)
            yield tail, False, False
        for trailing in _trailing_fragments(canonical, parts):
            yield trailing, False, True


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
    windows = [
        _text_span(
            value, parts, first, min(first + b64.MAX_SPLIT_BASE64_RECOVERY_WINDOW, len(parts)) - 1
        )
        for first in range(0, max(len(parts) - b64.MAX_SPLIT_BASE64_WINDOW_OVERLAP, 1), step)
    ]
    found: dict[str, None] = {}
    # The windows of one field share MAX_SPLIT_BASE64_WINDOW_BUDGETS elimination budgets.
    budget = b64._RecoveryBudget(scale=b64.MAX_SPLIT_BASE64_WINDOW_BUDGETS)
    for window in windows:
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
