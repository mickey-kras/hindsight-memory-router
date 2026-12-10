"""Skip a regular expression when the text cannot contain a match.

Each pattern gets a set of plain substrings. Every match of the pattern has at
least one of them. A text without any of them has no match, so the search does
not run. The gate never changes a result: when it cannot prove that a search is
empty, the search runs.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache
from importlib import import_module
from typing import Any

# The parser of the standard library has no public name and no type stubs.
_constants: Any = import_module("re._constants")
_parser: Any = import_module("re._parser")

_DIGIT = "\\d"
_ASCII_DIGIT = re.compile(r"\d", re.ASCII)
_REPEATS = (_constants.MAX_REPEAT, _constants.MIN_REPEAT, _constants.POSSESSIVE_REPEAT)


def _weight(needs: frozenset[str]) -> int:
    return 0 if _DIGIT in needs else min(map(len, needs))


def _digit_class(value: Any) -> bool:
    return bool(value) and all(
        entry == (_constants.CATEGORY, _constants.CATEGORY_DIGIT) for entry in value
    )


def _needs(sequence: Iterable[tuple[Any, Any]]) -> frozenset[str] | None:  # NOSONAR
    """Substrings of which every match of the sequence has at least one."""

    best: frozenset[str] | None = None
    run: list[str] = []

    def offer(needs: frozenset[str] | None) -> None:
        nonlocal best
        if needs and (best is None or _weight(needs) > _weight(best)):
            best = needs

    def flush() -> None:
        if run:
            offer(frozenset({"".join(run)}))
            run.clear()

    for operator, value in sequence:
        if operator is _constants.LITERAL and value < 128:
            run.append(chr(value).lower())
            continue
        flush()
        if operator is _constants.SUBPATTERN:
            offer(_needs(value[3]))
        elif operator is _constants.ATOMIC_GROUP:
            offer(_needs(value))
        elif operator is _constants.BRANCH:
            parts = [_needs(branch) for branch in value[1]]
            if all(parts):
                offer(frozenset().union(*(part for part in parts if part)))
        elif operator in _REPEATS and value[0] >= 1:
            offer(_needs(value[2]))
        elif operator is _constants.IN and _digit_class(value):
            offer(frozenset({_DIGIT}))
    flush()
    return best


@lru_cache(maxsize=512)
def pattern_needs(pattern: re.Pattern[str]) -> frozenset[str] | None:
    """Return the substrings of the pattern, or None when the gate stays open."""

    try:
        return _needs(_parser.parse(pattern.pattern, pattern.flags))
    except Exception:  # noqa: BLE001 - an unreadable pattern always runs.
        return None


def combined_needs(patterns: Iterable[re.Pattern[str]]) -> frozenset[str] | None:
    """Return the substrings of a group of patterns that run together."""

    combined: set[str] = set()
    for pattern in patterns:
        needs = pattern_needs(pattern)
        if needs is None:
            return None
        combined |= needs
    return frozenset(combined)


def folded(text: str) -> str | None:
    """Return the text in the form the gate reads, or None for an open gate.

    Case-insensitive patterns match some letters outside ASCII as ASCII letters.
    The gate reads only ASCII text, so those letters always run the search.
    """

    return text.lower() if text.isascii() else None


def can_match(needs: frozenset[str] | None, text: str | None) -> bool:
    """Return False only when no match is possible in the folded text."""

    if needs is None or text is None:
        return True
    for need in needs:
        if need == _DIGIT:
            if _ASCII_DIGIT.search(text):
                return True
        elif need in text:
            return True
    return False
