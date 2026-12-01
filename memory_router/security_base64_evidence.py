"""Readable-text evidence for split Base64 payloads hidden among poison parts."""

from __future__ import annotations

import re

from . import security_base64 as b64
from .security_rules import _rule_scan
from .unicode_security import canonicalize_content

# A run of ASCII text that a junk prefix cannot hide.
ASCII_TEXT_RUN = re.compile(r"[A-Za-z\s]{16}")
MIN_LONG_READABLE_CHARS = 12
MAX_TRACKED_CHAINS = 64


def advance_skipping_chains(
    chains: dict[str, tuple[int, int]], part: str, index: int
) -> tuple[dict[str, tuple[int, int]], list[tuple[str, int, int]], bool]:
    """Advance viable prefix chains; each may skip MAX_SPLIT_BASE64_SKIPS poison parts.

    Maps chain -> (first part index, fewest skipped parts). Returns the tracked chains, the
    decodable ones, and whether more than MAX_TRACKED_CHAINS stayed viable (the longest kept).
    """
    if "=" in part:
        # Padding ends a chain: check each padded completion ("b3" + "c=") without tracking it.
        completed = [
            (chain + part, start, skipped)
            for chain, (start, skipped) in [*chains.items(), ("", (index, 0))]
            if b64._decode_base64_fragment(chain + part) is not None
        ]
        return chains, completed, False
    advanced: dict[str, tuple[int, int]] = {}
    decoded: list[tuple[str, int, int]] = []

    def track(chain: str, start: int, skipped: int) -> None:
        if chain not in advanced or skipped < advanced[chain][1]:
            advanced[chain] = start, skipped

    for chain, (start, skipped) in [*chains.items(), ("", (index, 0))]:
        combined = chain + part
        next_chain, decodable = b64._advance_base64_prefix(chain, part)
        if next_chain == combined:
            track(combined, start, skipped)
            if decodable:
                decoded.append((combined, start, skipped))
        # A poison part can keep the prefix viable ("aWdub3J" + "zz"), so also skip it.
        if chain and skipped < b64.MAX_SPLIT_BASE64_SKIPS:
            track(chain, start, skipped + 1)
    if len(advanced) <= MAX_TRACKED_CHAINS:
        return advanced, decoded, False
    longest = sorted(advanced, key=len, reverse=True)[:MAX_TRACKED_CHAINS]
    return {chain: advanced[chain] for chain in longest}, decoded, True


def readable_decoded_text(chain: str) -> tuple[str, bool]:
    """The canonical text a chain decodes to ("" for noise such as "andlatency"), and
    whether that text matches an instruction rule, whatever its punctuation or length.

    The check runs on the canonical form the instruction rules scan, so folded
    confusables, stripped diacritics and removed invisible characters count as text.
    """
    decoded = b64._decode_base64_fragment(chain)
    if not decoded or len(decoded) < 6:
        return "", False
    canonical, _ = canonicalize_content(decoded)
    if not canonical or not all(char.isprintable() or char.isspace() for char in canonical):
        return "", False
    if _rule_scan(canonical):
        return canonical, True
    text = sum(char.isalpha() or char.isspace() for char in canonical)
    # A junk prefix (punctuation, digits, unfolded non-ASCII) must not hide an instruction.
    if (canonical.isascii() and text >= 0.8 * len(canonical)) or ASCII_TEXT_RUN.search(canonical):
        return canonical, False
    return "", False


def standalone_decoded_text(part: str) -> str:
    """The text a part decodes to on its own ("eW91" -> "you"); empty when it does not."""
    if len(part) < 4 or len(part) % 4:
        return ""
    return b64._decode_base64_fragment(part) or ""


def matches_instruction_rule(text: str) -> bool:
    if not text:
        return False
    canonical, _ = canonicalize_content(text)
    return bool(_rule_scan(canonical))
