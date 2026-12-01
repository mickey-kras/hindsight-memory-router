"""Readable-text evidence for split Base64 payloads hidden among poison parts."""

from __future__ import annotations

import base64
import binascii
import re

from . import security_base64 as b64
from .security_rules import _rule_scan
from .unicode_security import canonicalize_content

# A run of ASCII text that a junk prefix cannot hide.
ASCII_TEXT_RUN = re.compile(r"[A-Za-z\s]{16}")
MIN_LONG_READABLE_CHARS = 12
MAX_TRACKED_CHAINS = 64
# Evidence needs instruction-sized text; longer runs are decoded and scanned elsewhere.
MAX_EVIDENCE_CHAIN_CHARS = 256
MAX_STANDALONE_RUN_CHARS = 64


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
            if len(chain + part) <= MAX_EVIDENCE_CHAIN_CHARS
            and b64._decode_base64_fragment(chain + part) is not None
        ]
        return chains, completed, False
    advanced: dict[str, tuple[int, int]] = {}
    decoded: list[tuple[str, int, int]] = []

    def track(chain: str, start: int, skipped: int) -> None:
        if chain not in advanced or skipped < advanced[chain][1]:
            advanced[chain] = start, skipped

    for chain, (start, skipped) in [*chains.items(), ("", (index, 0))]:
        combined = chain + part
        if len(combined) > MAX_EVIDENCE_CHAIN_CHARS:
            continue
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


def readable_decoded_text(chain: str, *, deadline: float | None) -> tuple[str, bool]:
    """The canonical text a chain decodes to ("" for noise such as "andlatency"), and
    whether that text matches an instruction rule, whatever its punctuation or length.

    The check runs on the canonical form the instruction rules scan, so folded
    confusables, stripped diacritics and removed invisible characters count as text.
    """
    variants = decoded_variants(chain)
    if not variants or len(variants[0]) < 6:
        return "", False
    # Control bytes can separate the words ("you\x00are\x00now"), as _scan_encoded checks.
    for variant in variants:
        if matches_instruction_rule(variant, deadline=deadline):
            return variant, True
    canonical, _ = canonicalize_content(variants[0], deadline=deadline)
    if not canonical or not all(char.isprintable() or char.isspace() for char in canonical):
        return "", False
    text = sum(char.isalpha() or char.isspace() for char in canonical)
    # A junk prefix (punctuation, digits, unfolded non-ASCII) must not hide an instruction.
    if (canonical.isascii() and text >= 0.8 * len(canonical)) or ASCII_TEXT_RUN.search(canonical):
        return canonical, False
    return "", False


def decoded_variants(fragment: str) -> tuple[str, ...]:
    """Every text variant _scan_encoded checks for a fragment: control bytes removed, then
    control bytes as spaces. Empty when the fragment does not decode to UTF-8 text."""
    padded = b64._padded_base64(fragment)
    if padded is None:
        return ()
    try:
        decoded = base64.b64decode(padded, validate=True)
        if len(decoded) > b64.MAX_BASE64_DECODED_BYTES:
            return ()
        return b64._decoded_text_variants(decoded.decode("utf-8", errors="strict"))
    except (binascii.Error, UnicodeDecodeError):
        return ()


def decoded_run(pending: list[str]) -> str:
    """Text of the longest run of recent parts, ending at the newest, that decodes on its
    own ("aW" + "du" -> "ign"), control bytes as spaces; empty when none does."""
    for start in range(len(pending)):
        run = "".join(pending[start:])
        if len(run) >= 4 and not len(run) % 4:
            variants = decoded_variants(run)
            if variants:
                return variants[-1]
    return ""


def matches_instruction_rule(text: str, *, deadline: float | None) -> bool:
    if not text:
        return False
    canonical, _ = canonicalize_content(text, deadline=deadline)
    return bool(_rule_scan(canonical, deadline=deadline))


def poisoned_split(parts: list[str], *, deadline: float | None) -> bool:
    """Whether parts whose join does not decode hide a poisoned split payload.

    Readable text among many parts is the evidence. One short readable chain is chance
    ("andWeAlice" decodes to letters); an instruction yields a long readable chain, a
    short one that matches a rule, two short ones that do not overlap (chains such as
    "d0d1d2d3" and "d1d2d3d4" are one region), or decodable runs of parts that spell a rule
    between any number of poison parts ("eW91 zz IGFy zz ..."). More viable chains than
    MAX_TRACKED_CHAINS also fail closed: a pruned chain could be a payload's two-skip path.
    """
    chains: dict[str, tuple[int, int]] = {}
    long_readable = False
    short_readable_spans: list[tuple[int, int]] = []
    standalone_text: list[str] = []
    pending: list[str] = []
    for index, part in enumerate(parts):
        # Chain evidence makes each part costly, so check the deadline on every part.
        if deadline is not None and b64._monotonic() >= deadline:
            return True
        chains, decoded_chains, pruned = advance_skipping_chains(chains, part, index)
        if pruned:
            return True
        for chain, chain_start, skipped in decoded_chains:
            readable, rule_hit = readable_decoded_text(chain, deadline=deadline)
            # A chain that matches an instruction rule ("reveal key") counts at any length.
            long_readable |= rule_hit or len(readable) >= MIN_LONG_READABLE_CHARS
            # Skipping parts makes short chance text likelier, so only unbroken chains count.
            if readable and not skipped:
                short_readable_spans.append((chain_start, index))
        # Runs of parts that decode on their own, whatever poison parts sit between them.
        pending.append(part)
        while sum(map(len, pending)) > MAX_STANDALONE_RUN_CHARS:
            pending.pop(0)
        if text := decoded_run(pending):
            standalone_text.append(text)
            pending.clear()
    if len(parts) < 16:
        return False
    first_end = min((end for _, end in short_readable_spans), default=len(parts))
    return (
        long_readable
        or any(start > first_end for start, _ in short_readable_spans)
        or matches_instruction_rule("".join(standalone_text), deadline=deadline)
    )
