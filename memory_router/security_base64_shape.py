"""Shape checks for Base64 runs and decoded bytes. These helpers do not scan content."""

from __future__ import annotations

import base64
import binascii
import codecs
import re

MIN_CREDIBLE_DECODED_LETTERS = 12
_NON_SPACE_RUN = re.compile(r"\S+")
_TOKEN_PARTS = re.compile(r"[A-Za-z0-9+/=]+")
_DIGEST_LABEL = re.compile(r"(?<![A-Za-z0-9])sha(1|256|384|512)-$")
_DIGEST_BYTES = {"1": 20, "256": 32, "384": 48, "512": 64}
_CANONICAL_BASE64 = re.compile(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")


def _credible_decoded_text(text: str) -> bool:
    """Whether decoded text reads as a written payload and not a chance decode.

    Prose words, identifiers, hashes and paths decode by chance to a few
    printable characters among control bytes and symbols. A written payload
    decodes to mostly ASCII letters and spaces. Measured on technical prose,
    chance decodes stay below ten letters.
    """
    letters = sum(1 for char in text if char.isascii() and char.isalpha())
    spaced = letters + sum(1 for char in text if char.isspace())
    return letters >= MIN_CREDIBLE_DECODED_LETTERS and spaced * 10 >= len(text) * 7


def _single_script(decoded: str) -> bool:
    """Return whether decoded text is all ASCII or has no ASCII letters or digits.

    A prose word that decodes by chance gives an ASCII character next to one
    stray letter of another script. A written fragment keeps to its script.
    """
    ascii_text = sum(1 for char in decoded if char.isascii() and char.isalnum())
    return ascii_text == 0 or all(char.isascii() for char in decoded)


def _complete_quads_text(fragment: str) -> str | None:
    """Decode the complete Base64 quads of an unpadded prefix as UTF-8 text."""
    complete_length = len(fragment) - (len(fragment) % 4)
    if complete_length == 0:
        return None
    try:
        decoded = base64.b64decode(fragment[:complete_length], validate=True)
        return codecs.getincrementaldecoder("utf-8")().decode(decoded, final=False)
    except (binascii.Error, UnicodeDecodeError):
        return None


def _readable_base64_prefix(fragment: str) -> bool:
    """Return whether every complete quad decodes to printable text.

    A followed prefix needs this stricter test than _viable_base64_prefix: a chance
    join of prose words decodes to control bytes within a few quads.
    """
    if len(fragment) < 4:
        return True
    text = _complete_quads_text(fragment)
    return text is not None and all(char.isprintable() or char.isspace() for char in text)


def _written_base64_prefix(fragment: str) -> bool:
    text = _complete_quads_text(fragment)
    return text is not None and _credible_decoded_text(text)


def _token_runs(value: str) -> tuple[str, ...]:
    """Return each whitespace-free run that has three or more Base64 parts.

    The search is linear in the length of the value.
    """
    runs: dict[str, None] = {}
    for match in _NON_SPACE_RUN.finditer(value):
        parts = list(_TOKEN_PARTS.finditer(match.group(0)))
        if len(parts) >= 3:
            runs[match.group(0)[parts[0].start() : parts[-1].end()]] = None
    return tuple(runs)


def _labelled_digest(value: str, match: re.Match[str]) -> bool:
    """Return whether the run is a labelled hash such as an SRI or Nix digest."""
    label = _DIGEST_LABEL.search(value, max(0, match.start() - 8), match.start())
    if label is None:
        return False
    padded = _padded_base64(match.group(0))
    if padded is None:
        return False
    try:
        return len(base64.b64decode(padded, validate=True)) == _DIGEST_BYTES[label.group(1)]
    except binascii.Error:
        return False


def _der_private_key(decoded: bytes) -> bool:
    """Return whether the bytes start a PKCS#8 or PKCS#1 private key.

    Both are a DER SEQUENCE that starts with INTEGER version 0. PKCS#8 then
    has the algorithm SEQUENCE and PKCS#1 has the INTEGER modulus. A public
    key and a certificate have no version 0 there.
    """
    if len(decoded) < 16 or decoded[0] != 0x30:
        return False
    body = 2 if decoded[1] < 0x80 else 2 + (decoded[1] & 0x7F)
    return decoded[body : body + 3] == b"\x02\x01\x00" and decoded[body + 3 : body + 4] in (
        b"\x30",
        b"\x02",
    )


def _looks_encoded(head: str) -> bool:
    return bool(re.search(r"[+/]", head)) or _weak_base64_signal(head)


def _padded_base64(candidate: str) -> str | None:
    if not candidate or len(candidate) % 4 == 1:
        return None
    if "=" in candidate and not candidate.endswith(("=", "==")):
        return None
    padded = candidate + "=" * (-len(candidate) % 4)
    return padded if _CANONICAL_BASE64.fullmatch(padded) else None


def _hard_base64_signal(candidate: str) -> bool:
    return bool(re.search(r"[=+/]", candidate))


def _weak_base64_signal(candidate: str) -> bool:
    return bool(
        re.search(r"[a-z]", candidate)
        and re.search(r"[A-Z]", candidate)
        and re.search(r"\d", candidate)
    )
