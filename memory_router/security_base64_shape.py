"""Shape checks for Base64 runs and decoded bytes. These helpers do not scan content."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata

MIN_CREDIBLE_DECODED_LETTERS = 12
MAX_BASE64_DECODED_BYTES = 16 * 1024
MAX_SPLIT_BASE64_CANDIDATE_BYTES = ((MAX_BASE64_DECODED_BYTES + 2) // 3) * 4
_BASE64_IN_ALPHABET_SEPARATOR = re.compile(r"[+/]+")
_LOWERCASE_PATH = re.compile(r"(?:/[a-z]+)+/?|[a-z]+(?:/[a-z]+)+/?")
_NON_SPACE_RUN = re.compile(r"\S+")
_TOKEN_PARTS = re.compile(r"[A-Za-z0-9+/=]+")
_DIGEST_LABEL = re.compile(r"(?<![A-Za-z0-9])sha(1|256|384|512)[-:]$")
_SSH_PUBLIC_KEY_LABEL = re.compile(
    r"(?<![A-Za-z0-9@.-])((?:sk-)?(?:ssh|ecdsa)-[a-z0-9-]{3,24}(?:@openssh\.com)?) $"
)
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


def _written_decoded_text(text: str) -> bool:
    """Whether decoded text reads as written language in one script.

    This is _credible_decoded_text without the limit to ASCII letters. A chance
    join of decoded names mixes ASCII letters with stray letters of other scripts.
    """
    letters = [char for char in text if char.isalpha()]
    spaced = len(letters) + sum(1 for char in text if char.isspace())
    if len(letters) < MIN_CREDIBLE_DECODED_LETTERS or spaced * 10 < len(text) * 7:
        return False
    # The letters decide the script. A symbol such as an emoji does not.
    ascii_letters = sum(1 for char in letters if char.isascii())
    return ascii_letters in (0, len(letters))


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


def _ssh_public_key(value: str, match: re.Match[str]) -> bool:
    """Return whether the run is an OpenSSH public key after its key type.

    The key starts with the length of the type name and the name itself, so the
    label must agree with the bytes. A private key has another format.
    """
    label = _SSH_PUBLIC_KEY_LABEL.search(value, max(0, match.start() - 48), match.start())
    if label is None:
        return False
    padded = _padded_base64(match.group(0))
    if padded is None:
        return False
    name = label.group(1).encode()
    try:
        decoded = base64.b64decode(padded, validate=True)
    except binascii.Error:
        return False
    return decoded.startswith(len(name).to_bytes(4, "big") + name)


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
    if _LOWERCASE_PATH.fullmatch(head):
        # "/home/config/=" is a path before an equals sign, not padded Base64.
        return False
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


def _decode_base64_fragment(fragment: str) -> str | None:
    padded = _padded_base64(fragment)
    if padded is None:
        return None
    try:
        decoded = base64.b64decode(padded, validate=True)
        if len(decoded) > MAX_BASE64_DECODED_BYTES:
            return None
        text = decoded.decode("utf-8", errors="strict")
    except (binascii.Error, UnicodeDecodeError):
        return None
    variants = _decoded_text_variants(text)
    return variants[0] if variants else None


def _decoded_text_variants(value: str) -> tuple[str, ...]:
    """Keep both intra-word and between-word control-byte payloads scannable."""
    removed: list[str] = []
    separated: list[str] = []
    for char in value:
        if char.isprintable() or char in "\t\n\r":
            removed.append(char)
            separated.append(char)
        else:
            separated.append(" ")
    return tuple(
        dict.fromkeys(
            candidate for candidate in ("".join(removed), "".join(separated)) if candidate.strip()
        )
    )


def _is_decoded_removable_character(char: str) -> bool:
    """Match characters _decoded_text_variants removes from decoded text.

    Covers control bytes (Cc) and format characters (Cf: zero-width space,
    joiner/non-joiner, soft hyphen, bidi controls), which _decoded_text_variants
    strips or separates. Unassigned (Cn), private-use (Co), and surrogate (Cs)
    codepoints stay non-removable.
    """
    codepoint = ord(char)
    return codepoint < 0x20 or 0x7F <= codepoint <= 0x9F or unicodedata.category(char) == "Cf"


def _viable_base64_prefix(fragment: str) -> bool:
    """Return whether future Base64 bytes can still form scannable UTF-8.

    Viability is judged on the control-and-format-removed variant, consistent
    with _decoded_text_variants: decoded control bytes (Cc) and format
    characters (Cf) never kill viability because the removed/separated
    variants are scanned downstream in _scan_encoded. Other non-printable,
    non-whitespace characters (unassigned, private-use) and invalid UTF-8
    still mark the prefix as non-viable garbage.
    """
    complete_length = len(fragment) - (len(fragment) % 4)
    if complete_length == 0:
        return True
    prefix = fragment[:complete_length]
    try:
        decoded = base64.b64decode(prefix, validate=True)
        text = codecs.getincrementaldecoder("utf-8")().decode(decoded, final=False)
    except (binascii.Error, UnicodeDecodeError):
        return False
    if all(char.isprintable() or char.isspace() for char in text):
        return True
    # Consistent with _decoded_text_variants: control bytes and format
    # characters mixed into otherwise-scannable text never kill viability,
    # because the removed and separated variants are scanned downstream in
    # _scan_encoded. Prefixes decoding to nothing but control or format
    # characters carry no scannable signal and stay non-viable, as do
    # unassigned and private-use characters.
    return any(char.isprintable() or char.isspace() for char in text) and all(
        char.isprintable() or char.isspace() or _is_decoded_removable_character(char)
        for char in text
    )


def _separated_part_evidence(head: str) -> int:
    """Rate one separated part: 2 for decoded text, 1 for a short part, 0 for none.

    A part with a complete quad is evidence when the quad decodes to text in one
    script. A path segment such as "Users" decodes by chance to a letter next to
    a stray letter of another script. A part of two or three characters has no
    complete quad, so it is evidence only inside a run of such parts.
    """
    if len(head) < 2 or not _viable_base64_prefix(head):
        return 0
    text = _complete_quads_text(head)
    if text is None:
        return 1
    return 2 if _single_script(text) else 0


def _separated_parts_are_suspicious(heads: list[str]) -> bool:
    """Return whether the separated parts read as an encoded payload.

    Four decoded parts with sixteen characters are a payload. So is an unbroken
    run of four parts with sixteen characters, where each part is decoded text
    or a short part. Path segments are mostly words that do not decode, and they
    break the run. Twelve parts with thirty-two characters are a payload when
    other parts break each run: a text has few short path segments.
    """
    evidence = [(head, _separated_part_evidence(head)) for head in heads if len(head) >= 2]
    decoded = [head for head, rating in evidence if rating == 2]
    if len(decoded) >= 4 and sum(map(len, decoded)) >= 16:
        return True
    rated = [head for head, rating in evidence if rating]
    if len(rated) >= 12 and sum(map(len, rated)) >= 32:
        return True
    run_parts = run_chars = 0
    for head, rating in evidence:
        if rating == 0:
            run_parts = run_chars = 0
            continue
        run_parts += 1
        run_chars += len(head)
        if run_parts >= 4 and run_chars >= 16:
            return True
    return False


def _alphabet_separator_split_is_suspicious(fragment: str) -> bool:
    """Return whether in-alphabet separators ("/"/"+") split plausible Base64 parts.

    A fragment that decodes cleanly is legitimate Base64 and never suspicious. An
    undecodable fragment whose in-alphabet characters separate parts that read as
    an encoded payload is a poisoned split payload, not prose.
    """
    if len(fragment) > MAX_SPLIT_BASE64_CANDIDATE_BYTES:
        return False
    if _BASE64_IN_ALPHABET_SEPARATOR.search(fragment) is None:
        return False
    if _decode_base64_fragment(fragment) is not None:
        return False
    heads = [part.split("=", 1)[0] for part in _BASE64_IN_ALPHABET_SEPARATOR.split(fragment)]
    if _separated_parts_are_suspicious(heads):
        return True
    # A single in-alphabet separator already breaks alignment; if simply removing
    # the separator characters yields a decodable printable payload, the fragment
    # is a split payload with separator poisoning rather than prose. Trailing
    # junk appended after the padding marker must not hide the payload either.
    stripped = _BASE64_IN_ALPHABET_SEPARATOR.sub("", fragment)
    if len(stripped) >= 8 and _decode_base64_fragment(stripped) is not None:
        return True
    head = stripped.split("=", 1)[0]
    return head != stripped and len(head) >= 8 and _decode_base64_fragment(head) is not None
