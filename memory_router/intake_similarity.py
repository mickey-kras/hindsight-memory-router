"""Find the same document under a different file hash (#1182).

The registry refuses a second upload only for the same file. The same book
often comes as another file: changed metadata, EPUB and PDF of one edition.
This module compares the converted text. It makes two values for a document:

- a hash of the words of the text, for an exact text match, and
- a sketch for a near match: the smallest hashes of the three-word sequences
  of the text. Two sketches estimate the share of sequences that two texts
  have in common (the Jaccard similarity).

Both use a key derived from the intake key. Thus the registry holds no
document text, and the values say nothing without the intake key file.
"""

from __future__ import annotations

import base64
import hashlib
import heapq
import re
import struct
import unicodedata
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SHINGLE_WORDS = 3
SKETCH_SIZE = 256
# A match under this similarity is not a finding.
REPORT_SIMILARITY = 0.5
MAX_MATCHES = 3
_WORD = re.compile(r"\w+")
_KEY_INFO = b"memory-router knowledge intake text similarity key v1"


@dataclass(frozen=True, slots=True)
class Fingerprint:
    text_hash: str
    sketch: tuple[int, ...]
    words: int

    def encoded_sketch(self) -> str:
        return base64.b64encode(struct.pack(f">{len(self.sketch)}Q", *self.sketch)).decode("ascii")


def decode_sketch(value: str) -> tuple[int, ...]:
    raw = base64.b64decode(value)
    return struct.unpack(f">{len(raw) // 8}Q", raw)


def similarity_key(intake_key: X25519PrivateKey) -> bytes:
    raw = intake_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_KEY_INFO).derive(raw)


def words(text: str) -> list[str]:
    """The words of a text without case, spacing and punctuation."""
    return _WORD.findall(unicodedata.normalize("NFKC", text).casefold())


def fingerprint(chunks: list[str], key: bytes) -> Fingerprint:
    tokens = [word for chunk in chunks for word in words(chunk)]
    text_hash = hashlib.blake2b(" ".join(tokens).encode(), key=key, digest_size=32).hexdigest()
    shingles = {
        " ".join(tokens[start : start + SHINGLE_WORDS])
        for start in range(len(tokens) - SHINGLE_WORDS + 1)
    }
    values = {
        int.from_bytes(hashlib.blake2b(shingle.encode(), key=key, digest_size=8).digest())
        for shingle in shingles
    }
    return Fingerprint(text_hash, tuple(heapq.nsmallest(SKETCH_SIZE, values)), len(tokens))


def similarity(one: tuple[int, ...], other: tuple[int, ...]) -> float:
    """The estimated share of word sequences that the two texts have in common."""
    if not one or not other:
        return 0.0
    left, right = set(one), set(other)
    union = heapq.nsmallest(SKETCH_SIZE, left | right)
    return sum(1 for value in union if value in left and value in right) / len(union)
