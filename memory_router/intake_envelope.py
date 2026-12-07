"""The signed and encrypted envelope of a knowledge intake upload (#1026).

A contributor encrypts the file and a small header to the intake's X25519 key
with HPKE, then signs the ciphertext with an Ed25519 key. The HPKE info binds
the source and the contributor key ID, so a ciphertext cannot be re-signed
under another key or replayed to another source. The intake checks the
signature before it decrypts anything.

Wire format::

    MAGIC | u16 key_id length | key_id | u32 ciphertext length | ciphertext | signature

The plaintext is ``u32 header length | header JSON | file bytes``.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from pydantic import BaseModel, ConfigDict, Field

MAGIC = b"HMRI1\n"
# Matches the contributor key ID pattern of the intake config.
MAX_KEY_ID_LENGTH = 64
_DOMAIN = b"hindsight-memory-router intake v1"
_SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305)
_SIGNATURE_BYTES = 64
MAX_HEADER_BYTES = 16 * 1024


class EnvelopeError(ValueError):
    """The envelope is malformed, not signed by the key, or does not decrypt."""


class UploadHeader(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    filename: str = Field(min_length=1, max_length=255)
    format: str = Field(pattern=r"^[a-z0-9]{1,16}$")
    title: str = Field(min_length=1, max_length=500)
    metadata: dict[str, str] = Field(default_factory=dict, max_length=20)
    file_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=1)


@dataclass(frozen=True, slots=True)
class Envelope:
    key_id: str
    ciphertext: bytes
    signature: bytes


def _info(source_id: str, key_id: str) -> bytes:
    return b"\0".join((_DOMAIN, source_id.encode(), key_id.encode()))


def _signed(source_id: str, key_id: str, ciphertext: bytes) -> bytes:
    return hashlib.sha256(_info(source_id, key_id) + hashlib.sha256(ciphertext).digest()).digest()


def seal(
    file: bytes,
    header: UploadHeader,
    *,
    source_id: str,
    key_id: str,
    signing_key: Ed25519PrivateKey,
    intake_key: X25519PublicKey,
) -> bytes:
    """Encrypt and sign one file for a source. The contributor CLI uses this."""
    header_bytes = header.model_dump_json().encode()
    plaintext = struct.pack(">I", len(header_bytes)) + header_bytes + file
    ciphertext = _SUITE.encrypt(plaintext, intake_key, info=_info(source_id, key_id))
    signature = signing_key.sign(_signed(source_id, key_id, ciphertext))
    key = key_id.encode()
    return (
        MAGIC
        + struct.pack(">H", len(key))
        + key
        + struct.pack(">I", len(ciphertext))
        + ciphertext
        + signature
    )


def prefix_key_id(data: bytes) -> str | None:
    """The key ID once the prefix holds it, so a route can reject a key before the body."""
    start = len(MAGIC) + 2
    if len(data) < start:
        return None
    (key_length,) = struct.unpack_from(">H", data, len(MAGIC))
    if not 0 < key_length <= MAX_KEY_ID_LENGTH:
        raise EnvelopeError("the key ID length is out of range")
    if len(data) < start + key_length:
        return None
    return data[start : start + key_length].decode("ascii", errors="replace")


def parse(data: bytes) -> Envelope:
    if not data.startswith(MAGIC):
        raise EnvelopeError("not an intake envelope")
    try:
        offset = len(MAGIC)
        (key_length,) = struct.unpack_from(">H", data, offset)
        offset += 2
        key_id = data[offset : offset + key_length].decode("ascii")
        offset += key_length
        (length,) = struct.unpack_from(">I", data, offset)
        offset += 4
    except (struct.error, UnicodeDecodeError) as exc:
        raise EnvelopeError("malformed envelope") from exc
    ciphertext = data[offset : offset + length]
    signature = data[offset + length :]
    if not key_id or len(ciphertext) != length or len(signature) != _SIGNATURE_BYTES:
        raise EnvelopeError("malformed envelope")
    return Envelope(key_id, ciphertext, signature)


def verify(envelope: Envelope, source_id: str, public_key: Ed25519PublicKey) -> None:
    try:
        public_key.verify(
            envelope.signature, _signed(source_id, envelope.key_id, envelope.ciphertext)
        )
    except InvalidSignature as exc:
        raise EnvelopeError("signature does not match") from exc


def open_envelope(
    envelope: Envelope, source_id: str, recipient: X25519PrivateKey
) -> tuple[UploadHeader, bytes]:
    """Decrypt a verified envelope and check the file against its header."""
    try:
        plaintext = _SUITE.decrypt(
            envelope.ciphertext, recipient, info=_info(source_id, envelope.key_id)
        )
        (length,) = struct.unpack_from(">I", plaintext)
    except (InvalidTag, struct.error, ValueError) as exc:
        raise EnvelopeError("envelope does not decrypt") from exc
    if length > MAX_HEADER_BYTES or 4 + length > len(plaintext):
        raise EnvelopeError("malformed header")
    try:
        raw: Any = json.loads(plaintext[4 : 4 + length])
        header = UploadHeader.model_validate(raw)
    except ValueError as exc:
        raise EnvelopeError("malformed header") from exc
    file = plaintext[4 + length :]
    if len(file) != header.size or hashlib.sha256(file).hexdigest() != header.file_sha256:
        raise EnvelopeError("file does not match its header")
    return header, file


STORED_MAGIC = b"HMRS1\n"


def _stored_info(document_id: str) -> bytes:
    return b"\0".join((_DOMAIN, b"stored", document_id.encode()))


def seal_stored(file: bytes, document_id: str, intake_key: X25519PublicKey) -> bytes:
    """Encrypt a pulled file at rest to the intake key, bound to its document ID (#1028)."""
    return STORED_MAGIC + _SUITE.encrypt(file, intake_key, info=_stored_info(document_id))


def open_stored(data: bytes, document_id: str, recipient: X25519PrivateKey) -> bytes:
    if not data.startswith(STORED_MAGIC):
        raise EnvelopeError("not a stored intake file")
    try:
        return _SUITE.decrypt(data[len(STORED_MAGIC) :], recipient, info=_stored_info(document_id))
    except (InvalidTag, ValueError) as exc:
        raise EnvelopeError("the stored file does not decrypt") from exc
