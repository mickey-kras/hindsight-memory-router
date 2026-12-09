"""Post-quantum key wrap of quarantine envelopes (version 3).

An ML-KEM-768 recipient gets a 32-byte share: ML-KEM encapsulation, HKDF-SHA256,
then AES-256 key wrap (RFC 3394). The item key comes from that share, and in the
hybrid wrap also from a share that RSA-OAEP wraps. An attacker must then break
RSA and ML-KEM to read an item.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Literal

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

PqWrapMode = Literal["off", "hybrid", "pq-only"]
PQ_KEM = "ML-KEM-768"
HYBRID_KEY_WRAP = "RSA-OAEP-SHA256+ML-KEM-768"
PQ_ONLY_KEY_WRAP = PQ_KEM
PQ_KEY_WRAPS = frozenset({HYBRID_KEY_WRAP, PQ_ONLY_KEY_WRAP})
SHARE_BYTES = 32
PQ_PUBLIC_KEY_BYTES = 1184
PQ_CIPHERTEXT_BYTES = 1088
PQ_WRAPPED_SHARE_BYTES = SHARE_BYTES + 8
_SHARE_INFO = b"memory-router quarantine pq share v1"
_DEK_INFO = b"memory-router quarantine dek v3 "


@dataclass(frozen=True, slots=True)
class PqRecipientWrap:
    key_id: str
    kem_ct: bytes
    wrapped_share: bytes


def decode_pq_public_key(value: str) -> MLKEM768PublicKey:
    """Decode the base64 of a raw ML-KEM-768 encapsulation key."""
    try:
        raw = base64.b64decode(value, validate=True)
        if len(raw) != PQ_PUBLIC_KEY_BYTES:
            raise ValueError("wrong length")
        return MLKEM768PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise ValueError("public key must be a base64 ML-KEM-768 encapsulation key") from exc


def pq_recipient_key_id(key: MLKEM768PublicKey) -> str:
    """Return the lowercase hex SHA-256 of the raw encapsulation key."""
    return hashlib.sha256(key.public_bytes_raw()).hexdigest()


def _share_key(shared_secret: bytes, key_id: str, kem_ct: bytes) -> bytes:
    # The digest keeps the HKDF info short; some WebCrypto HKDFs accept only 1024 bytes.
    info = _SHARE_INFO + bytes.fromhex(key_id) + hashlib.sha256(kem_ct).digest()
    return HKDF(hashes.SHA256(), 32, salt=None, info=info).derive(shared_secret)


def seal_share(key: MLKEM768PublicKey, key_id: str, share: bytes) -> PqRecipientWrap:
    shared_secret, kem_ct = key.encapsulate()
    return PqRecipientWrap(
        key_id, kem_ct, aes_key_wrap(_share_key(shared_secret, key_id, kem_ct), share)
    )


def open_share(key: MLKEM768PrivateKey, wrap: PqRecipientWrap) -> bytes:
    shared_secret = key.decapsulate(wrap.kem_ct)
    try:
        return aes_key_unwrap(
            _share_key(shared_secret, wrap.key_id, wrap.kem_ct), wrap.wrapped_share
        )
    except InvalidUnwrap as exc:
        raise ValueError("the ML-KEM key cannot open its share of this item") from exc


def derive_dek(key_wrap: str, rsa_share: bytes | None, pq_share: bytes) -> bytes:
    """Derive the AES-256-GCM item key of a version 3 envelope from its shares."""
    if key_wrap not in PQ_KEY_WRAPS or (rsa_share is None) != (key_wrap == PQ_ONLY_KEY_WRAP):
        raise ValueError("unsupported quarantine key wrapping algorithm")
    shares = [pq_share] if rsa_share is None else [rsa_share, pq_share]
    if any(len(share) != SHARE_BYTES for share in shares):
        raise ValueError("invalid quarantine key share length")
    material = b"".join(shares)
    info = _DEK_INFO + key_wrap.encode("ascii")
    return HKDF(hashes.SHA256(), 32, salt=None, info=info).derive(material)
