from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, get_args

if TYPE_CHECKING:
    from .key_wrap import WrapProvider

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator, model_validator

from .canonical import canonical_json, sha256_hex
from .pq_wrap import (
    HYBRID_KEY_WRAP,
    PQ_CIPHERTEXT_BYTES,
    PQ_KEY_WRAPS,
    PQ_ONLY_KEY_WRAP,
    PQ_WRAPPED_SHARE_BYTES,
    SHARE_BYTES,
    PqRecipientWrap,
    derive_dek,
    open_share,
    pq_recipient_key_id,
)
from .quarantine_findings import QuarantineScanFinding, validate_scan_findings

AAD_FORMAT = "metadata-v1"
ENVELOPE_WRAPPED_FIELD = "wrapped_key_b64"
# Version 2 envelopes wrap one DEK to several RSA recipients. Each wrap carries the
# recipient key id: the lowercase hex SHA-256 of the recipient's DER SubjectPublicKeyInfo.
ENVELOPE_RECIPIENTS_FIELD = "wrapped_keys"
RECIPIENT_ENVELOPE_VERSION = 2
# Version 3 envelopes derive the item key from shares: one that ML-KEM-768 recipients
# open (pq_wrapped_keys) and, in the hybrid wrap, one that RSA recipients open (wrapped_keys).
PQ_ENVELOPE_VERSION = 3
ENVELOPE_PQ_RECIPIENTS_FIELD = "pq_wrapped_keys"
ENVELOPE_KEM_FIELD = "kem_ct_b64"
MAX_QUARANTINE_RECIPIENTS = 8
RECIPIENT_KEY_ID_RE = re.compile(r"[0-9a-f]{64}")
DEFAULT_KEY_WRAP = "RSA-OAEP-SHA256"
KEY_WRAP_TOKEN_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
QUARANTINE_ID_RE = re.compile(r"^q_[0-9A-Za-z]+_[0-9a-f]{16}$")
QuarantineReason = Literal[
    "unknown_writer",
    "suspicious_content",
    # The scan reached a limit and no rule matched the content.
    "scan_incomplete",
    "suspicious_query",
    "recalled_suspicious_memory",
    "recalled_suspicious_supplemental",
    "recalled_suspicious_aggregate",
    "denied_endpoint",
    "auth_failed",
    "suspicious_request",
    "unknown_api_writer",
    "suspicious_provider_response",
    # Codes of records stored before the rename to the three codes above.
    "openclaw_suspicious_request",
    "openclaw_unknown_writer",
    "openclaw_suspicious_provider_response",
]
_REASONS = frozenset(get_args(QuarantineReason))
SUSPICIOUS_REQUEST_REASONS = frozenset({"suspicious_request", "openclaw_suspicious_request"})
UNKNOWN_API_WRITER_REASONS = frozenset({"unknown_api_writer", "openclaw_unknown_writer"})
SUSPICIOUS_PROVIDER_RESPONSE_REASONS = frozenset(
    {"suspicious_provider_response", "openclaw_suspicious_provider_response"}
)
_UNSUPPORTED_KEY_WRAP = "unsupported quarantine key wrapping algorithm"
_INVALID_WRAP_PROVIDER = "invalid quarantine key wrap provider"
_INVALID_RECIPIENTS = "invalid quarantine recipient wrapped keys"
_INVALID_PQ_RECIPIENTS = "invalid quarantine ML-KEM recipient wrapped keys"
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


@dataclass(frozen=True, slots=True)
class RecipientWrap:
    key_id: str
    wrapped_key: bytes


class RecipientKeyMismatchError(ValueError):
    """The envelope has no wrapped DEK for the key the reviewer holds."""

    def __init__(self, key_id: str) -> None:
        super().__init__(
            f"quarantine envelope has no wrapped key for recipient key id {key_id}; "
            "this key is not a recipient of this item"
        )
        self.key_id = key_id


class DecryptedQuarantine(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)

    quarantine_id: str
    created_at: str
    reason: QuarantineReason
    payload: Any
    writer_id: str | None = None
    source: str | None = None
    scan_findings: list[QuarantineScanFinding] | None = None

    @model_validator(mode="before")
    @classmethod
    def validate_required_fields(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            raise ValueError("decrypted quarantine object must be an object")
        for key in ("quarantine_id", "created_at", "reason"):
            if not isinstance(value.get(key), str) or not value[key]:
                raise ValueError(f"{key} must be a non-empty string")
        if value["reason"] not in _REASONS:
            raise ValueError("invalid quarantine reason")
        if "payload" not in value:
            raise ValueError("decrypted quarantine payload is missing")
        return value

    @field_validator("writer_id", "source")
    @classmethod
    def optional_strings_are_non_empty(cls, value: str | None) -> str | None:
        if value is None or not value:
            raise ValueError("must be a non-empty string")
        return value

    @field_validator("scan_findings", mode="before")
    @classmethod
    def scan_findings_are_bounded(cls, value: object) -> list[QuarantineScanFinding]:
        return validate_scan_findings(value)


def _validation_message(exc: ValidationError) -> str:
    error = exc.errors()[0]
    location = error.get("loc", ())
    if location and location[-1] in {"writer_id", "source"}:
        return f"{location[-1]} must be a non-empty string"
    context = error.get("ctx")
    if isinstance(context, dict) and isinstance(context.get("error"), ValueError):
        return str(context["error"])
    return "invalid decrypted quarantine object"


def parse_decrypted(value: Any) -> dict[str, Any]:
    try:
        parsed = DecryptedQuarantine.model_validate(value)
    except ValidationError as exc:
        raise ValueError(_validation_message(exc)) from exc
    result = parsed.model_dump(mode="python", exclude_unset=True)
    canonical_json(result["payload"])
    return result


@dataclass(frozen=True, slots=True)
class _PreparedDecrypted:
    plaintext: str
    metadata: tuple[tuple[str, str], ...]


def _prepare_decrypted(value: dict[str, Any]) -> _PreparedDecrypted:
    value = parse_decrypted(value)
    result: dict[str, Any] = {
        "quarantine_id": value["quarantine_id"],
        "created_at": value["created_at"],
        "reason": value["reason"],
    }
    if "writer_id" in value:
        result["writer_id"] = value["writer_id"]
    if "source" in value:
        result["source"] = value["source"]
    metadata = tuple(result.items())
    result["payload"] = value["payload"]
    if "scan_findings" in value:
        # Findings stay in the ciphertext and never become envelope metadata.
        result["scan_findings"] = value["scan_findings"]
    return _PreparedDecrypted(canonical_json(result), metadata)


def canonical_decrypted(value: dict[str, Any]) -> str:
    return _prepare_decrypted(value).plaintext


def _pem_bytes(trimmed: str, *, marker: str) -> bytes:
    if marker in trimmed:
        return trimmed.replace("\\n", "\n").encode()
    return base64.b64decode(trimmed, validate=True)


def decode_public_key(value: str, *, name: str = "QUARANTINE_PUBLIC_KEY") -> rsa.RSAPublicKey:
    trimmed = value.strip()
    if not trimmed:
        raise ValueError(f"{name} is required")
    try:
        key = serialization.load_pem_public_key(_pem_bytes(trimmed, marker="BEGIN PUBLIC KEY"))
    except Exception as exc:
        raise ValueError(f"{name} must be PEM or base64-encoded PEM") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError(f"{name} must be an RSA public key")
    if key.key_size < 2048:
        raise ValueError(f"{name} RSA key must be at least 2048 bits")
    return key


def decode_der_public_key(value: str) -> rsa.RSAPublicKey:
    """Decode a base64 DER SubjectPublicKeyInfo of an RSA key of 2048 to 4096 bits."""
    try:
        key = serialization.load_der_public_key(base64.b64decode(value, validate=True))
    except Exception as exc:
        raise ValueError("public key must be a base64 DER SubjectPublicKeyInfo") from exc
    if not isinstance(key, rsa.RSAPublicKey) or not 2048 <= key.key_size <= 4096:
        raise ValueError("public key must be an RSA key of 2048 to 4096 bits")
    return key


def recipient_key_id(key: rsa.RSAPublicKey) -> str:
    """Return the lowercase hex SHA-256 of the key's DER SubjectPublicKeyInfo."""
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def _load_private_key(value: str) -> rsa.RSAPrivateKey:
    trimmed = value.strip()
    if not trimmed:
        raise ValueError("private key is required")
    try:
        key = serialization.load_pem_private_key(
            _pem_bytes(trimmed, marker="BEGIN "), password=None
        )
    except Exception as exc:
        raise ValueError("private key must be PEM or base64-encoded PEM") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("private key must be an RSA private key")
    return key


def decode_private_key(value: str) -> rsa.RSAPrivateKey:
    key = _load_private_key(value)
    if key.key_size < 2048:
        raise ValueError("private RSA key must be at least 2048 bits")
    return key


def _aad(envelope: dict[str, Any]) -> bytes:
    encryption = envelope["encryption"]
    result: dict[str, Any] = {
        "version": envelope["version"],
        "quarantine_id": envelope["quarantine_id"],
        "created_at": envelope["created_at"],
        "reason": envelope["reason"],
    }
    if "writer_id" in envelope:
        result["writer_id"] = envelope["writer_id"]
    if "source" in envelope:
        result["source"] = envelope["source"]
    result["sha256"] = envelope["sha256"]
    result["encryption"] = {
        "algorithm": encryption["algorithm"],
        "key_wrap": encryption["key_wrap"],
        "aad": AAD_FORMAT,
        "iv_b64": encryption["iv_b64"],
    }
    if ENVELOPE_RECIPIENTS_FIELD in encryption:
        result["encryption"][ENVELOPE_RECIPIENTS_FIELD] = [
            {"key_id": entry["key_id"], ENVELOPE_WRAPPED_FIELD: entry[ENVELOPE_WRAPPED_FIELD]}
            for entry in encryption[ENVELOPE_RECIPIENTS_FIELD]
        ]
    elif ENVELOPE_WRAPPED_FIELD in encryption:
        result["encryption"][ENVELOPE_WRAPPED_FIELD] = encryption[ENVELOPE_WRAPPED_FIELD]
    if ENVELOPE_PQ_RECIPIENTS_FIELD in encryption:
        result["encryption"][ENVELOPE_PQ_RECIPIENTS_FIELD] = [
            {
                field: entry[field]
                for field in ("key_id", ENVELOPE_KEM_FIELD, ENVELOPE_WRAPPED_FIELD)
            }
            for entry in encryption[ENVELOPE_PQ_RECIPIENTS_FIELD]
        ]
    if "provider" in encryption:
        result["encryption"]["provider"] = encryption["provider"]
    return canonical_json(result).encode("utf-8")


def _base64_length(byte_length: int) -> int:
    return 4 * ((byte_length + 2) // 3)


def _envelope_metadata(
    parsed: dict[str, Any],
    digest: str,
    wrapped: str | list[dict[str, str]],
    iv_b64: str,
    *,
    key_wrap: str = DEFAULT_KEY_WRAP,
    provider: dict[str, Any] | None = None,
    pq_wrapped: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Build envelope metadata.

    A list of recipient wraps produces a version 2 envelope. ML-KEM wraps produce a
    version 3 envelope, which has RSA recipient wraps only in the hybrid key wrap.
    """
    recipients = isinstance(wrapped, list)
    version = RECIPIENT_ENVELOPE_VERSION if recipients else 1
    envelope: dict[str, Any] = {
        "version": PQ_ENVELOPE_VERSION if pq_wrapped is not None else version,
        "quarantine_id": parsed["quarantine_id"],
        "created_at": parsed["created_at"],
        "reason": parsed["reason"],
    }
    if "writer_id" in parsed:
        envelope["writer_id"] = parsed["writer_id"]
    if "source" in parsed:
        envelope["source"] = parsed["source"]
    envelope["sha256"] = digest
    encryption: dict[str, Any] = {
        "algorithm": "AES-256-GCM",
        "key_wrap": key_wrap,
        "aad": AAD_FORMAT,
        ENVELOPE_RECIPIENTS_FIELD if recipients else ENVELOPE_WRAPPED_FIELD: wrapped,
        "iv_b64": iv_b64,
    }
    if pq_wrapped is not None:
        if key_wrap == PQ_ONLY_KEY_WRAP:
            for field in (ENVELOPE_RECIPIENTS_FIELD, ENVELOPE_WRAPPED_FIELD):
                encryption.pop(field, None)
        encryption[ENVELOPE_PQ_RECIPIENTS_FIELD] = pq_wrapped
        # Keep the AES-GCM fields last, as in the other versions.
        encryption["iv_b64"] = encryption.pop("iv_b64")
    if provider is not None:
        encryption["provider"] = provider
    envelope["encryption"] = encryption
    return envelope


def estimate_envelope_size(
    value: dict[str, Any],
    wrapped_key_bytes: int,
    *,
    key_wrap: str = DEFAULT_KEY_WRAP,
    provider: dict[str, Any] | None = None,
) -> int:
    """Return the exact serialized size of a v1 envelope (upper bound for provider envelopes)."""
    if wrapped_key_bytes <= 0:
        raise ValueError("wrapped key size must be positive")
    return _estimate_prepared_envelope_size(
        _prepare_decrypted(value), wrapped_key_bytes, key_wrap=key_wrap, provider=provider
    )


def _estimate_prepared_envelope_size(
    prepared: _PreparedDecrypted,
    wrapped_key_bytes: int,
    *,
    key_wrap: str = DEFAULT_KEY_WRAP,
    provider: dict[str, Any] | None = None,
    recipients: Sequence[tuple[str, int]] = (),
    pq_recipients: Sequence[str] = (),
) -> int:
    """Size a v1 envelope, or a v2 envelope from (key id, wrapped bytes) recipients.

    ML-KEM recipient key ids size a v3 envelope with the given version 3 key wrap.
    """
    if wrapped_key_bytes <= 0 or any(size <= 0 for _, size in recipients):
        raise ValueError("wrapped key size must be positive")
    plaintext_bytes = len(prepared.plaintext.encode("utf-8"))
    wrapped: str | list[dict[str, str]] = (
        [
            {"key_id": key_id, ENVELOPE_WRAPPED_FIELD: "A" * _base64_length(size)}
            for key_id, size in recipients
        ]
        if recipients
        else "A" * _base64_length(wrapped_key_bytes)
    )
    envelope = _envelope_metadata(
        dict(prepared.metadata),
        "0" * 64,
        wrapped,
        "A" * _base64_length(12),
        key_wrap=key_wrap,
        provider=provider,
        pq_wrapped=(
            [
                {
                    "key_id": key_id,
                    ENVELOPE_KEM_FIELD: "A" * _base64_length(PQ_CIPHERTEXT_BYTES),
                    ENVELOPE_WRAPPED_FIELD: "A" * _base64_length(PQ_WRAPPED_SHARE_BYTES),
                }
                for key_id in pq_recipients
            ]
            if pq_recipients
            else None
        ),
    )
    envelope["encryption"]["tag_b64"] = "A" * _base64_length(16)
    envelope["ciphertext_b64"] = "A" * _base64_length(plaintext_bytes)
    return len(json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def create_envelope(value: dict[str, Any], public_key_input: str) -> dict[str, Any]:
    prepared = _prepare_decrypted(value)
    plaintext = prepared.plaintext.encode("utf-8")
    key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    wrapped = decode_public_key(public_key_input).encrypt(key, _OAEP)
    envelope = _envelope_metadata(
        dict(prepared.metadata),
        sha256_hex(prepared.plaintext),
        base64.b64encode(wrapped).decode("ascii"),
        base64.b64encode(iv).decode("ascii"),
    )
    return _seal_envelope(envelope, key, iv, plaintext)


async def create_provider_envelope(value: dict[str, Any], provider: WrapProvider) -> dict[str, Any]:
    return await _create_prepared_provider_envelope(_prepare_decrypted(value), provider)


async def _create_prepared_provider_envelope(
    prepared: _PreparedDecrypted, provider: WrapProvider
) -> dict[str, Any]:
    plaintext = prepared.plaintext.encode("utf-8")
    key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    wrapped = await provider.wrap(key)
    info = provider.envelope_provider()
    envelope = _envelope_metadata(
        dict(prepared.metadata),
        sha256_hex(prepared.plaintext),
        base64.b64encode(wrapped).decode("ascii"),
        base64.b64encode(iv).decode("ascii"),
        key_wrap=provider.key_wrap,
        provider=({"name": info.name, "version": info.version} if info is not None else None),
    )
    return _seal_envelope(envelope, key, iv, plaintext)


async def _create_prepared_recipient_envelope(
    prepared: _PreparedDecrypted,
    wrap_recipients: Callable[[bytes], Awaitable[Sequence[RecipientWrap]]],
) -> dict[str, Any]:
    plaintext = prepared.plaintext.encode("utf-8")
    key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    wraps = await wrap_recipients(key)
    envelope = _envelope_metadata(
        dict(prepared.metadata),
        sha256_hex(prepared.plaintext),
        [
            {
                "key_id": wrap.key_id,
                ENVELOPE_WRAPPED_FIELD: base64.b64encode(wrap.wrapped_key).decode("ascii"),
            }
            for wrap in wraps
        ],
        base64.b64encode(iv).decode("ascii"),
    )
    return _seal_envelope(envelope, key, iv, plaintext)


async def _create_prepared_pq_envelope(
    prepared: _PreparedDecrypted,
    key_wrap: str,
    wrap_recipients: Callable[[bytes], Awaitable[Sequence[RecipientWrap]]] | None,
    seal_pq_recipients: Callable[[bytes], Sequence[PqRecipientWrap]],
) -> dict[str, Any]:
    """Write a version 3 envelope; ``wrap_recipients`` is None for the ML-KEM-only wrap."""
    plaintext = prepared.plaintext.encode("utf-8")
    iv = os.urandom(12)
    pq_share = os.urandom(SHARE_BYTES)
    rsa_share = os.urandom(SHARE_BYTES) if wrap_recipients is not None else None
    wraps = await wrap_recipients(rsa_share) if wrap_recipients and rsa_share else ()
    envelope = _envelope_metadata(
        dict(prepared.metadata),
        sha256_hex(prepared.plaintext),
        [
            {
                "key_id": wrap.key_id,
                ENVELOPE_WRAPPED_FIELD: base64.b64encode(wrap.wrapped_key).decode("ascii"),
            }
            for wrap in wraps
        ],
        base64.b64encode(iv).decode("ascii"),
        key_wrap=key_wrap,
        pq_wrapped=[
            {
                "key_id": wrap.key_id,
                ENVELOPE_KEM_FIELD: base64.b64encode(wrap.kem_ct).decode("ascii"),
                ENVELOPE_WRAPPED_FIELD: base64.b64encode(wrap.wrapped_share).decode("ascii"),
            }
            for wrap in seal_pq_recipients(pq_share)
        ],
    )
    return _seal_envelope(envelope, derive_dek(key_wrap, rsa_share, pq_share), iv, plaintext)


def _seal_envelope(
    envelope: dict[str, Any], key: bytes, iv: bytes, plaintext: bytes
) -> dict[str, Any]:
    ciphertext_tag = AESGCM(key).encrypt(iv, plaintext, _aad(envelope))
    envelope["encryption"]["tag_b64"] = base64.b64encode(ciphertext_tag[-16:]).decode("ascii")
    envelope["ciphertext_b64"] = base64.b64encode(ciphertext_tag[:-16]).decode("ascii")
    return envelope


def parse_envelope(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or not isinstance(value.get("encryption"), dict):
        raise ValueError("encrypted quarantine envelope must be an object")
    envelope = dict(value)
    encryption = dict(envelope["encryption"])
    _validate_encryption_metadata(envelope, encryption)
    if not isinstance(envelope.get("quarantine_id"), str) or not QUARANTINE_ID_RE.fullmatch(
        envelope["quarantine_id"]
    ):
        raise ValueError("invalid quarantine_id")
    if envelope.get("reason") not in _REASONS:
        raise ValueError("invalid quarantine reason")
    if not isinstance(envelope.get("sha256"), str) or not re.fullmatch(
        r"[0-9a-f]{64}", envelope["sha256"]
    ):
        raise ValueError("invalid quarantine object digest")
    if envelope["version"] == PQ_ENVELOPE_VERSION:
        _validate_pq_recipients(encryption)
    elif envelope["version"] == RECIPIENT_ENVELOPE_VERSION:
        _validate_recipients(encryption)
    elif ENVELOPE_RECIPIENTS_FIELD in encryption:
        raise ValueError(_INVALID_RECIPIENTS)
    else:
        _validate_base64_field(encryption, ENVELOPE_WRAPPED_FIELD)
    for field in ("iv_b64", "tag_b64"):
        _validate_base64_field(encryption, field)
    if len(base64.b64decode(encryption["iv_b64"], validate=True)) != 12:
        raise ValueError("invalid AES-GCM initialization vector length")
    if len(base64.b64decode(encryption["tag_b64"], validate=True)) != 16:
        raise ValueError("invalid AES-GCM authentication tag length")
    if not isinstance(envelope.get("ciphertext_b64"), str):
        raise ValueError("ciphertext_b64 must be valid base64")
    base64.b64decode(envelope["ciphertext_b64"], validate=True)
    return envelope


def _validate_encryption_metadata(envelope: dict[str, Any], encryption: dict[str, Any]) -> None:
    version = envelope.get("version")
    if isinstance(version, bool) or version not in (
        1,
        RECIPIENT_ENVELOPE_VERSION,
        PQ_ENVELOPE_VERSION,
    ):
        raise ValueError("unsupported quarantine envelope version")
    expected = {
        "algorithm": (
            encryption.get("algorithm"),
            "AES-256-GCM",
            "unsupported quarantine encryption algorithm",
        ),
    }
    for actual, wanted, message in expected.values():
        if actual != wanted:
            raise ValueError(message)
    if version == PQ_ENVELOPE_VERSION:
        if encryption.get("key_wrap") not in PQ_KEY_WRAPS:
            raise ValueError(_UNSUPPORTED_KEY_WRAP)
    elif "provider" in encryption:
        _validate_wrap_provider(encryption)
    elif encryption.get("key_wrap") != DEFAULT_KEY_WRAP:
        raise ValueError(_UNSUPPORTED_KEY_WRAP)
    if encryption.get("aad") not in (None, AAD_FORMAT):
        raise ValueError("unsupported quarantine AAD format")


def _validate_wrap_provider(encryption: dict[str, Any]) -> None:
    key_wrap = encryption.get("key_wrap")
    if not isinstance(key_wrap, str) or not KEY_WRAP_TOKEN_RE.fullmatch(key_wrap):
        raise ValueError(_UNSUPPORTED_KEY_WRAP)
    provider = encryption["provider"]
    if not isinstance(provider, dict) or set(provider) != {"name", "version"}:
        raise ValueError(_INVALID_WRAP_PROVIDER)
    if not isinstance(provider["name"], str) or not KEY_WRAP_TOKEN_RE.fullmatch(provider["name"]):
        raise ValueError(_INVALID_WRAP_PROVIDER)
    version = provider["version"]
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ValueError(_INVALID_WRAP_PROVIDER)


def _validate_recipients(encryption: dict[str, Any]) -> None:
    # Multi-recipient envelopes are native RSA-OAEP only and always bind the AAD.
    if (
        "provider" in encryption
        or ENVELOPE_WRAPPED_FIELD in encryption
        or encryption.get("aad") != AAD_FORMAT
    ):
        raise ValueError(_INVALID_RECIPIENTS)
    entries = encryption.get(ENVELOPE_RECIPIENTS_FIELD)
    if not isinstance(entries, list) or not 0 < len(entries) <= MAX_QUARANTINE_RECIPIENTS:
        raise ValueError(_INVALID_RECIPIENTS)
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"key_id", ENVELOPE_WRAPPED_FIELD}:
            raise ValueError(_INVALID_RECIPIENTS)
        key_id = entry["key_id"]
        if not isinstance(key_id, str) or not RECIPIENT_KEY_ID_RE.fullmatch(key_id):
            raise ValueError(_INVALID_RECIPIENTS)
        if key_id in seen:
            raise ValueError(_INVALID_RECIPIENTS)
        seen.add(key_id)
        _validate_base64_field(entry, ENVELOPE_WRAPPED_FIELD)
        if not entry[ENVELOPE_WRAPPED_FIELD]:
            raise ValueError(_INVALID_RECIPIENTS)


def _validate_pq_recipients(encryption: dict[str, Any]) -> None:
    # Version 3 envelopes are native only. The hybrid wrap also has RSA recipients.
    if encryption["key_wrap"] == HYBRID_KEY_WRAP:
        _validate_recipients(encryption)
    elif (
        "provider" in encryption
        or ENVELOPE_WRAPPED_FIELD in encryption
        or ENVELOPE_RECIPIENTS_FIELD in encryption
        or encryption.get("aad") != AAD_FORMAT
    ):
        raise ValueError(_INVALID_PQ_RECIPIENTS)
    entries = encryption.get(ENVELOPE_PQ_RECIPIENTS_FIELD)
    if not isinstance(entries, list) or not 0 < len(entries) <= MAX_QUARANTINE_RECIPIENTS:
        raise ValueError(_INVALID_PQ_RECIPIENTS)
    seen: set[str] = set()
    for entry in entries:
        seen.add(_validate_pq_recipient(entry, seen))


def _validate_pq_recipient(entry: Any, seen: set[str]) -> str:
    """Validate one ML-KEM recipient entry and return its key id."""
    sizes = {
        ENVELOPE_KEM_FIELD: PQ_CIPHERTEXT_BYTES,
        ENVELOPE_WRAPPED_FIELD: PQ_WRAPPED_SHARE_BYTES,
    }
    if not isinstance(entry, dict) or set(entry) != {"key_id", *sizes}:
        raise ValueError(_INVALID_PQ_RECIPIENTS)
    key_id = entry["key_id"]
    if not isinstance(key_id, str) or not RECIPIENT_KEY_ID_RE.fullmatch(key_id) or key_id in seen:
        raise ValueError(_INVALID_PQ_RECIPIENTS)
    for field, size in sizes.items():
        _validate_base64_field(entry, field)
        if len(base64.b64decode(entry[field], validate=True)) != size:
            raise ValueError(_INVALID_PQ_RECIPIENTS)
    return key_id


def pq_wrap_for(encryption: Mapping[str, Any], key_id: str) -> PqRecipientWrap:
    """Return the ML-KEM wrap of a parsed version 3 envelope for this recipient key id."""
    for entry in encryption.get(ENVELOPE_PQ_RECIPIENTS_FIELD, ()):
        if entry["key_id"] == key_id:
            return PqRecipientWrap(
                key_id,
                base64.b64decode(entry[ENVELOPE_KEM_FIELD], validate=True),
                base64.b64decode(entry[ENVELOPE_WRAPPED_FIELD], validate=True),
            )
    raise RecipientKeyMismatchError(key_id)


def wrapped_key_for(encryption: Mapping[str, Any], key_id: Callable[[], str]) -> bytes:
    """Return the wrapped DEK for the reviewer's key from parsed encryption metadata.

    Version 1 envelopes have one wrap and need no key id. Version 2 envelopes select
    the wrap whose key id matches ``key_id()``, or raise RecipientKeyMismatchError.
    A version 3 hybrid envelope gives the wrapped RSA share in the same way.
    """
    entries = encryption.get(ENVELOPE_RECIPIENTS_FIELD)
    if entries is None:
        return base64.b64decode(encryption[ENVELOPE_WRAPPED_FIELD], validate=True)
    wanted = key_id()
    for entry in entries:
        if entry["key_id"] == wanted:
            return base64.b64decode(entry[ENVELOPE_WRAPPED_FIELD], validate=True)
    raise RecipientKeyMismatchError(wanted)


def _validate_base64_field(encryption: dict[str, Any], field: str) -> None:
    if not isinstance(encryption.get(field), str):
        raise ValueError(f"{field} must be valid base64")
    base64.b64decode(encryption[field], validate=True)


def decrypt_envelope(
    value: Any, private_key_input: str | None, pq_private: MLKEM768PrivateKey | None = None
) -> dict[str, Any]:
    """Decrypt with software keys. Version 3 envelopes need the ML-KEM private key."""
    envelope = parse_envelope(value)
    encryption = envelope["encryption"]
    if "provider" in encryption:
        raise ValueError(
            "unsupported quarantine key wrap provider: unwrap requires the matching "
            "review-tool provider"
        )
    pq_share: bytes | None = None
    if envelope["version"] == PQ_ENVELOPE_VERSION:
        if pq_private is None:
            raise ValueError(
                "version 3 quarantine envelopes need the ML-KEM key of a security key; "
                "decrypt in the review console"
            )
        key_id = pq_recipient_key_id(pq_private.public_key())
        pq_share = open_share(pq_private, pq_wrap_for(encryption, key_id))
        if encryption["key_wrap"] == PQ_ONLY_KEY_WRAP:
            return decrypt_unwrapped_envelope(
                envelope, derive_dek(PQ_ONLY_KEY_WRAP, None, pq_share)
            )
    if private_key_input is None:
        raise ValueError("private key is required")
    private_key = _load_private_key(private_key_input)
    wrapped = wrapped_key_for(encryption, lambda: recipient_key_id(private_key.public_key()))
    key = private_key.decrypt(wrapped, _OAEP)
    return decrypt_unwrapped_envelope(envelope, unwrapped_item_key(envelope, key, pq_share))


def unwrapped_item_key(
    envelope: Mapping[str, Any], unwrapped: bytes, pq_share: bytes | None
) -> bytes:
    """The item key from an RSA unwrap; version 3 hybrid envelopes also need the ML-KEM share."""
    if envelope["version"] != PQ_ENVELOPE_VERSION:
        return unwrapped
    if pq_share is None:
        raise ValueError("this quarantine item also needs the ML-KEM share of a security key")
    return derive_dek(envelope["encryption"]["key_wrap"], unwrapped, pq_share)


def decrypt_unwrapped_envelope(value: Any, key: bytes) -> dict[str, Any]:
    """Verify an envelope after a trusted review tool has unwrapped its DEK."""
    envelope = parse_envelope(value)
    encryption = envelope["encryption"]
    if len(key) != 32:
        raise ValueError("invalid decrypted quarantine key length")
    combined = base64.b64decode(envelope["ciphertext_b64"]) + base64.b64decode(
        encryption["tag_b64"]
    )
    aad = _aad(envelope) if encryption.get("aad") == AAD_FORMAT else None
    plaintext = (
        AESGCM(key).decrypt(base64.b64decode(encryption["iv_b64"]), combined, aad).decode("utf-8")
    )
    if not hmac.compare_digest(sha256_hex(plaintext), envelope["sha256"]):
        raise ValueError("quarantine object digest mismatch")
    parsed = parse_decrypted(json.loads(plaintext))
    for field in ("quarantine_id", "created_at", "reason", "writer_id", "source"):
        if parsed.get(field) != envelope.get(field):
            raise ValueError("quarantine envelope metadata mismatch")
    return parsed
