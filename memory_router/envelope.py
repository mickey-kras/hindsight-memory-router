from __future__ import annotations

import base64
import hmac
import json
import os
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, get_args

if TYPE_CHECKING:
    from .key_wrap import WrapProvider

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator, model_validator

from .canonical import canonical_json, sha256_hex
from .quarantine_findings import QuarantineScanFinding, validate_scan_findings

AAD_FORMAT = "metadata-v1"
ENVELOPE_WRAPPED_FIELD = "wrapped_key_b64"
DEFAULT_KEY_WRAP = "RSA-OAEP-SHA256"
KEY_WRAP_TOKEN_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
QUARANTINE_ID_RE = re.compile(r"^q_[0-9A-Za-z]+_[0-9a-f]{16}$")
QuarantineReason = Literal[
    "unknown_writer",
    "suspicious_content",
    "suspicious_query",
    "recalled_suspicious_memory",
    "recalled_suspicious_supplemental",
    "recalled_suspicious_aggregate",
    "denied_endpoint",
    "auth_failed",
    "openclaw_suspicious_request",
    "openclaw_unknown_writer",
    "openclaw_suspicious_provider_response",
]
_REASONS = frozenset(get_args(QuarantineReason))
_INVALID_WRAP_PROVIDER = "invalid quarantine key wrap provider"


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


def decode_public_key(value: str) -> rsa.RSAPublicKey:
    trimmed = value.strip()
    if not trimmed:
        raise ValueError("QUARANTINE_PUBLIC_KEY is required")
    try:
        key = serialization.load_pem_public_key(_pem_bytes(trimmed, marker="BEGIN PUBLIC KEY"))
    except Exception as exc:
        raise ValueError("QUARANTINE_PUBLIC_KEY must be PEM or base64-encoded PEM") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("QUARANTINE_PUBLIC_KEY must be an RSA public key")
    if key.key_size < 2048:
        raise ValueError("QUARANTINE_PUBLIC_KEY RSA key must be at least 2048 bits")
    return key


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
        ENVELOPE_WRAPPED_FIELD: encryption[ENVELOPE_WRAPPED_FIELD],
        "iv_b64": encryption["iv_b64"],
    }
    if "provider" in encryption:
        result["encryption"]["provider"] = encryption["provider"]
    return canonical_json(result).encode("utf-8")


def _base64_length(byte_length: int) -> int:
    return 4 * ((byte_length + 2) // 3)


def _envelope_metadata(
    parsed: dict[str, Any],
    digest: str,
    wrapped_key_b64: str,
    iv_b64: str,
    *,
    key_wrap: str = DEFAULT_KEY_WRAP,
    provider: dict[str, Any] | None = None,
) -> dict[str, Any]:
    envelope: dict[str, Any] = {
        "version": 1,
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
        ENVELOPE_WRAPPED_FIELD: wrapped_key_b64,
        "iv_b64": iv_b64,
    }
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
) -> int:
    if wrapped_key_bytes <= 0:
        raise ValueError("wrapped key size must be positive")
    plaintext_bytes = len(prepared.plaintext.encode("utf-8"))
    envelope = _envelope_metadata(
        dict(prepared.metadata),
        "0" * 64,
        "A" * _base64_length(wrapped_key_bytes),
        "A" * _base64_length(12),
        key_wrap=key_wrap,
        provider=provider,
    )
    envelope["encryption"]["tag_b64"] = "A" * _base64_length(16)
    envelope["ciphertext_b64"] = "A" * _base64_length(plaintext_bytes)
    return len(json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def create_envelope(value: dict[str, Any], public_key_input: str) -> dict[str, Any]:
    prepared = _prepare_decrypted(value)
    plaintext = prepared.plaintext.encode("utf-8")
    key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    wrapped = decode_public_key(public_key_input).encrypt(
        key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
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
    for field in (ENVELOPE_WRAPPED_FIELD, "iv_b64", "tag_b64"):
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
    expected = {
        "version": (envelope.get("version"), 1, "unsupported quarantine envelope version"),
        "algorithm": (
            encryption.get("algorithm"),
            "AES-256-GCM",
            "unsupported quarantine encryption algorithm",
        ),
    }
    for actual, wanted, message in expected.values():
        if actual != wanted:
            raise ValueError(message)
    if "provider" in encryption:
        _validate_wrap_provider(encryption)
    elif encryption.get("key_wrap") != DEFAULT_KEY_WRAP:
        raise ValueError("unsupported quarantine key wrapping algorithm")
    if encryption.get("aad") not in (None, AAD_FORMAT):
        raise ValueError("unsupported quarantine AAD format")


def _validate_wrap_provider(encryption: dict[str, Any]) -> None:
    key_wrap = encryption.get("key_wrap")
    if not isinstance(key_wrap, str) or not KEY_WRAP_TOKEN_RE.fullmatch(key_wrap):
        raise ValueError("unsupported quarantine key wrapping algorithm")
    provider = encryption["provider"]
    if not isinstance(provider, dict) or set(provider) != {"name", "version"}:
        raise ValueError(_INVALID_WRAP_PROVIDER)
    if not isinstance(provider["name"], str) or not KEY_WRAP_TOKEN_RE.fullmatch(provider["name"]):
        raise ValueError(_INVALID_WRAP_PROVIDER)
    version = provider["version"]
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ValueError(_INVALID_WRAP_PROVIDER)


def _validate_base64_field(encryption: dict[str, Any], field: str) -> None:
    if not isinstance(encryption.get(field), str):
        raise ValueError(f"{field} must be valid base64")
    base64.b64decode(encryption[field], validate=True)


def decrypt_envelope(value: Any, private_key_input: str) -> dict[str, Any]:
    envelope = parse_envelope(value)
    encryption = envelope["encryption"]
    if "provider" in encryption:
        raise ValueError(
            "unsupported quarantine key wrap provider: unwrap requires the matching "
            "review-tool provider"
        )
    key = _load_private_key(private_key_input).decrypt(
        base64.b64decode(encryption[ENVELOPE_WRAPPED_FIELD]),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return decrypt_unwrapped_envelope(envelope, key)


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
