"""PIV attestation checks for rsa-oaep quarantine recipients in hardware-key mode."""

from __future__ import annotations

import base64
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa

from .envelope import RECIPIENT_KEY_ID_RE, recipient_key_id
from .yubico_attestation_ca import (
    YUBICO_PIV_ATTESTATION_INTERMEDIATES_PEM,
    YUBICO_PIV_ATTESTATION_ROOTS_PEM,
)

ATTESTATIONS_SETTING = "QUARANTINE_RECIPIENT_ATTESTATIONS"
# Slot 9d is the PIV key management slot: the slot that decrypts.
PIV_DECRYPT_SLOT_SUBJECT = "CN=YubiKey PIV Attestation 9d"
# Yubico extension OIDs of a slot attestation: firmware version and PIN/touch policy.
PIV_FIRMWARE_OID = x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.3")
PIV_POLICY_OID = x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.8")
_PIV_EXTENSION_BYTES = ((PIV_FIRMWARE_OID, 3), (PIV_POLICY_OID, 2))
MAX_ENTRY_CERTIFICATES = 6
_MAX_CA_DEPTH = 4
_ENTRY_SEPARATOR_RE = re.compile(r"[\s,]+")

_NOT_SLOT_9D = "the certificate is not a YubiKey PIV slot 9d attestation"
_WRONG_KEY = "the attested public key differs from the recipient public key"
_NOT_VALID_NOW = "the attestation certificate is outside its validity period"
_NO_CHAIN = "the chain does not lead to a Yubico PIV attestation root with valid certificates"
_MISSING = "no attestation is set"


@dataclass(frozen=True, slots=True)
class TrustAnchors:
    """Trusted roots plus untrusted intermediates that must chain to one of them."""

    roots: tuple[x509.Certificate, ...]
    intermediates: tuple[x509.Certificate, ...] = ()


@dataclass(frozen=True, slots=True)
class RecipientCheck:
    key_id: str
    failure: str | None

    @property
    def attested(self) -> bool:
        return self.failure is None


@cache
def yubico_trust_anchors() -> TrustAnchors:
    return TrustAnchors(
        tuple(x509.load_pem_x509_certificates(YUBICO_PIV_ATTESTATION_ROOTS_PEM)),
        tuple(x509.load_pem_x509_certificates(YUBICO_PIV_ATTESTATION_INTERMEDIATES_PEM)),
    )


def _entry_error(index: int) -> ValueError:
    return ValueError(
        f"{ATTESTATIONS_SETTING} entry {index} must be <key_id>:<base64 PEM certificates> with "
        f"1 to {MAX_ENTRY_CERTIFICATES} certificates"
    )


def parse_attestations(value: str) -> dict[str, tuple[x509.Certificate, ...]]:
    """Parse comma- or whitespace-separated <key_id>:<base64 PEM certificates> entries."""
    parsed: dict[str, tuple[x509.Certificate, ...]] = {}
    entries = [entry for entry in _ENTRY_SEPARATOR_RE.split(value.strip()) if entry]
    for index, entry in enumerate(entries, start=1):
        key_id, separator, encoded = entry.partition(":")
        if not separator or not RECIPIENT_KEY_ID_RE.fullmatch(key_id):
            raise _entry_error(index)
        try:
            chain = tuple(x509.load_pem_x509_certificates(base64.b64decode(encoded, validate=True)))
        except ValueError:
            raise _entry_error(index) from None
        if not 1 <= len(chain) <= MAX_ENTRY_CERTIFICATES:
            raise _entry_error(index)
        if key_id in parsed:
            raise ValueError(f"{ATTESTATIONS_SETTING} repeats recipient key_id {key_id}")
        parsed[key_id] = chain
    return parsed


def _valid_at(certificate: x509.Certificate, now: datetime) -> bool:
    return certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc


def _is_ca(certificate: x509.Certificate, cas_below: int) -> bool:
    try:
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return False
    return constraints.ca and (
        constraints.path_length is None or constraints.path_length >= cas_below
    )


def _issuers(
    certificate: x509.Certificate, candidates: Sequence[x509.Certificate]
) -> Iterator[x509.Certificate]:
    for candidate in candidates:
        if candidate.subject != certificate.issuer:
            continue
        try:
            certificate.verify_directly_issued_by(candidate)
        except (ValueError, TypeError, InvalidSignature):
            continue
        yield candidate


def _chains_to_root(
    certificate: x509.Certificate,
    anchors: TrustAnchors,
    untrusted: Sequence[x509.Certificate],
    now: datetime,
    cas_below: int = 0,
) -> bool:
    if cas_below > _MAX_CA_DEPTH:
        return False
    for issuer in _issuers(certificate, (*anchors.roots, *untrusted)):
        if not (_valid_at(issuer, now) and _is_ca(issuer, cas_below)):
            continue
        if issuer in anchors.roots:
            return True
        if _chains_to_root(issuer, anchors, untrusted, now, cas_below + 1):
            return True
    return False


def _is_slot_9d_attestation(leaf: x509.Certificate) -> bool:
    if leaf.subject.rfc4514_string() != PIV_DECRYPT_SLOT_SUBJECT:
        return False
    for oid, size in _PIV_EXTENSION_BYTES:
        try:
            extension = leaf.extensions.get_extension_for_oid(oid).value
        except x509.ExtensionNotFound:
            return False
        if not isinstance(extension, x509.UnrecognizedExtension) or len(extension.value) != size:
            return False
    return True


def _attests(key_id: str, leaf: x509.Certificate) -> bool:
    attested = leaf.public_key()
    return isinstance(attested, rsa.RSAPublicKey) and recipient_key_id(attested) == key_id


def attestation_failure(
    key_id: str, chain: Sequence[x509.Certificate], anchors: TrustAnchors, now: datetime
) -> str | None:
    """Why this chain does not attest the recipient key; None when it does."""
    leaf, untrusted = chain[0], (*chain[1:], *anchors.intermediates)
    try:
        if not _attests(key_id, leaf):
            return _WRONG_KEY
        if not _is_slot_9d_attestation(leaf):
            return _NOT_SLOT_9D
        if not _valid_at(leaf, now):
            return _NOT_VALID_NOW
        if not _chains_to_root(leaf, anchors, untrusted, now):
            return _NO_CHAIN
    except (ValueError, UnsupportedAlgorithm):
        return "a certificate is malformed"
    return None


def check_recipients(
    keys: Sequence[rsa.RSAPublicKey],
    attestations: str,
    *,
    anchors: TrustAnchors | None = None,
    now: datetime | None = None,
) -> tuple[RecipientCheck, ...]:
    """Check each recipient's slot 9d attestation; the default anchors are Yubico's."""
    trusted = anchors or yubico_trust_anchors()
    at = now or datetime.now(UTC)
    chains = parse_attestations(attestations)
    key_ids = [recipient_key_id(key) for key in keys]
    unknown = next((key_id for key_id in chains if key_id not in key_ids), None)
    if unknown is not None:
        raise ValueError(f"{ATTESTATIONS_SETTING} key_id {unknown} is not a quarantine recipient")
    return tuple(
        RecipientCheck(
            key_id,
            attestation_failure(key_id, chains[key_id], trusted, at)
            if key_id in chains
            else _MISSING,
        )
        for key_id in key_ids
    )


def require_attested(checks: Sequence[RecipientCheck]) -> None:
    """Fail closed on the first recipient without a valid attestation."""
    failed = next((check for check in checks if not check.attested), None)
    if failed is not None:
        raise ValueError(
            "QUARANTINE_HARDWARE_KEY_MODE=true requires a PIV attestation for every rsa-oaep "
            f"recipient in {ATTESTATIONS_SETTING}; recipient key_id {failed.key_id}: "
            f"{failed.failure}"
        )
