"""Test-generated PIV attestation chains; no real Yubico key signs anything here."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from memory_router.envelope import recipient_key_id
from memory_router.recipient_attestation import PIV_FIRMWARE_OID, PIV_POLICY_OID, TrustAnchors

NOW = datetime.now(UTC)
SLOT_9D = "YubiKey PIV Attestation 9d"
PublicKey = rsa.RSAPublicKey | ec.EllipticCurvePublicKey
PivExtensions = tuple[tuple[x509.ObjectIdentifier, bytes], ...]
PIV_EXTENSIONS: PivExtensions = ((PIV_FIRMWARE_OID, b"\x05\x04\x03"), (PIV_POLICY_OID, b"\x02\x01"))


@dataclass(frozen=True)
class Authority:
    certificate: x509.Certificate
    key: ec.EllipticCurvePrivateKey


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _builder(
    subject: str, issuer: x509.Name, public_key: PublicKey, valid_days: tuple[int, int]
) -> x509.CertificateBuilder:
    return (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW + timedelta(days=valid_days[0]))
        .not_valid_after(NOW + timedelta(days=valid_days[1]))
    )


def authority(
    subject: str,
    issuer: Authority | None = None,
    *,
    path_length: int | None = 0,
    valid_days: tuple[int, int] = (-30, 3650),
) -> Authority:
    """A CA certificate; without an issuer it is a self-signed root."""
    key = ec.generate_private_key(ec.SECP256R1())
    issuer_name = issuer.certificate.subject if issuer else _name(subject)
    certificate = (
        _builder(subject, issuer_name, key.public_key(), valid_days)
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .sign(issuer.key if issuer else key, hashes.SHA256())
    )
    return Authority(certificate, key)


def slot_certificate(
    public_key: PublicKey,
    issuer: Authority,
    *,
    subject: str = SLOT_9D,
    valid_days: tuple[int, int] = (-30, 3650),
    extensions: PivExtensions = PIV_EXTENSIONS,
) -> x509.Certificate:
    """A slot attestation certificate as a device's F9 key signs it."""
    builder = _builder(subject, issuer.certificate.subject, public_key, valid_days)
    for oid, value in extensions:
        builder = builder.add_extension(x509.UnrecognizedExtension(oid, value), critical=False)
    return builder.sign(issuer.key, hashes.SHA256())


def entry(key: rsa.RSAPublicKey, *certificates: x509.Certificate) -> str:
    """One QUARANTINE_RECIPIENT_ATTESTATIONS entry for this recipient key."""
    pem = b"".join(item.public_bytes(serialization.Encoding.PEM) for item in certificates)
    return f"{recipient_key_id(key)}:{base64.b64encode(pem).decode()}"


@dataclass(frozen=True)
class Device:
    """A test root, a device F9 certificate below it, and the anchors that trust the root."""

    root: Authority
    f9: Authority
    anchors: TrustAnchors

    def attest(self, key: rsa.RSAPublicKey) -> str:
        return entry(key, slot_certificate(key, self.f9), self.f9.certificate)


def device() -> Device:
    root = authority("Test PIV Root CA", path_length=1)
    f9 = authority("Test PIV Attestation", root)
    return Device(root, f9, TrustAnchors((root.certificate,)))
