"""PIV attestation of rsa-oaep recipients in hardware-key mode: fail closed at startup."""

from __future__ import annotations

from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from memory_router import config
from memory_router.envelope import recipient_key_id
from memory_router.hardware_key_settings import RecipientAttestation
from memory_router.recipient_attestation import (
    PIV_FIRMWARE_OID,
    PIV_POLICY_OID,
    RecipientCheck,
    TrustAnchors,
    check_recipients,
    parse_attestations,
    require_attested,
    yubico_trust_anchors,
)
from tests.key_material import rsa_keypair
from tests.piv_attestation import (
    NOW,
    Authority,
    Device,
    PivExtensions,
    authority,
    device,
    entry,
    slot_certificate,
)

RP_ID = "console.example.ts.net"
ORIGIN = f"https://{RP_ID}:9996"
YUBICO_ROOTS = {
    "CN=Yubico PIV Root CA Serial 263751": (
        "63ece914e54dd87915f34033c85af4c0696ba1512f8add66ced738331207b546"
    ),
    "CN=Yubico Attestation Root 1": (
        "62760c6a6ef91679f454c8902b80fd009825b3f25da90f1fbace2ec6586cd5a8"
    ),
}
Keys = tuple[rsa.RSAPublicKey, rsa.RSAPublicKey]


def _public(pem: str) -> rsa.RSAPublicKey:
    key = load_pem_public_key(pem.encode())
    assert isinstance(key, rsa.RSAPublicKey)
    return key


@pytest.fixture(scope="module")
def pems() -> tuple[str, str]:
    return rsa_keypair()[0], rsa_keypair(identity="second")[0]


@pytest.fixture(scope="module")
def keys(pems: tuple[str, str]) -> Keys:
    return _public(pems[0]), _public(pems[1])


@pytest.fixture(scope="module")
def yubikey() -> Device:
    return device()


def _failure(key: rsa.RSAPublicKey, value: str, anchors: TrustAnchors) -> str:
    (check,) = check_recipients([key], value, anchors=anchors, now=NOW)
    assert check.key_id == recipient_key_id(key)
    return str(check.failure)


def test_valid_chains_attest_every_recipient(keys: Keys, yubikey: Device) -> None:
    second = device()
    anchors = TrustAnchors((yubikey.root.certificate, second.root.certificate))
    value = f"{yubikey.attest(keys[0])},\n{second.attest(keys[1])}"
    checks = check_recipients(keys, value, anchors=anchors, now=NOW)
    assert checks == tuple(RecipientCheck(recipient_key_id(key), None) for key in keys)
    assert all(check.attested for check in checks)
    require_attested(checks)


def test_missing_attestation_fails_closed_and_names_the_key_id(keys: Keys, yubikey: Device) -> None:
    checks = check_recipients(keys, yubikey.attest(keys[0]), anchors=yubikey.anchors, now=NOW)
    assert [check.attested for check in checks] == [True, False]
    with pytest.raises(ValueError, match=f"key_id {recipient_key_id(keys[1])}: no attestation"):
        require_attested(checks)


def test_wrong_public_key_fails(keys: Keys, yubikey: Device) -> None:
    other = slot_certificate(keys[1], yubikey.f9)
    failure = _failure(keys[0], entry(keys[0], other, yubikey.f9.certificate), yubikey.anchors)
    assert failure == "the attested public key differs from the recipient public key"
    elliptic = slot_certificate(ec.generate_private_key(ec.SECP256R1()).public_key(), yubikey.f9)
    value = entry(keys[0], elliptic, yubikey.f9.certificate)
    assert "differs" in _failure(keys[0], value, yubikey.anchors)


@pytest.mark.parametrize("subject", ["YubiKey PIV Attestation 9a", "YubiKey PIV Attestation 9c"])
def test_wrong_slot_fails(keys: Keys, yubikey: Device, subject: str) -> None:
    leaf = slot_certificate(keys[0], yubikey.f9, subject=subject)
    failure = _failure(keys[0], entry(keys[0], leaf, yubikey.f9.certificate), yubikey.anchors)
    assert failure == "the certificate is not a YubiKey PIV slot 9d attestation"


@pytest.mark.parametrize(
    "extensions",
    [
        (),
        ((PIV_FIRMWARE_OID, b"\x05\x04\x03"),),
        ((PIV_FIRMWARE_OID, b"\x05\x04"), (PIV_POLICY_OID, b"\x02\x01")),
    ],
)
def test_missing_piv_extension_fails(
    keys: Keys, yubikey: Device, extensions: PivExtensions
) -> None:
    leaf = slot_certificate(keys[0], yubikey.f9, extensions=extensions)
    failure = _failure(keys[0], entry(keys[0], leaf, yubikey.f9.certificate), yubikey.anchors)
    assert failure == "the certificate is not a YubiKey PIV slot 9d attestation"


def test_expired_or_not_yet_valid_certificates_fail(keys: Keys, yubikey: Device) -> None:
    for valid_days in ((-30, -1), (1, 30)):
        leaf = slot_certificate(keys[0], yubikey.f9, valid_days=valid_days)
        value = entry(keys[0], leaf, yubikey.f9.certificate)
        assert "validity period" in _failure(keys[0], value, yubikey.anchors)
    expired_f9 = authority("Test PIV Attestation", yubikey.root, valid_days=(-30, -1))
    value = entry(keys[0], slot_certificate(keys[0], expired_f9), expired_f9.certificate)
    assert "does not lead" in _failure(keys[0], value, yubikey.anchors)
    late = NOW + timedelta(days=3651)
    (check,) = check_recipients(
        [keys[0]], yubikey.attest(keys[0]), anchors=yubikey.anchors, now=late
    )
    assert not check.attested


def test_chain_to_another_root_fails(keys: Keys, yubikey: Device) -> None:
    stranger = device()
    assert "does not lead" in _failure(keys[0], stranger.attest(keys[0]), yubikey.anchors)
    # The bundled Yubico roots never trust a test chain.
    (check,) = check_recipients([keys[0]], yubikey.attest(keys[0]))
    assert check.failure is not None
    assert "does not lead" in check.failure
    lone = entry(keys[0], slot_certificate(keys[0], yubikey.f9))
    assert "does not lead" in _failure(keys[0], lone, yubikey.anchors)


def test_forged_signature_fails(keys: Keys, yubikey: Device) -> None:
    impostor = authority("Test PIV Attestation", authority("Test PIV Root CA", path_length=1))
    forged = slot_certificate(keys[0], impostor)
    value = entry(keys[0], forged, yubikey.f9.certificate, impostor.certificate)
    assert "does not lead" in _failure(keys[0], value, yubikey.anchors)


def test_a_slot_certificate_cannot_issue_an_attestation(keys: Keys, yubikey: Device) -> None:
    signer = ec.generate_private_key(ec.SECP256R1())
    signing_slot = slot_certificate(
        signer.public_key(), yubikey.f9, subject="YubiKey PIV Attestation 9c"
    )
    forged = slot_certificate(keys[0], Authority(signing_slot, signer))
    value = entry(keys[0], forged, signing_slot, yubikey.f9.certificate)
    assert "does not lead" in _failure(keys[0], value, yubikey.anchors)


def test_longer_chain_uses_bundled_intermediates_and_path_length(keys: Keys) -> None:
    root = authority("Test Attestation Root 1", path_length=3)
    intermediate = authority("Test Attestation Intermediate A 1", root, path_length=2)
    piv = authority("Test PIV Attestation A 1", intermediate, path_length=1)
    f9 = authority("Test PIV Attestation", piv)
    value = entry(keys[0], slot_certificate(keys[0], f9), f9.certificate)
    anchors = TrustAnchors((root.certificate,), (intermediate.certificate, piv.certificate))
    assert check_recipients([keys[0]], value, anchors=anchors, now=NOW)[0].attested
    assert "does not lead" in _failure(keys[0], value, TrustAnchors((root.certificate,)))
    below_f9 = authority("Test Extra CA", f9)
    deep = entry(keys[0], slot_certificate(keys[0], below_f9), below_f9.certificate, f9.certificate)
    assert "does not lead" in _failure(keys[0], deep, anchors)


def test_setting_format_errors_do_not_echo_certificate_data(keys: Keys, yubikey: Device) -> None:
    good = yubikey.attest(keys[0])
    key_id, encoded = good.split(":")
    assert set(parse_attestations(f" {good} ")) == {key_id}
    assert parse_attestations("  ") == {}
    many = entry(keys[0], *[yubikey.f9.certificate] * 7)
    for value in (encoded, f"{key_id.upper()}:{encoded}", f"{key_id}:%%%", f"{key_id}:", many):
        with pytest.raises(ValueError, match="entry 1 must be") as caught:
            parse_attestations(value)
        assert encoded[:40] not in str(caught.value)
    with pytest.raises(ValueError, match=f"repeats recipient key_id {key_id}"):
        parse_attestations(f"{good},{good}")
    with pytest.raises(ValueError, match="is not a quarantine recipient"):
        check_recipients([keys[1]], good, anchors=yubikey.anchors, now=NOW)


def test_bundled_roots_are_the_yubico_piv_attestation_roots() -> None:
    anchors = yubico_trust_anchors()
    found = {
        root.subject.rfc4514_string(): root.fingerprint(hashes.SHA256()).hex()
        for root in anchors.roots
    }
    assert found == YUBICO_ROOTS
    for root in anchors.roots:
        root.verify_directly_issued_by(root)
        assert root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    issuers = {item.subject: item for item in (*anchors.roots, *anchors.intermediates)}
    for intermediate in anchors.intermediates:
        intermediate.verify_directly_issued_by(issuers[intermediate.issuer])
    names = {item.subject.rfc4514_string() for item in anchors.intermediates}
    assert {"CN=Yubico PIV Attestation A 1", "CN=Yubico PIV Attestation B 1"} <= names


def _settings(monkeypatch: pytest.MonkeyPatch, **values: str) -> config.RouterSettings:
    for name in (
        "QUARANTINE_HARDWARE_KEY_MODE",
        "WEBAUTHN_RP_ID",
        "WEBAUTHN_ORIGINS",
        "QUARANTINE_PUBLIC_KEY",
        "QUARANTINE_ADDITIONAL_PUBLIC_KEYS",
        "QUARANTINE_RECIPIENT_ATTESTATIONS",
        "QUARANTINE_WRAP_PROVIDER",
        "QUARANTINE_WRAP_SIDECAR_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    return config.load_settings()


def _mode_on(pems: tuple[str, str], **values: str) -> dict[str, str]:
    return {
        "QUARANTINE_HARDWARE_KEY_MODE": "true",
        "WEBAUTHN_RP_ID": RP_ID,
        "WEBAUTHN_ORIGINS": ORIGIN,
        "QUARANTINE_PUBLIC_KEY": pems[0],
        "QUARANTINE_ADDITIONAL_PUBLIC_KEYS": pems[1],
        **values,
    }


def test_startup_fails_closed_without_valid_attestations(
    monkeypatch: pytest.MonkeyPatch, pems: tuple[str, str], keys: Keys, yubikey: Device
) -> None:
    first = recipient_key_id(keys[0])
    mode_on_value = _mode_on(pems)
    with pytest.raises(RuntimeError, match=f"recipient key_id {first}: no attestation is set"):
        _settings(monkeypatch, **mode_on_value)
    one = yubikey.attest(keys[0])
    test_chains = f"{one},{yubikey.attest(keys[1])}"
    mode_on_value_2 = _mode_on(pems, QUARANTINE_RECIPIENT_ATTESTATIONS=test_chains)
    with pytest.raises(RuntimeError, match=f"key_id {first}: the chain does not lead") as caught:
        _settings(monkeypatch, **mode_on_value_2)
    assert "BEGIN" not in str(caught.value)
    assert one[70:110] not in str(caught.value)
    mode_on_value_3 = _mode_on(pems, QUARANTINE_RECIPIENT_ATTESTATIONS="junk")
    with pytest.raises(RuntimeError, match="entry 1 must be"):
        _settings(monkeypatch, **mode_on_value_3)


def test_mode_on_reports_each_recipient(pems: tuple[str, str], keys: Keys) -> None:
    unchecked = config.RouterSettings.model_construct(
        quarantine_public_key=pems[0],
        quarantine_additional_public_keys=pems[1],
        quarantine_hardware_key_mode=True,
        webauthn_rp_id=RP_ID,
        webauthn_origins=ORIGIN,
    )
    service_settings = config.webauthn_settings(unchecked)
    assert service_settings is not None
    assert service_settings.recipients == tuple(
        RecipientAttestation(recipient_key_id(key), False) for key in keys
    )


def test_mode_off_ignores_attestations(
    monkeypatch: pytest.MonkeyPatch, pems: tuple[str, str]
) -> None:
    plain = _settings(monkeypatch, QUARANTINE_PUBLIC_KEY=pems[0])
    assert plain.quarantine_recipient_attestations == ""
    values = _mode_on(pems, QUARANTINE_RECIPIENT_ATTESTATIONS="junk")
    values["QUARANTINE_HARDWARE_KEY_MODE"] = "false"
    service_settings = config.webauthn_settings(_settings(monkeypatch, **values))
    assert service_settings is not None
    assert not service_settings.mode
    assert service_settings.recipients == ()


def test_sidecar_needs_no_attestation(monkeypatch: pytest.MonkeyPatch) -> None:
    sidecar = {
        "QUARANTINE_HARDWARE_KEY_MODE": "true",
        "WEBAUTHN_RP_ID": RP_ID,
        "WEBAUTHN_ORIGINS": ORIGIN,
        "QUARANTINE_WRAP_PROVIDER": "https-sidecar",
        "QUARANTINE_WRAP_SIDECAR_URL": "https://wrap.internal/wrap",
    }
    service_settings = config.webauthn_settings(_settings(monkeypatch, **sidecar))
    assert service_settings is not None
    assert service_settings.mode
    assert service_settings.recipients == ()
    with pytest.raises(RuntimeError, match="requires QUARANTINE_WRAP_PROVIDER=rsa-oaep"):
        _settings(monkeypatch, **sidecar, QUARANTINE_RECIPIENT_ATTESTATIONS="junk")
