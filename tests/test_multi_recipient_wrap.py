from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import threading
from collections.abc import Mapping
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from memory_router import app as app_module
from memory_router import config
from memory_router.cli.decrypt_quarantine import run as decrypt_cli
from memory_router.cli.review_agent import ReviewAgent, ReviewAudit
from memory_router.envelope import (
    MAX_QUARANTINE_RECIPIENTS,
    RecipientKeyMismatchError,
    _create_prepared_recipient_envelope,
    _estimate_prepared_envelope_size,
    _prepare_decrypted,
    create_envelope,
    create_provider_envelope,
    decrypt_envelope,
    parse_envelope,
    recipient_key_id,
)
from memory_router.errors import HttpError
from memory_router.key_wrap import (
    RsaOaepWrapProvider,
    decode_recipient_public_keys,
    split_public_key_list,
)
from memory_router.quarantine_store import QuarantineLimits, QuarantineStore
from memory_router.review_unwrap import (
    Pkcs11RsaOaepProvider,
    ReviewProviderId,
    ReviewProviderRegistry,
)
from tests.key_material import rsa_keypair

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
ITEM: dict[str, Any] = {
    "quarantine_id": "q_20260808_0123456789abcdef",
    "created_at": "2026-08-08T12:00:00.000Z",
    "reason": "suspicious_content",
    "writer_id": "main",
    "payload": {"content": "synthetic evidence only"},
}


def _keys(*identities: str) -> list[tuple[str, str]]:
    return [rsa_keypair(identity=identity) for identity in identities]


def _key_id(public_pem: str) -> str:
    key = serialization.load_pem_public_key(public_pem.encode())
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def _b64_pem(public_pem: str) -> str:
    return base64.b64encode(public_pem.encode()).decode("ascii")


async def _multi_envelope(*identities: str) -> dict[str, Any]:
    keys = _keys(*identities)
    provider = RsaOaepWrapProvider(keys[0][0], [public for public, _ in keys[1:]])
    return await _create_prepared_recipient_envelope(
        _prepare_decrypted(ITEM), provider.wrap_recipients
    )


def _copy(value: dict[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(value))


async def test_router_wraps_dek_once_per_recipient_with_spki_key_ids() -> None:
    keys = _keys("primary", "second", "third")
    envelope = await _multi_envelope("primary", "second", "third")

    assert envelope["version"] == 2
    encryption = envelope["encryption"]
    assert "wrapped_key_b64" not in encryption
    assert encryption["key_wrap"] == "RSA-OAEP-SHA256"
    assert encryption["aad"] == "metadata-v1"
    assert [entry["key_id"] for entry in encryption["wrapped_keys"]] == [
        _key_id(public) for public, _ in keys
    ]
    assert len({entry["key_id"] for entry in encryption["wrapped_keys"]}) == 3
    assert len({entry["wrapped_key_b64"] for entry in encryption["wrapped_keys"]}) == 3
    parse_envelope(envelope)
    for _public, private in keys:
        assert decrypt_envelope(envelope, private) == ITEM


async def test_each_wrap_carries_the_same_dek() -> None:
    keys = _keys("primary", "second")
    envelope = await _multi_envelope("primary", "second")
    deks = {
        serialization.load_pem_private_key(private.encode(), password=None).decrypt(  # type: ignore[union-attr]
            base64.b64decode(entry["wrapped_key_b64"]), OAEP
        )
        for (_, private), entry in zip(keys, envelope["encryption"]["wrapped_keys"], strict=True)
    }
    assert len(deks) == 1


async def test_single_key_provider_keeps_todays_envelope() -> None:
    public_pem, private_pem = rsa_keypair(identity="primary")
    provider = RsaOaepWrapProvider(public_pem)
    assert provider.recipients == ()
    with pytest.raises(RuntimeError, match="additional recipient keys"):
        provider.wrap_recipients(b"k" * 32)

    envelope = await create_provider_envelope(ITEM, provider)
    legacy = create_envelope(ITEM, public_pem)
    assert envelope["version"] == legacy["version"] == 1
    assert list(envelope) == list(legacy)
    assert list(envelope["encryption"]) == list(legacy["encryption"])
    assert "wrapped_keys" not in envelope["encryption"]
    assert decrypt_envelope(envelope, private_pem) == ITEM


async def test_non_recipient_key_fails_clearly() -> None:
    envelope = await _multi_envelope("primary", "second")
    outsider_public, outsider_private = rsa_keypair(identity="outsider")

    with pytest.raises(RecipientKeyMismatchError, match="not a recipient") as exc:
        decrypt_envelope(envelope, outsider_private)
    assert exc.value.key_id == _key_id(outsider_public)


async def test_aad_binds_every_recipient_wrap() -> None:
    _, private = rsa_keypair(identity="primary")
    envelope = await _multi_envelope("primary", "second")

    reordered = _copy(envelope)
    reordered["encryption"]["wrapped_keys"].reverse()
    with pytest.raises(InvalidTag):
        decrypt_envelope(reordered, private)

    dropped = _copy(envelope)
    dropped["encryption"]["wrapped_keys"] = dropped["encryption"]["wrapped_keys"][:1]
    with pytest.raises(InvalidTag):
        decrypt_envelope(dropped, private)


async def test_recipient_envelope_size_estimate_is_exact() -> None:
    keys = _keys("primary", "second")
    provider = RsaOaepWrapProvider(keys[0][0], [keys[1][0]])
    prepared = _prepare_decrypted(ITEM)
    envelope = await _create_prepared_recipient_envelope(prepared, provider.wrap_recipients)
    actual = len(json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))

    estimate = _estimate_prepared_envelope_size(
        prepared, provider.wrapped_key_bytes, recipients=provider.recipients
    )
    assert estimate == actual
    assert estimate > _estimate_prepared_envelope_size(prepared, provider.wrapped_key_bytes)
    with pytest.raises(ValueError, match="positive"):
        _estimate_prepared_envelope_size(prepared, 256, recipients=[("0" * 64, 0)])


@pytest.mark.parametrize(
    "mutate",
    [
        lambda enc: enc.update(wrapped_keys=[]),
        lambda enc: enc.update(wrapped_keys="x"),
        lambda enc: enc.update(wrapped_keys=[enc["wrapped_keys"][0]] * 2),
        lambda enc: enc.update(
            wrapped_keys=[enc["wrapped_keys"][0]] * (MAX_QUARANTINE_RECIPIENTS + 1)
        ),
        lambda enc: enc["wrapped_keys"][0].update(key_id="A" * 64),
        lambda enc: enc["wrapped_keys"][0].update(key_id=7),
        lambda enc: enc["wrapped_keys"][0].update(extra="x"),
        lambda enc: enc["wrapped_keys"][0].update(wrapped_key_b64=""),
        lambda enc: enc["wrapped_keys"].append("x"),
        lambda enc: enc.update(wrapped_key_b64="AAAA"),
        lambda enc: enc.pop("aad"),
        lambda enc: enc.update(provider={"name": "kms", "version": 1}),
    ],
)
async def test_parse_rejects_malformed_recipient_wraps(mutate: Any) -> None:
    envelope = await _multi_envelope("primary", "second")
    tampered = _copy(envelope)
    mutate(tampered["encryption"])
    with pytest.raises(ValueError):
        parse_envelope(tampered)


async def test_parse_rejects_mixed_versions() -> None:
    public_pem, _ = rsa_keypair(identity="primary")
    multi = await _multi_envelope("primary", "second")
    single = create_envelope(ITEM, public_pem)

    v1_with_recipients = _copy(single)
    v1_with_recipients["encryption"]["wrapped_keys"] = multi["encryption"]["wrapped_keys"]
    with pytest.raises(ValueError, match="recipient wrapped keys"):
        parse_envelope(v1_with_recipients)

    v2_without_recipients = _copy(single)
    v2_without_recipients["version"] = 2
    with pytest.raises(ValueError, match="recipient wrapped keys"):
        parse_envelope(v2_without_recipients)

    for version in (4, True, "2"):
        unknown = _copy(multi)
        unknown["version"] = version
        with pytest.raises(ValueError, match="unsupported quarantine envelope version"):
            parse_envelope(unknown)


def test_recipient_key_id_is_spki_sha256() -> None:
    public_pem, _ = rsa_keypair(identity="primary")
    key = serialization.load_pem_public_key(public_pem.encode())
    assert isinstance(key, rsa.RSAPublicKey)
    assert recipient_key_id(key) == _key_id(public_pem)


def test_split_public_key_list_accepts_pem_and_base64_forms() -> None:
    (first, _), (second, _) = _keys("primary", "second")
    assert split_public_key_list("") == ()
    assert split_public_key_list(first + second) == (first.strip(), second.strip())
    assert split_public_key_list((first + second).replace("\n", "\\n")) == (
        first.strip(),
        second.strip(),
    )
    assert split_public_key_list(f" {_b64_pem(first)},\n{_b64_pem(second)} ") == (
        _b64_pem(first),
        _b64_pem(second),
    )
    with pytest.raises(ValueError, match="only PEM public key blocks"):
        split_public_key_list(first + "junk")


def test_recipient_keys_fail_closed() -> None:
    (primary, _), (second, _) = _keys("primary", "second")
    small_public, _ = rsa_keypair(1024)
    assert len(decode_recipient_public_keys(primary, [second])) == 2

    with pytest.raises(ValueError, match="entry 1 must be PEM"):
        decode_recipient_public_keys(primary, ["not-a-key"])
    with pytest.raises(ValueError, match="entry 1 RSA key must be at least 2048 bits"):
        decode_recipient_public_keys(primary, [small_public])
    with pytest.raises(ValueError, match="must not repeat a recipient key"):
        decode_recipient_public_keys(primary, [primary])
    value_2 = [second, _b64_pem(second)]
    with pytest.raises(ValueError, match="must not repeat a recipient key"):
        decode_recipient_public_keys(primary, value_2)
    with pytest.raises(ValueError, match="QUARANTINE_PUBLIC_KEY is required"):
        decode_recipient_public_keys("", [second])
    too_many = [
        rsa_keypair(identity=f"extra-{index}")[0] for index in range(MAX_QUARANTINE_RECIPIENTS)
    ]
    with pytest.raises(ValueError, match="must not exceed"):
        decode_recipient_public_keys(primary, too_many)


def test_additional_recipient_settings_fail_at_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    (primary, private), (second, _) = _keys("primary", "second")
    small_public, _ = rsa_keypair(1024)
    monkeypatch.setenv("QUARANTINE_PUBLIC_KEY", _b64_pem(primary))

    for value, message in (
        ("garbage", "QUARANTINE_ADDITIONAL_PUBLIC_KEYS entry 1 must be PEM"),
        (_b64_pem(small_public), "at least 2048 bits"),
        (_b64_pem(primary), "must not repeat a recipient key"),
        (f"{_b64_pem(second)},{_b64_pem(second)}", "must not repeat a recipient key"),
        (second + "trailing", "only PEM public key blocks"),
    ):
        monkeypatch.setenv("QUARANTINE_ADDITIONAL_PUBLIC_KEYS", value)
        with pytest.raises(RuntimeError, match=message) as exc:
            config.load_settings()
        assert "PRIVATE" not in str(exc.value)

    monkeypatch.setenv("QUARANTINE_ADDITIONAL_PUBLIC_KEYS", private)
    with pytest.raises(RuntimeError, match="entry 1 must be PEM") as exc:
        config.load_settings()
    assert "PRIVATE" not in str(exc.value)

    monkeypatch.setenv("QUARANTINE_ADDITIONAL_PUBLIC_KEYS", _b64_pem(second))
    monkeypatch.setenv("QUARANTINE_WRAP_PROVIDER", "https-sidecar")
    monkeypatch.setenv("QUARANTINE_WRAP_SIDECAR_URL", "https://wrap.example")
    with pytest.raises(RuntimeError, match="requires QUARANTINE_WRAP_PROVIDER=rsa-oaep"):
        config.load_settings()

    monkeypatch.delenv("QUARANTINE_WRAP_PROVIDER")
    monkeypatch.delenv("QUARANTINE_WRAP_SIDECAR_URL")
    monkeypatch.delenv("QUARANTINE_PUBLIC_KEY")
    with pytest.raises(RuntimeError, match="QUARANTINE_PUBLIC_KEY is required"):
        config.load_settings()

    monkeypatch.setenv("QUARANTINE_PUBLIC_KEY", _b64_pem(primary))
    settings = config.load_settings()
    assert config.additional_public_keys(settings) == (_b64_pem(second),)
    provider = app_module._build_wrap_provider(settings)
    assert isinstance(provider, RsaOaepWrapProvider)
    assert [key_id for key_id, _ in provider.recipients] == [_key_id(primary), _key_id(second)]

    monkeypatch.setenv("QUARANTINE_ADDITIONAL_PUBLIC_KEYS", "")
    assert app_module._build_wrap_provider(config.load_settings()) is None


async def test_store_put_with_additional_recipients_stores_v2_envelope() -> None:
    keys = _keys("primary", "second")
    repository = SimpleNamespace(
        get=AsyncMock(return_value=None),
        find_memory_state=AsyncMock(return_value=None),
        find_request_state=AsyncMock(return_value=None),
        store=AsyncMock(),
    )
    limiter = SimpleNamespace(
        consume_many=AsyncMock(),
        consume_many_distinct=AsyncMock(),
        with_identity_lock=None,
    )

    async def run_locked(identity: str, operation: Any) -> Any:
        return await operation(limiter)

    limiter.with_identity_lock = run_locked
    provider = RsaOaepWrapProvider(keys[0][0], [keys[1][0]])
    store = QuarantineStore(keys[0][0], repository, QuarantineLimits(), limiter, provider)
    result = await store.put(
        {
            "timestamp": "2026-08-08T00:00:00.000Z",
            "kind": "retain_request",
            "reason": "suspicious_content",
            "writerId": "main",
            "payload": {"items": [{"content": "x"}]},
        }
    )

    stored = repository.store.call_args.args[0]
    envelope = stored["encrypted"]
    assert envelope["version"] == 2
    assert stored["sha256"] == envelope["sha256"] == result["sha256"]
    for _public, private in keys:
        assert decrypt_envelope(envelope, private)["payload"] == {"items": [{"content": "x"}]}


async def test_store_size_charge_counts_every_recipient_wrap() -> None:
    keys = _keys("primary", "second")
    input_ = {
        "timestamp": "2026-08-08T00:00:00.000Z",
        "kind": "retain_request",
        "reason": "suspicious_content",
        "writerId": "main",
        "payload": {"items": [{"content": "x"}]},
    }
    quarantine_id = ITEM["quarantine_id"]
    single = QuarantineStore(keys[0][0], SimpleNamespace(), QuarantineLimits(), SimpleNamespace())
    single_size = len(
        json.dumps(
            await single._encrypt(input_, quarantine_id), separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    )
    multi = QuarantineStore(
        keys[0][0],
        SimpleNamespace(),
        QuarantineLimits(max_item_bytes=single_size),
        SimpleNamespace(),
        RsaOaepWrapProvider(keys[0][0], [keys[1][0]]),
    )
    with pytest.raises(HttpError, match="exceeds configured size limit"):
        multi._assert_item_size(input_, quarantine_id)


class _NativeRecipient:
    identity = ReviewProviderId("RSA-OAEP-SHA256")

    def __init__(self, public_pem: str, private_pem: str) -> None:
        self._key_id = _key_id(public_pem)
        loaded = serialization.load_pem_private_key(private_pem.encode(), password=None)
        assert isinstance(loaded, rsa.RSAPrivateKey)
        self._private = loaded
        self.wrapped: list[bytes] = []

    def recipient_key_id(self) -> str:
        return self._key_id

    def unwrap(self, wrapped_dek: bytes, _envelope: Mapping[str, Any]) -> bytes:
        self.wrapped.append(wrapped_dek)
        return self._private.decrypt(wrapped_dek, OAEP)


async def test_review_registry_picks_the_wrap_for_the_held_key() -> None:
    envelope = await _multi_envelope("primary", "second")
    second_public, second_private = rsa_keypair(identity="second")
    provider = _NativeRecipient(second_public, second_private)

    assert ReviewProviderRegistry([provider]).decrypt(envelope) == ITEM
    assert provider.wrapped == [
        base64.b64decode(envelope["encryption"]["wrapped_keys"][1]["wrapped_key_b64"])
    ]

    outsider = _NativeRecipient(*rsa_keypair(identity="outsider"))
    review_provider_registry = ReviewProviderRegistry([outsider])
    with pytest.raises(RecipientKeyMismatchError):
        review_provider_registry.decrypt(envelope)
    assert outsider.wrapped == []


async def test_review_registry_requires_key_id_for_multi_recipient_envelopes() -> None:
    primary_public, primary_private = rsa_keypair(identity="primary")
    envelope = await _multi_envelope("primary", "second")
    legacy = create_envelope(ITEM, primary_public)
    private = serialization.load_pem_private_key(primary_private.encode(), password=None)
    assert isinstance(private, rsa.RSAPrivateKey)

    class LegacyNative:
        identity = ReviewProviderId("RSA-OAEP-SHA256")

        def unwrap(self, wrapped_dek: bytes, _envelope: Mapping[str, Any]) -> bytes:
            return private.decrypt(wrapped_dek, OAEP)

    class BadKeyId(LegacyNative):
        def recipient_key_id(self) -> object:
            return 1

    registry = ReviewProviderRegistry([LegacyNative()])
    assert registry.decrypt(legacy) == ITEM
    with pytest.raises(ValueError, match="cannot select a recipient wrapped key"):
        registry.decrypt(envelope)
    review_provider_registry_2 = ReviewProviderRegistry([BadKeyId()])
    with pytest.raises(ValueError, match="invalid recipient key id"):
        review_provider_registry_2.decrypt(envelope)


async def test_pkcs11_provider_derives_key_id_from_token_public_numbers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    envelope = await _multi_envelope("primary", "second")
    _, second_private = rsa_keypair(identity="second")
    private = serialization.load_pem_private_key(second_private.encode(), password=None)
    assert isinstance(private, rsa.RSAPrivateKey)
    numbers = private.public_key().public_numbers()
    sessions: list[str] = []

    class FakeKey:
        def __getitem__(self, attribute: int) -> object:
            return {
                6: False,
                7: numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big"),
                8: numbers.e.to_bytes(3, "big"),
            }[attribute]

        def decrypt(self, wrapped: bytes, **_kwargs: Any) -> bytes:
            sessions.append("decrypt")
            return private.decrypt(wrapped, OAEP)

    class FakeSession:
        def __enter__(self) -> FakeSession:
            sessions.append("open")
            return self

        def __exit__(self, *_args: object) -> None:
            pass

        def get_key(self, **_kwargs: Any) -> FakeKey:
            return FakeKey()

    module = SimpleNamespace(
        lib=lambda _path: SimpleNamespace(
            get_token=lambda token_label: SimpleNamespace(open=lambda user_pin: FakeSession())
        ),
        ObjectClass=SimpleNamespace(PRIVATE_KEY=1),
        KeyType=SimpleNamespace(RSA=2),
        Mechanism=SimpleNamespace(RSA_PKCS_OAEP=3, SHA256=4),
        Attribute=SimpleNamespace(ALWAYS_AUTHENTICATE=6, MODULUS=7, PUBLIC_EXPONENT=8),
    )
    monkeypatch.setitem(sys.modules, "pkcs11", module)
    monkeypatch.setitem(
        sys.modules, "pkcs11.mechanisms", SimpleNamespace(MGF=SimpleNamespace(SHA256=5))
    )
    hardware = Pkcs11RsaOaepProvider("module.so", "token", "key", "pin")
    registry = ReviewProviderRegistry([hardware])

    assert registry.decrypt(envelope) == ITEM
    assert registry.decrypt(envelope) == ITEM
    # The key id is read once and cached; each unwrap opens its own session.
    assert sessions == ["open", "open", "decrypt", "open", "decrypt"]
    assert hardware.recipient_key_id() == _key_id(rsa_keypair(identity="second")[0])


async def test_review_agent_reports_a_non_recipient_key(tmp_path: Path) -> None:
    envelope = await _multi_envelope("primary", "second")
    provider = _NativeRecipient(*rsa_keypair(identity="outsider"))
    agent = ReviewAgent(
        0,
        "http://localhost:5173",
        "t" * 32,
        "reviewer",
        ReviewProviderRegistry([provider]),
        ReviewAudit(tmp_path / "audit.sqlite3"),
    )
    thread = threading.Thread(target=agent.serve_forever)
    thread.start()
    try:
        connection = HTTPConnection("127.0.0.1", agent.server_port)
        connection.request(
            "POST",
            "/decrypt",
            json.dumps({"envelope": envelope}),
            headers={
                "Origin": "http://localhost:5173",
                "Authorization": f"Bearer {'t' * 32}",
                "Content-Type": "application/json",
            },
        )
        response = connection.getresponse()
        assert (response.status, json.loads(response.read())) == (
            422,
            {"error": "review_key_not_recipient"},
        )
        connection.close()
    finally:
        agent.shutdown()
        agent.server_close()
        thread.join()


async def test_offline_cli_decrypts_with_any_recipient_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    envelope = await _multi_envelope("primary", "second")
    response = tmp_path / "response.json"
    response.write_text(json.dumps({"encrypted": envelope}))

    for identity in ("primary", "second"):
        monkeypatch.setattr(sys, "stdin", io.StringIO(rsa_keypair(identity=identity)[1]))
        assert decrypt_cli(str(response)) == 0
        assert json.loads(capsys.readouterr().out) == ITEM

    monkeypatch.setattr(sys, "stdin", io.StringIO(rsa_keypair(identity="outsider")[1]))
    assert decrypt_cli(str(response)) == 1
    assert "not a recipient" in capsys.readouterr().err
