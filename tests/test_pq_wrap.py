from __future__ import annotations

import base64
import copy
import json
import threading
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

from memory_router.cli.review_agent import ReviewAgent, ReviewAudit
from memory_router.envelope import (
    RecipientKeyMismatchError,
    _estimate_prepared_envelope_size,
    _prepare_decrypted,
    decrypt_envelope,
    parse_envelope,
    pq_wrap_for,
)
from memory_router.errors import HttpError
from memory_router.key_wrap import RsaOaepWrapProvider
from memory_router.pq_wrap import (
    HYBRID_KEY_WRAP,
    PQ_ONLY_KEY_WRAP,
    PqRecipientWrap,
    PqWrapMode,
    decode_pq_public_key,
    derive_dek,
    open_share,
    pq_recipient_key_id,
    seal_share,
)
from memory_router.quarantine_store import QuarantineLimits, QuarantineStore
from memory_router.review_unwrap import ReviewProviderRegistry
from tests.key_material import rsa_keypair
from tests.test_multi_recipient_wrap import ITEM, _NativeRecipient

INPUT: dict[str, Any] = {
    "timestamp": "2026-08-08T00:00:00.000Z",
    "kind": "retain_request",
    "reason": "suspicious_content",
    "writerId": "main",
    "payload": {"items": [{"content": "x"}]},
}
PQ_KEYS = [MLKEM768PrivateKey.generate() for _ in range(2)]


def _public(key: MLKEM768PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")


def _store(
    mode: PqWrapMode, pq_keys: list[MLKEM768PrivateKey], *, recipients: bool = True, **limits: int
) -> QuarantineStore:
    primary, second = rsa_keypair(identity="primary")[0], rsa_keypair(identity="second")[0]

    async def pq_source() -> tuple[str, ...]:
        return tuple(_public(key) for key in pq_keys)

    return QuarantineStore(
        primary,
        SimpleNamespace(),
        QuarantineLimits(**limits),
        SimpleNamespace(),
        RsaOaepWrapProvider(primary, [second]) if recipients else None,
        None,
        mode,
        pq_source,
    )


async def _envelope(mode: PqWrapMode, pq_keys: list[MLKEM768PrivateKey]) -> dict[str, Any]:
    store = _store(mode, pq_keys)
    await store._refresh_recipients()
    return await store._encrypt(INPUT, ITEM["quarantine_id"])


def test_share_round_trip_and_key_binding() -> None:
    key, other = PQ_KEYS
    key_id = pq_recipient_key_id(key.public_key())
    share = bytes(range(32))
    wrap = seal_share(key.public_key(), key_id, share)

    assert open_share(key, wrap) == share
    assert (len(wrap.kem_ct), len(wrap.wrapped_share)) == (1088, 40)
    for changed in (
        PqRecipientWrap("0" * 64, wrap.kem_ct, wrap.wrapped_share),
        PqRecipientWrap(key_id, wrap.kem_ct, bytes(40)),
    ):
        with pytest.raises(ValueError, match="cannot open its share"):
            open_share(key, changed)
    with pytest.raises(ValueError, match="cannot open its share"):
        open_share(other, wrap)


def test_public_key_and_share_validation() -> None:
    assert pq_recipient_key_id(decode_pq_public_key(_public(PQ_KEYS[0]))) == pq_recipient_key_id(
        PQ_KEYS[0].public_key()
    )
    for value in ("not base64", base64.b64encode(bytes(1183)).decode()):
        with pytest.raises(ValueError, match="ML-KEM-768 encapsulation key"):
            decode_pq_public_key(value)

    share = bytes(32)
    assert derive_dek(HYBRID_KEY_WRAP, share, share) != derive_dek(PQ_ONLY_KEY_WRAP, None, share)
    for key_wrap, rsa_share in (
        ("RSA-OAEP-SHA256", share),
        (HYBRID_KEY_WRAP, None),
        (PQ_ONLY_KEY_WRAP, share),
    ):
        with pytest.raises(ValueError, match="unsupported quarantine key wrapping"):
            derive_dek(key_wrap, rsa_share, share)
    for rsa_share, pq_share in ((bytes(31), share), (share, bytes(33))):
        with pytest.raises(ValueError, match="share length"):
            derive_dek(HYBRID_KEY_WRAP, rsa_share, pq_share)


async def test_hybrid_envelope_needs_an_rsa_key_and_an_ml_kem_key() -> None:
    envelope = await _envelope("hybrid", PQ_KEYS)
    encryption = envelope["encryption"]

    assert envelope["version"] == 3
    assert encryption["key_wrap"] == HYBRID_KEY_WRAP
    assert list(encryption)[-2:] == ["iv_b64", "tag_b64"]
    assert [entry["key_id"] for entry in encryption["pq_wrapped_keys"]] == [
        pq_recipient_key_id(key.public_key()) for key in PQ_KEYS
    ]
    assert len(encryption["wrapped_keys"]) == 2
    for identity in ("primary", "second"):
        private = rsa_keypair(identity=identity)[1]
        for pq_key in PQ_KEYS:
            assert decrypt_envelope(envelope, private, pq_key)["payload"] == INPUT["payload"]

    primary = rsa_keypair(identity="primary")[1]
    with pytest.raises(ValueError, match="need the ML-KEM key"):
        decrypt_envelope(envelope, primary)
    with pytest.raises(ValueError, match="private key is required"):
        decrypt_envelope(envelope, None, PQ_KEYS[0])
    generate_value = MLKEM768PrivateKey.generate()
    with pytest.raises(RecipientKeyMismatchError):
        decrypt_envelope(envelope, primary, generate_value)
    value_2 = rsa_keypair(identity="outsider")[1]
    with pytest.raises(RecipientKeyMismatchError):
        decrypt_envelope(envelope, value_2, PQ_KEYS[0])


async def test_ml_kem_only_envelope_has_no_rsa_recipient() -> None:
    envelope = await _envelope("pq-only", PQ_KEYS[:1])

    assert envelope["version"] == 3
    assert envelope["encryption"]["key_wrap"] == PQ_ONLY_KEY_WRAP
    assert "wrapped_keys" not in envelope["encryption"]
    assert decrypt_envelope(envelope, None, PQ_KEYS[0])["payload"] == INPUT["payload"]
    review_provider_registry = ReviewProviderRegistry(
        [_NativeRecipient(*rsa_keypair(identity="primary"))]
    )
    with pytest.raises(ValueError, match="only the review console"):
        review_provider_registry.decrypt(envelope)


async def test_envelope_binds_the_recipient_lists() -> None:
    envelope = await _envelope("hybrid", PQ_KEYS)
    primary = rsa_keypair(identity="primary")[1]

    for field in ("pq_wrapped_keys", "wrapped_keys"):
        changed = copy.deepcopy(envelope)
        changed["encryption"][field].reverse()
        with pytest.raises(InvalidTag):
            decrypt_envelope(changed, primary, PQ_KEYS[0])


async def test_parse_rejects_malformed_version_3_envelopes() -> None:
    hybrid = await _envelope("hybrid", PQ_KEYS)
    pq_only = await _envelope("pq-only", PQ_KEYS)
    entry = hybrid["encryption"]["pq_wrapped_keys"][0]

    def changed(source: dict[str, Any], **encryption: Any) -> dict[str, Any]:
        result = copy.deepcopy(source)
        for name, value in encryption.items():
            if value is None:
                result["encryption"].pop(name, None)
            else:
                result["encryption"][name] = value
        return result

    for envelope, message in (
        (changed(hybrid, key_wrap="RSA-OAEP-SHA256"), "key wrapping algorithm"),
        (changed(hybrid, wrapped_keys=None), "recipient wrapped keys"),
        (changed(hybrid, pq_wrapped_keys=None), "ML-KEM recipient"),
        (changed(hybrid, pq_wrapped_keys=[]), "ML-KEM recipient"),
        (changed(hybrid, pq_wrapped_keys=[entry] * 2), "ML-KEM recipient"),
        (changed(hybrid, pq_wrapped_keys=[{**entry, "key_id": "x"}]), "ML-KEM recipient"),
        (changed(hybrid, pq_wrapped_keys=[{**entry, "kem_ct_b64": "AAAA"}]), "ML-KEM recipient"),
        (changed(hybrid, pq_wrapped_keys=[{**entry, "extra": 1}]), "ML-KEM recipient"),
        (changed(hybrid, pq_wrapped_keys=[entry] * 9), "ML-KEM recipient"),
        (changed(pq_only, wrapped_keys=hybrid["encryption"]["wrapped_keys"]), "ML-KEM recipient"),
        (changed(pq_only, aad=None), "ML-KEM recipient"),
    ):
        with pytest.raises(ValueError, match=message):
            parse_envelope(envelope)
    value_3 = parse_envelope(hybrid)["encryption"]
    with pytest.raises(RecipientKeyMismatchError):
        pq_wrap_for(value_3, "0" * 64)


async def test_store_writes_rsa_envelopes_without_an_ml_kem_key() -> None:
    for mode in ("hybrid", "pq-only"):
        envelope = await _envelope(mode, [])
        assert (envelope["version"], envelope["encryption"]["key_wrap"]) == (2, "RSA-OAEP-SHA256")

    # The hybrid wrap needs RSA recipients that the envelope names.
    single = _store("hybrid", PQ_KEYS, recipients=False)
    await single._refresh_recipients()
    assert (await single._encrypt(INPUT, ITEM["quarantine_id"]))["version"] == 1
    off = _store("off", PQ_KEYS)
    await off._refresh_recipients()
    assert (await off._encrypt(INPUT, ITEM["quarantine_id"]))["version"] == 2


async def test_store_sizes_and_compares_version_3_envelopes() -> None:
    for mode in ("hybrid", "pq-only"):
        store = _store(mode, PQ_KEYS)
        await store._refresh_recipients()
        envelope = await store._encrypt(INPUT, ITEM["quarantine_id"])
        size = len(json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode())
        prepared = _prepare_decrypted(store._decrypted(INPUT, ITEM["quarantine_id"]))
        recipients = store._recipient_provider()
        assert size == _estimate_prepared_envelope_size(
            prepared,
            256,
            key_wrap=store._key_wrap(),
            recipients=recipients.recipients if recipients else (),
            pq_recipients=[entry["key_id"] for entry in envelope["encryption"]["pq_wrapped_keys"]],
        )
        assert store._wrap_is_current(envelope)
        assert not _store(mode, PQ_KEYS[:1])._wrap_is_current(envelope)
        fewer = _store(mode, PQ_KEYS[:1])
        await fewer._refresh_recipients()
        assert not fewer._wrap_is_current(envelope)

        small = _store(mode, PQ_KEYS, max_item_bytes=size - 1)
        await small._refresh_recipients()
        with pytest.raises(HttpError, match="exceeds configured size limit"):
            small._assert_item_size(INPUT, ITEM["quarantine_id"])


async def test_review_registry_joins_the_token_share_and_the_ml_kem_share() -> None:
    envelope = await _envelope("hybrid", PQ_KEYS)
    provider = _NativeRecipient(*rsa_keypair(identity="second"))
    registry = ReviewProviderRegistry([provider])
    encryption = parse_envelope(envelope)["encryption"]
    share = open_share(
        PQ_KEYS[1], pq_wrap_for(encryption, pq_recipient_key_id(PQ_KEYS[1].public_key()))
    )

    decrypted, key_id = registry.decrypt_with_key_id(envelope, share)
    assert decrypted["payload"] == INPUT["payload"]
    assert key_id == provider.recipient_key_id()
    with pytest.raises(ValueError, match="also needs the ML-KEM share"):
        registry.decrypt(envelope)
    bytes_value = bytes(32)
    with pytest.raises(InvalidTag):
        registry.decrypt_with_key_id(envelope, bytes_value)


async def test_review_agent_takes_the_ml_kem_share(tmp_path: Path) -> None:
    envelope = await _envelope("hybrid", PQ_KEYS)
    encryption = parse_envelope(envelope)["encryption"]
    share = open_share(
        PQ_KEYS[0], pq_wrap_for(encryption, pq_recipient_key_id(PQ_KEYS[0].public_key()))
    )
    agent = ReviewAgent(
        0,
        "http://localhost:5173",
        "t" * 32,
        "reviewer",
        ReviewProviderRegistry([_NativeRecipient(*rsa_keypair(identity="primary"))]),
        ReviewAudit(tmp_path / "audit.sqlite3"),
    )
    thread = threading.Thread(target=agent.serve_forever)
    thread.start()

    def post(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        connection = HTTPConnection("127.0.0.1", agent.server_port)
        connection.request(
            "POST",
            "/decrypt",
            json.dumps(body),
            headers={
                "Origin": "http://localhost:5173",
                "Authorization": f"Bearer {'t' * 32}",
                "Content-Type": "application/json",
            },
        )
        response = connection.getresponse()
        result = (response.status, json.loads(response.read()))
        connection.close()
        return result

    try:
        encoded = base64.b64encode(share).decode()
        status, body = post({"envelope": envelope, "pq_share_b64": encoded})
        assert status == 200
        assert body["decrypted"]["payload"] == INPUT["payload"]
        assert post({"envelope": envelope}) == (422, {"error": "review_decrypt_failed"})
        for invalid in (1, "AAAA", "not base64"):
            assert post({"envelope": envelope, "pq_share_b64": invalid}) == (
                400,
                {"error": "invalid_envelope"},
            )
        assert post({"envelope": envelope, "other": 1}) == (400, {"error": "invalid_envelope"})
    finally:
        agent.shutdown()
        agent.server_close()
        thread.join()
