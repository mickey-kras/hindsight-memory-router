"""WebAuthn ceremonies, store, settings, and startup checks of the hardware-key console mode."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path

import pytest

from memory_router import config
from memory_router.db import Database, Tx, create_database
from memory_router.errors import HttpError
from memory_router.hardware_key import (
    HardwareKeyService,
    StepUpBinding,
    StepUpProof,
    parse_step_up,
    start_hardware_key_mode,
    validate_label,
)
from memory_router.hardware_key_settings import (
    RecipientAttestation,
    WebAuthnSettings,
    parse_webauthn_origins,
    validate_rp_id,
)
from memory_router.hardware_key_store import (
    CREDENTIAL_AUDIT_ID,
    SESSION_MAX_LIFETIME_MS,
    AuditRecord,
    ConsoleSession,
    DecryptKey,
    HardwareKeyStore,
    enrolled_credential_count,
    parse_session_token,
)
from tests.key_material import rsa_keypair
from tests.webauthn_soft_key import SoftKey

RP_ID = "console.example.ts.net"
ORIGIN = "https://console.example.ts.net:9996"
OWNER = "admin_token:review"
ITEM = "q_item_0123456789abcdef"
SHA = "a" * 64


def settings(*, mode: bool = True, postpone: bool = False) -> WebAuthnSettings:
    return WebAuthnSettings(RP_ID, (ORIGIN,), mode, 900, postpone)


@pytest.fixture
async def database(tmp_path: Path) -> AsyncIterator[Database]:
    db = await create_database(f"sqlite:{tmp_path / 'hardware.db'}")
    yield db
    await db.close()


@pytest.fixture
async def service(database: Database) -> HardwareKeyService:
    store = HardwareKeyStore(database)
    await store.initialize()
    return HardwareKeyService(settings(), store)


async def enroll(service: HardwareKeyService, key: SoftKey, label: str = "key") -> str:
    options = await service.registration_options(label, OWNER)
    credential = key.register(options, origin=ORIGIN)
    stored = await service.register(
        StepUpProof(options["challenge_id"], credential),
        label,
        OWNER,
        AuditRecord(CREDENTIAL_AUDIT_ID, "credential_enrolled", {}, OWNER),
    )
    return stored.credential_ref


async def login(service: HardwareKeyService, key: SoftKey) -> str:
    options = await service.login_options()
    issued = await service.login(
        StepUpProof(options["challenge_id"], key.assertion(options, origin=ORIGIN))
    )
    return issued.token


async def events(database: Database, target: str) -> list[dict[str, object]]:
    async with database.transaction() as tx:
        rows = await tx.fetchall(
            "SELECT event_type, details FROM quarantine_events WHERE quarantine_id=? "
            "ORDER BY occurred_at",
            (target,),
        )
    return [{"type": row["event_type"], **json.loads(str(row["details"]))} for row in rows]


async def test_registration_stores_credential_and_audits_enrollment(
    service: HardwareKeyService, database: Database
) -> None:
    key = SoftKey()
    reference = await enroll(service, key, "yubikey-a")

    [credential] = await service.store.credentials()
    assert credential.credential_ref == reference
    assert credential.credential_id == key.id
    assert credential.label == "yubikey-a"
    [event] = await events(database, CREDENTIAL_AUDIT_ID)
    assert event == {
        "type": "credential_enrolled",
        "credential": reference,
        "label": "yubikey-a",
        "actor": OWNER,
    }


async def test_registration_options_require_user_verification_and_exclude_enrolled(
    service: HardwareKeyService,
) -> None:
    first = SoftKey()
    await enroll(service, first)
    options = await service.registration_options("second", OWNER)
    public_key = options["public_key"]
    assert public_key["rp"] == {"name": "Memory Router", "id": RP_ID}
    assert public_key["authenticatorSelection"]["userVerification"] == "required"
    assert [entry["id"] for entry in public_key["excludeCredentials"]] == [first.id]


@pytest.mark.parametrize(
    ("origin", "rp_id"),
    [
        ("https://evil.example.com", None),
        ("https://console.example.ts.net", None),
        (ORIGIN, "evil.example.com"),
    ],
)
async def test_registration_rejects_wrong_origin_or_rp_id(
    service: HardwareKeyService, origin: str, rp_id: str | None
) -> None:
    key = SoftKey()
    options = await service.registration_options("key", OWNER)
    credential = key.register(options, origin=origin, rp_id=rp_id)
    step_up_proof_6 = StepUpProof(options["challenge_id"], credential)
    audit_record = AuditRecord(CREDENTIAL_AUDIT_ID, "credential_enrolled", {}, OWNER)
    with pytest.raises(HttpError) as error:
        await service.register(
            step_up_proof_6,
            "key",
            OWNER,
            audit_record,
        )
    assert error.value.code == "hardware_key_registration_invalid"
    assert await service.store.credential_count() == 0


async def test_registration_requires_user_verification(service: HardwareKeyService) -> None:
    key = SoftKey(user_verified=False)
    with pytest.raises(HttpError) as error:
        await enroll(service, key)
    assert error.value.code == "hardware_key_registration_invalid"


async def test_registration_binds_label_owner_and_duplicates(
    service: HardwareKeyService,
) -> None:
    key = SoftKey()
    options = await service.registration_options("key", OWNER)
    audit = AuditRecord(CREDENTIAL_AUDIT_ID, "credential_enrolled", {}, OWNER)
    proof = StepUpProof(options["challenge_id"], key.register(options, origin=ORIGIN))
    with pytest.raises(HttpError) as error:
        await service.register(proof, "other", OWNER, audit)
    assert error.value.code == "hardware_key_binding_mismatch"
    options = await service.registration_options("key", OWNER)
    proof = StepUpProof(options["challenge_id"], key.register(options, origin=ORIGIN))
    with pytest.raises(HttpError) as error:
        await service.register(proof, "key", "another-owner", audit)
    assert error.value.code == "hardware_key_challenge_invalid"
    await enroll(service, key)
    with pytest.raises(HttpError) as error:
        await enroll(service, key)
    assert error.value.code == "hardware_key_enrolled"


async def test_login_issues_short_session_for_any_enrolled_key(
    service: HardwareKeyService,
) -> None:
    first, second = SoftKey(), SoftKey()
    await enroll(service, first)
    second_ref = await enroll(service, second)

    options = await service.login_options()
    assert {entry["id"] for entry in options["public_key"]["allowCredentials"]} == {
        first.id,
        second.id,
    }
    assert options["public_key"]["userVerification"] == "required"
    token = await login(service, second)
    session = await service.store.authenticate(f"Bearer {token}")
    assert session is not None
    assert session.credential_ref == second_ref
    assert await service.store.authenticate(f"Bearer {token}x") is None
    assert await service.store.authenticate("Bearer mrhk_short.secret") is None
    await service.store.revoke_session(session.session_ref)
    assert await service.store.authenticate(f"Bearer {token}") is None


async def test_login_without_enrolled_keys_is_refused(service: HardwareKeyService) -> None:
    with pytest.raises(HttpError) as error:
        await service.login_options()
    assert error.value.code == "hardware_key_none_enrolled"


@pytest.mark.parametrize(
    ("origin", "rp_id"),
    [("https://evil.example.com", None), (ORIGIN, "example.ts.net")],
)
async def test_login_rejects_wrong_origin_or_rp_id(
    service: HardwareKeyService,
    origin: str,
    rp_id: str | None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    key = SoftKey()
    await enroll(service, key)
    options = await service.login_options()
    step_up_proof = StepUpProof(
        options["challenge_id"], key.assertion(options, origin=origin, rp_id=rp_id)
    )
    with pytest.raises(HttpError) as error:
        await service.login(step_up_proof)
    assert error.value.code == "hardware_key_assertion_invalid"
    assert "hardware-key-assertion-invalid" in [
        getattr(record, "reason", None) for record in caplog.records
    ]


async def test_login_rejects_unknown_credential_and_missing_user_verification(
    service: HardwareKeyService,
) -> None:
    await enroll(service, SoftKey())
    options = await service.login_options()
    step_up_proof_2 = StepUpProof(
        options["challenge_id"], SoftKey().assertion(options, origin=ORIGIN)
    )
    with pytest.raises(HttpError):
        await service.login(step_up_proof_2)
    no_pin = SoftKey()
    await enroll(service, no_pin)
    no_pin.user_verified = False
    options = await service.login_options()
    step_up_proof_3 = StepUpProof(options["challenge_id"], no_pin.assertion(options, origin=ORIGIN))
    with pytest.raises(HttpError) as error:
        await service.login(step_up_proof_3)
    assert error.value.code == "hardware_key_assertion_invalid"
    options = await service.login_options()
    step_up_proof_7 = StepUpProof(options["challenge_id"], {"id": "garbage"})
    with pytest.raises(HttpError):
        await service.login(step_up_proof_7)


async def test_replayed_challenge_is_rejected(service: HardwareKeyService) -> None:
    key = SoftKey()
    await enroll(service, key)
    options = await service.login_options()
    assertion = key.assertion(options, origin=ORIGIN)
    await service.login(StepUpProof(options["challenge_id"], assertion))
    step_up_proof_8 = StepUpProof(options["challenge_id"], assertion)
    with pytest.raises(HttpError) as error:
        await service.login(step_up_proof_8)
    assert error.value.code == "hardware_key_challenge_invalid"


async def test_sign_count_regression_is_rejected(service: HardwareKeyService) -> None:
    key = SoftKey(sign_count=10)
    await enroll(service, key)
    await login(service, key)
    key.sign_count = 3  # a cloned key reports an older counter
    options = await service.login_options()
    step_up_proof_4 = StepUpProof(options["challenge_id"], key.assertion(options, origin=ORIGIN))
    with pytest.raises(HttpError) as error:
        await service.login(step_up_proof_4)
    assert error.value.code == "hardware_key_assertion_invalid"


async def test_concurrent_sign_count_update_is_rejected(service: HardwareKeyService) -> None:
    key = SoftKey()
    reference = await enroll(service, key)
    assert await service.store.record_use(reference, 0, 5, "now")
    assert not await service.store.record_use(reference, 0, 6, "now")


async def _session(service: HardwareKeyService, key: SoftKey) -> ConsoleSession:
    token = await login(service, key)
    session = await service.store.authenticate(f"Bearer {token}")
    assert session is not None
    return session


async def test_non_ascii_label_and_detail_bind(service: HardwareKeyService) -> None:
    key = SoftKey()
    reference = await enroll(service, key, label="clé-secours")
    session = await _session(service, key)
    binding = StepUpBinding("reject", ITEM, SHA, {"reason": "doublon équipe"})
    options = await service.step_up_options(session, binding)
    proof = StepUpProof(options["challenge_id"], key.assertion(options, origin=ORIGIN))
    assert await service.verify_step_up(session, proof, binding, ITEM) == reference


async def test_step_up_confirms_bound_action_once_and_audits(
    service: HardwareKeyService, database: Database
) -> None:
    key = SoftKey()
    reference = await enroll(service, key)
    session = await _session(service, key)
    binding = StepUpBinding("approve", ITEM, SHA)
    options = await service.step_up_options(session, binding)
    proof = StepUpProof(options["challenge_id"], key.assertion(options, origin=ORIGIN))

    confirmed = await service.verify_step_up(
        session, proof, binding, ITEM, {"decrypt_key_id": "b" * 64}
    )

    assert confirmed == reference
    [event] = await events(database, ITEM)
    assert event == {
        "type": "hardware_key_confirmed",
        "action": "approve",
        "credential": reference,
        "decrypt_key_id": "b" * 64,
        "actor": f"hardware_key:{reference}",
    }
    with pytest.raises(HttpError) as error:
        await service.verify_step_up(session, proof, binding, ITEM)
    assert error.value.code == "hardware_key_challenge_invalid"


async def _set_expiry(database: Database, session_ref: str, expires_at_ms: int) -> None:
    async with database.transaction() as tx:
        await tx.execute(
            "UPDATE console_sessions SET expires_at_ms=? WHERE session_ref=?",
            (expires_at_ms, session_ref),
        )


async def test_verified_step_up_starts_the_session_lifetime_again(
    service: HardwareKeyService, database: Database
) -> None:
    key = SoftKey()
    await enroll(service, key)
    token = await login(service, key)
    session = await _session_for(service, token)
    # Leave one minute of the lifetime.
    almost_over = session.expires_at_ms - (service.settings.session_ttl_seconds - 60) * 1000
    await _set_expiry(database, session.session_ref, almost_over)
    binding = StepUpBinding("reject", ITEM, SHA)

    options = await service.step_up_options(session, binding)
    wrong = StepUpBinding("approve", ITEM, SHA)
    proof = StepUpProof(options["challenge_id"], key.assertion(options, origin=ORIGIN))
    with pytest.raises(HttpError):
        await service.verify_step_up(session, proof, wrong, ITEM)
    # A refused confirmation does not renew the session.
    assert (await _session_for(service, token)).expires_at_ms == almost_over

    options = await service.step_up_options(session, binding)
    proof = StepUpProof(options["challenge_id"], key.assertion(options, origin=ORIGIN))
    await service.verify_step_up(session, proof, binding, ITEM)
    assert (await _session_for(service, token)).expires_at_ms >= session.expires_at_ms


async def test_an_ended_session_is_not_renewed(
    service: HardwareKeyService, database: Database
) -> None:
    key = SoftKey()
    await enroll(service, key)
    token = await login(service, key)
    session = await _session_for(service, token)
    await _set_expiry(database, session.session_ref, 1)
    await service.store.extend_session(session.session_ref, 60_000)
    assert await service.store.authenticate(f"Bearer {token}") is None


async def test_a_renewal_does_not_pass_the_absolute_session_lifetime(
    service: HardwareKeyService, database: Database
) -> None:
    key = SoftKey()
    await enroll(service, key)
    token = await login(service, key)
    session = await _session_for(service, token)
    ttl_ms = service.settings.session_ttl_seconds * 1000
    signed_in = session.expires_at_ms - ttl_ms
    async with database.transaction() as tx:
        row = await tx.fetchone(
            "SELECT absolute_expires_at_ms FROM console_sessions WHERE session_ref=?",
            (session.session_ref,),
        )
    assert row is not None
    assert int(row["absolute_expires_at_ms"]) == signed_in + SESSION_MAX_LIFETIME_MS

    # One minute remains before the absolute end, so a renewal gives no more than that.
    limit = session.expires_at_ms + 60_000
    async with database.transaction() as tx:
        await tx.execute(
            "UPDATE console_sessions SET absolute_expires_at_ms=? WHERE session_ref=?",
            (limit, session.session_ref),
        )
    await service.store.extend_session(session.session_ref, 10 * ttl_ms)
    assert (await _session_for(service, token)).expires_at_ms == limit
    await service.store.extend_session(session.session_ref, 10 * ttl_ms)
    assert (await _session_for(service, token)).expires_at_ms == limit


async def test_initialize_adds_the_absolute_end_time_to_an_existing_table(
    database: Database,
) -> None:
    async with database.transaction() as tx:
        await tx.execute(
            "CREATE TABLE console_sessions (session_ref TEXT PRIMARY KEY, "
            "secret_digest TEXT NOT NULL, credential_ref TEXT NOT NULL, "
            "expires_at_ms BIGINT NOT NULL)"
        )
    store = HardwareKeyStore(database)
    await store.initialize()
    await store.initialize()
    async with database.transaction() as tx:
        assert await tx.column_exists("console_sessions", "absolute_expires_at_ms")


async def test_a_session_from_before_the_absolute_limit_is_not_renewed(
    service: HardwareKeyService, database: Database
) -> None:
    key = SoftKey()
    await enroll(service, key)
    token = await login(service, key)
    session = await _session_for(service, token)
    async with database.transaction() as tx:
        await tx.execute(
            "UPDATE console_sessions SET absolute_expires_at_ms=NULL WHERE session_ref=?",
            (session.session_ref,),
        )
    await service.store.extend_session(session.session_ref, 3_600_000)
    assert (await _session_for(service, token)).expires_at_ms == session.expires_at_ms


async def _session_for(service: HardwareKeyService, token: str) -> ConsoleSession:
    session = await service.store.authenticate(f"Bearer {token}")
    assert session is not None
    return session


@pytest.mark.parametrize(
    "other",
    [
        StepUpBinding("approve", "q_item_fedcba9876543210", SHA),
        StepUpBinding("approve", ITEM, "c" * 64),
        StepUpBinding("reject", ITEM, SHA),
        StepUpBinding("cleanup", detail={"expected_count": 2}),
    ],
)
async def test_step_up_bound_to_another_item_digest_or_action_is_rejected(
    service: HardwareKeyService, other: StepUpBinding
) -> None:
    key = SoftKey()
    await enroll(service, key)
    session = await _session(service, key)
    options = await service.step_up_options(session, StepUpBinding("approve", ITEM, SHA))
    proof = StepUpProof(options["challenge_id"], key.assertion(options, origin=ORIGIN))
    with pytest.raises(HttpError) as error:
        await service.verify_step_up(session, proof, other, ITEM)
    assert error.value.code == "hardware_key_binding_mismatch"
    # The mismatch consumed the challenge: the original binding cannot reuse it.
    step_up_binding = StepUpBinding("approve", ITEM, SHA)
    with pytest.raises(HttpError) as error:
        await service.verify_step_up(session, proof, step_up_binding, ITEM)
    assert error.value.code == "hardware_key_challenge_invalid"


async def test_step_up_challenge_belongs_to_its_session(service: HardwareKeyService) -> None:
    key = SoftKey()
    await enroll(service, key)
    first = await _session(service, key)
    second = await _session(service, key)
    binding = StepUpBinding("reject", ITEM, SHA)
    options = await service.step_up_options(first, binding)
    proof = StepUpProof(options["challenge_id"], key.assertion(options, origin=ORIGIN))
    with pytest.raises(HttpError) as error:
        await service.verify_step_up(second, proof, binding, ITEM)
    assert error.value.code == "hardware_key_challenge_invalid"


async def test_login_challenge_cannot_confirm_an_action(service: HardwareKeyService) -> None:
    key = SoftKey()
    await enroll(service, key)
    session = await _session(service, key)
    options = await service.login_options()
    proof = StepUpProof(options["challenge_id"], key.assertion(options, origin=ORIGIN))
    step_up_binding_2 = StepUpBinding("reject", ITEM, SHA)
    with pytest.raises(HttpError) as error:
        await service.verify_step_up(session, proof, step_up_binding_2, ITEM)
    assert error.value.code == "hardware_key_challenge_invalid"


async def test_expired_challenge_is_rejected(
    service: HardwareKeyService, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = SoftKey()
    await enroll(service, key)
    options = await service.login_options()
    import memory_router.hardware_key_store as store_module

    real_now = store_module.now_ms

    async def later(tx: Tx) -> int:
        return await real_now(tx) + 3_600_000

    monkeypatch.setattr(store_module, "now_ms", later)
    step_up_proof_5 = StepUpProof(options["challenge_id"], key.assertion(options, origin=ORIGIN))
    with pytest.raises(HttpError) as error:
        await service.login(step_up_proof_5)
    assert error.value.code == "hardware_key_challenge_invalid"


async def test_open_challenges_are_capped(
    service: HardwareKeyService, monkeypatch: pytest.MonkeyPatch
) -> None:
    import memory_router.hardware_key_store as store_module

    key = SoftKey()
    await enroll(service, key)
    await enroll(service, SoftKey())
    session = await service.store.authenticate(f"Bearer {await login(service, key)}")
    assert session is not None
    monkeypatch.setattr(store_module, "MAX_OPEN_CHALLENGES", 2)
    binding = StepUpBinding("reject", "q_1", "a" * 64)
    await service.step_up_options(session, binding)
    await service.step_up_options(session, binding)
    with pytest.raises(HttpError) as error:
        await service.step_up_options(session, binding)
    assert error.value.status == 429
    assert (await service.login_options())["challenge_id"]


async def test_login_challenges_cannot_starve_step_up(
    service: HardwareKeyService, monkeypatch: pytest.MonkeyPatch
) -> None:
    import memory_router.hardware_key_store as store_module

    key = SoftKey()
    await enroll(service, key)
    await enroll(service, SoftKey())
    session = await service.store.authenticate(f"Bearer {await login(service, key)}")
    assert session is not None
    monkeypatch.setattr(store_module, "MAX_OPEN_LOGIN_CHALLENGES", 2)
    await service.login_options()
    await service.login_options()
    with pytest.raises(HttpError) as error:
        await service.login_options()
    assert error.value.code == "hardware_key_challenge_capacity"
    options = await service.step_up_options(session, StepUpBinding("reject", "q_1", "a" * 64))
    assert options["challenge_id"]


async def test_no_session_for_a_key_removed_during_login(service: HardwareKeyService) -> None:
    keys = [SoftKey(), SoftKey(), SoftKey()]
    references = [await enroll(service, key) for key in keys]
    audit = AuditRecord(CREDENTIAL_AUDIT_ID, "credential_removed", {}, OWNER)
    await service.store.remove_credential(references[0], "now", audit)
    with pytest.raises(HttpError) as error:
        await service.store.create_session(references[0], 60_000)
    assert error.value.code == "hardware_key_assertion_invalid"


async def test_removal_never_goes_below_two_and_ends_sessions(
    service: HardwareKeyService, database: Database
) -> None:
    keys = [SoftKey(), SoftKey(), SoftKey()]
    references = [await enroll(service, key) for key in keys]
    token = await login(service, keys[0])
    audit = AuditRecord(CREDENTIAL_AUDIT_ID, "credential_removed", {}, OWNER)

    await service.store.remove_credential(references[0], "now", audit)
    assert await service.store.authenticate(f"Bearer {token}") is None
    with pytest.raises(HttpError) as error:
        await service.store.remove_credential(references[1], "now", audit)
    assert error.value.code == "hardware_key_minimum"
    assert await service.store.credential_count() == 2
    with pytest.raises(HttpError) as error:
        await service.store.remove_credential("f" * 64, "now", audit)
    assert error.value.status == 404
    assert [event["type"] for event in await events(database, CREDENTIAL_AUDIT_ID)][-1] == (
        "credential_removed"
    )


async def test_public_edge_fails_closed_without_an_owner_key(database: Database) -> None:
    for webauthn in (None, settings(mode=False)):
        with pytest.raises(RuntimeError, match="PUBLIC_EDGE_ENABLED=true requires an enrolled"):
            await start_hardware_key_mode(database, webauthn, public_edge=True)
    await enroll(HardwareKeyService(settings(mode=False), HardwareKeyStore(database)), SoftKey())
    assert await start_hardware_key_mode(database, settings(mode=False), public_edge=True)


async def test_startup_fails_closed_with_fewer_than_two_keys(database: Database) -> None:
    settings_value = settings()
    with pytest.raises(RuntimeError, match="at least 2 enrolled security keys; 0 enrolled"):
        await start_hardware_key_mode(database, settings_value)
    store = HardwareKeyStore(database)
    service = HardwareKeyService(settings(), store)
    await enroll(service, SoftKey())
    settings_value_2 = settings()
    with pytest.raises(RuntimeError, match="1 enrolled"):
        await start_hardware_key_mode(database, settings_value_2)
    await enroll(service, SoftKey())
    started = await start_hardware_key_mode(database, settings())
    assert started is not None
    assert started.mode


async def test_startup_fails_when_decrypt_keys_exceed_the_recipient_limit(
    database: Database,
) -> None:
    store = HardwareKeyStore(database)
    await store.initialize()
    service = HardwareKeyService(settings(), store)
    reference = await enroll(service, SoftKey())
    await enroll(service, SoftKey())
    audit = AuditRecord(CREDENTIAL_AUDIT_ID, "decrypt_key_enabled", {}, OWNER)
    key = DecryptKey(reference, "cHJm", "a" * 64, "cHVibGlj", "ZW5j", "2026-12-04T00:00:00Z")
    await store.add_decrypt_key(key, 1, audit)

    def with_recipients(count: int) -> WebAuthnSettings:
        recipients = tuple(RecipientAttestation(f"{index:064x}", True) for index in range(count))
        return replace(settings(), recipients=recipients)

    assert await start_hardware_key_mode(database, with_recipients(7)) is not None
    with_recipients_value = with_recipients(8)
    with pytest.raises(RuntimeError, match="must not exceed 8; 9 found"):
        await start_hardware_key_mode(database, with_recipients_value)


async def test_startup_with_mode_off_and_enrolled_keys_is_audited(
    database: Database, caplog: pytest.LogCaptureFixture
) -> None:
    assert await start_hardware_key_mode(database, None) is None
    assert await enrolled_credential_count(database) is None
    store = HardwareKeyStore(database)
    service = HardwareKeyService(settings(mode=False), store)
    assert await start_hardware_key_mode(database, settings(mode=False)) is not None
    assert not [record for record in caplog.records if record.msg == "hardware_key_mode_disabled"]
    await enroll(service, SoftKey())

    caplog.set_level(logging.WARNING)
    assert await start_hardware_key_mode(database, None) is None

    [record] = [record for record in caplog.records if record.msg == "hardware_key_mode_disabled"]
    assert getattr(record, "reason", None) == "hardware-key-mode-off-with-credentials"
    assert (await events(database, CREDENTIAL_AUDIT_ID))[-1] == {
        "type": "hardware_key_mode_disabled",
        "enrolled_credentials": 1,
        "actor": "startup",
    }


def test_step_up_and_label_validation() -> None:
    assert parse_step_up({"challenge_id": "c", "credential": {}}).challenge_id == "c"
    for value in (None, {"challenge_id": "c"}, {"challenge_id": 1, "credential": {}}):
        with pytest.raises(HttpError):
            parse_step_up(value)
    assert validate_label("YubiKey 5C") == "YubiKey 5C"
    for label in ("", " padded", "x" * 65, "line\nbreak", 3):
        with pytest.raises(HttpError):
            validate_label(label)
    assert parse_session_token("Bearer other") is None
    assert parse_session_token("Bearer mrhk_" + "a" * 32) is None


def test_rp_id_and_origin_validation() -> None:
    assert validate_rp_id("console.example.ts.net") == "console.example.ts.net"
    assert validate_rp_id("localhost") == "localhost"
    for value in ("https://example.com", "Example.com", "example.com:9996", "10.0.0.1", ""):
        with pytest.raises(ValueError):
            validate_rp_id(value)
    assert parse_webauthn_origins(
        RP_ID, f"{ORIGIN}, https://console.example.ts.net:443/,{ORIGIN}"
    ) == (ORIGIN, "https://console.example.ts.net")
    assert parse_webauthn_origins("localhost", "http://localhost:4173") == (
        "http://localhost:4173",
    )
    for value in (
        "http://console.example.ts.net:9996",
        "https://evil.example.com",
        "https://console.example.ts.net/path",
        "https://user@console.example.ts.net",
        "https://console.example.ts.net:0",
        "https://console.example.ts.net:99999",
        "",
        ",".join(f"https://h{index}.{RP_ID}" for index in range(17)),
    ):
        with pytest.raises(ValueError):
            parse_webauthn_origins(RP_ID, value)


def _settings(monkeypatch: pytest.MonkeyPatch, **values: str) -> config.RouterSettings:
    for name in (
        "QUARANTINE_HARDWARE_KEY_MODE",
        "WEBAUTHN_RP_ID",
        "WEBAUTHN_ORIGINS",
        "QUARANTINE_ADDITIONAL_PUBLIC_KEYS",
        "QUARANTINE_RECIPIENT_ATTESTATIONS",
        "QUARANTINE_WRAP_PROVIDER",
        "QUARANTINE_WRAP_SIDECAR_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    return config.load_settings()


def test_settings_default_off_and_without_console_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    loaded = _settings(monkeypatch)
    assert loaded.quarantine_hardware_key_mode is False
    assert loaded.quarantine_hardware_key_session_ttl_seconds == 900
    assert loaded.quarantine_hardware_key_postpone_step_up is False
    assert config.webauthn_settings(loaded) is None


def test_settings_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    public_pem, _ = rsa_keypair()
    second_pem, _ = rsa_keypair(identity="second")
    with pytest.raises(RuntimeError, match="requires WEBAUTHN_RP_ID and WEBAUTHN_ORIGINS"):
        _settings(monkeypatch, QUARANTINE_HARDWARE_KEY_MODE="true")
    with pytest.raises(RuntimeError, match="must be set together"):
        _settings(monkeypatch, WEBAUTHN_RP_ID=RP_ID)
    with pytest.raises(RuntimeError, match="exact https origin"):
        _settings(monkeypatch, WEBAUTHN_RP_ID=RP_ID, WEBAUTHN_ORIGINS="https://evil.example.com")
    with pytest.raises(RuntimeError, match="at least 2 decrypt recipients"):
        _settings(
            monkeypatch,
            QUARANTINE_HARDWARE_KEY_MODE="true",
            WEBAUTHN_RP_ID=RP_ID,
            WEBAUTHN_ORIGINS=ORIGIN,
            QUARANTINE_PUBLIC_KEY=public_pem,
        )
    with pytest.raises(RuntimeError, match="requires a PIV attestation for every rsa-oaep"):
        _settings(
            monkeypatch,
            QUARANTINE_HARDWARE_KEY_MODE="true",
            WEBAUTHN_RP_ID=RP_ID,
            WEBAUTHN_ORIGINS=ORIGIN,
            QUARANTINE_PUBLIC_KEY=public_pem,
            QUARANTINE_ADDITIONAL_PUBLIC_KEYS=second_pem,
        )
    loaded = _settings(
        monkeypatch,
        QUARANTINE_HARDWARE_KEY_MODE="true",
        WEBAUTHN_RP_ID=RP_ID,
        WEBAUTHN_ORIGINS=ORIGIN,
        QUARANTINE_WRAP_PROVIDER="https-sidecar",
        QUARANTINE_WRAP_SIDECAR_URL="https://wrap.internal/wrap",
        QUARANTINE_HARDWARE_KEY_POSTPONE_STEP_UP="true",
        QUARANTINE_HARDWARE_KEY_SESSION_TTL_SECONDS="300",
    )
    assert config.webauthn_settings(loaded) == WebAuthnSettings(RP_ID, (ORIGIN,), True, 300, True)
    with pytest.raises(RuntimeError, match="must be >= 60"):
        _settings(monkeypatch, QUARANTINE_HARDWARE_KEY_SESSION_TTL_SECONDS="59")


def test_sidecar_mode_skips_recipient_check(monkeypatch: pytest.MonkeyPatch) -> None:
    loaded = _settings(
        monkeypatch,
        QUARANTINE_HARDWARE_KEY_MODE="true",
        WEBAUTHN_RP_ID=RP_ID,
        WEBAUTHN_ORIGINS=ORIGIN,
        QUARANTINE_WRAP_PROVIDER="https-sidecar",
        QUARANTINE_WRAP_SIDECAR_URL="https://wrap.internal/wrap",
    )
    service_settings = config.webauthn_settings(loaded)
    assert service_settings is not None
    assert service_settings.mode
