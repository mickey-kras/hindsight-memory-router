"""WebAuthn ceremonies for the hardware-key console mode (login, step-up, enrollment)."""

from __future__ import annotations

import hmac
import logging
import secrets
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import (
    base64url_to_bytes,
    bytes_to_base64url,
    options_to_json_dict,
    parse_authentication_credential_json,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from .canonical import canonical_json
from .db import Database
from .envelope import MAX_QUARANTINE_RECIPIENTS
from .errors import HttpError
from .hardware_key_settings import WebAuthnSettings
from .hardware_key_store import (
    CREDENTIAL_AUDIT_ID,
    LOGIN_PURPOSE,
    MIN_ENROLLED_KEYS,
    OAUTH_CONSENT_PURPOSE,
    PQ_DECRYPT_KEY,
    RSA_DECRYPT_KEY,
    AuditRecord,
    ConsoleSession,
    HardwareKeyStore,
    IssuedConsoleSession,
    NewCredential,
    StoredCredential,
    credential_ref,
    enrolled_credential_count,
)
from .logging import log_event
from .observability import current_request_id
from .pq_wrap import PqWrapMode
from .repository import insert_event
from .timestamps import iso_now

logger = logging.getLogger(__name__)
CHALLENGE_TTL_MS = 120_000
CEREMONY_TIMEOUT_MS = 60_000
RP_NAME = "Memory Router"
PURPOSE_LOGIN = LOGIN_PURPOSE
PURPOSE_STEP_UP = "step_up"
PURPOSE_REGISTER = "register"
PURPOSE_OAUTH_CONSENT = OAUTH_CONSENT_PURPOSE
STEP_UP_EVENT = "hardware_key_confirmed"
# Step-up action that lets one security key decrypt new items (WebAuthn PRF).
ENABLE_DECRYPT = "enable_decrypt"
MAX_LABEL_LENGTH = 64
MAX_CREDENTIAL_ID_LENGTH = 1_400  # base64url of the 1023-byte WebAuthn maximum


@dataclass(frozen=True, slots=True)
class StepUpBinding:
    """What one fresh assertion confirms: an action on one target with one digest."""

    action: str
    quarantine_id: str | None = None
    sha256: str | None = None
    detail: Mapping[str, Any] = field(default_factory=dict)

    def canonical(self) -> str:
        return canonical_json(
            {
                "action": self.action,
                "quarantine_id": self.quarantine_id,
                "sha256": self.sha256,
                "detail": dict(self.detail),
            }
        )


@dataclass(frozen=True, slots=True)
class StepUpProof:
    challenge_id: str
    credential: dict[str, Any] = field(repr=False)


def assertion_invalid() -> HttpError:
    return HttpError(
        401, "hardware_key_assertion_invalid", "the security key assertion could not be verified"
    )


def _log_rejection(reason: str) -> None:
    log_event(
        logger,
        "warning",
        "hardware_key_rejected",
        request_id=current_request_id(),
        operation="authenticate",
        error_kind="invalid-credentials",
        route_class="admin",
        outcome="failed",
        reason=reason,
    )


def parse_step_up(value: Any) -> StepUpProof:
    if (
        not isinstance(value, dict)
        or set(value) != {"challenge_id", "credential"}
        or not isinstance(value["challenge_id"], str)
        or not 1 <= len(value["challenge_id"]) <= 64
        or not isinstance(value["credential"], dict)
    ):
        raise HttpError(
            400,
            "hardware_key_step_up_required",
            "step_up must hold challenge_id and the credential from a fresh security key assertion",
        )
    return StepUpProof(value["challenge_id"], value["credential"])


def validate_label(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= MAX_LABEL_LENGTH
        or not value.isprintable()
        or value != value.strip()
    ):
        raise HttpError(
            400,
            "invalid_hardware_key_label",
            f"label must be 1 to {MAX_LABEL_LENGTH} printable characters",
        )
    return value


def _descriptors(credentials: list[StoredCredential]) -> list[PublicKeyCredentialDescriptor]:
    return [
        PublicKeyCredentialDescriptor(id=base64url_to_bytes(item.credential_id))
        for item in credentials
    ]


class HardwareKeyService:
    def __init__(self, settings: WebAuthnSettings, store: HardwareKeyStore) -> None:
        self.settings = settings
        self.store = store

    @property
    def mode(self) -> bool:
        return self.settings.mode

    @property
    def decrypt_keys_available(self) -> bool:
        """Security-key decrypt recipients need the mode and the rsa-oaep recipients."""
        return self.mode and bool(self.settings.recipients)

    @property
    def decrypt_key_algorithm(self) -> str:
        """The algorithm of a new decrypt key: ML-KEM-768 when QUARANTINE_PQ_WRAP is on."""
        return RSA_DECRYPT_KEY if self.settings.pq_wrap == "off" else PQ_DECRYPT_KEY

    def needs_step_up(self, action: str) -> bool:
        return action != "postpone" or self.settings.postpone_step_up

    async def _assertion_options(
        self, purpose: str, binding: str, session_ref: str | None, only: str | None = None
    ) -> Any:
        credentials = [
            item
            for item in await self.store.credentials()
            if only is None or item.credential_ref == only
        ]
        if only is not None and not credentials:
            raise HttpError(404, "hardware_key_not_found", "security key is not enrolled")
        if not credentials:
            raise HttpError(409, "hardware_key_none_enrolled", "no security key is enrolled")
        options = generate_authentication_options(
            rp_id=self.settings.rp_id,
            challenge=secrets.token_bytes(32),
            timeout=CEREMONY_TIMEOUT_MS,
            allow_credentials=_descriptors(credentials),
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        challenge_id = await self.store.create_challenge(
            purpose,
            bytes_to_base64url(options.challenge),
            binding,
            session_ref,
            CHALLENGE_TTL_MS,
        )
        return {"challenge_id": challenge_id, "public_key": options_to_json_dict(options)}

    async def login_options(self) -> dict[str, Any]:
        return dict(await self._assertion_options(PURPOSE_LOGIN, canonical_json({}), None))

    async def login(self, proof: StepUpProof) -> IssuedConsoleSession:
        stored = await self.store.consume_challenge(proof.challenge_id, PURPOSE_LOGIN, None)
        reference = await self._verify_assertion(stored.challenge, proof.credential)
        return await self.store.create_session(reference, self.settings.session_ttl_seconds * 1000)

    async def step_up_options(
        self, session: ConsoleSession, binding: StepUpBinding
    ) -> dict[str, Any]:
        # Only the security key that gets the decrypt recipient can confirm it.
        only = binding.detail.get("credential") if binding.action == ENABLE_DECRYPT else None
        return dict(
            await self._assertion_options(
                PURPOSE_STEP_UP, binding.canonical(), session.session_ref, only
            )
        )

    async def verify_step_up(
        self,
        session: ConsoleSession,
        proof: StepUpProof,
        binding: StepUpBinding,
        audit_target: str,
        audit_details: Mapping[str, Any] | None = None,
    ) -> str:
        """Consume the single-use challenge, check its binding, and verify the assertion."""
        return await self.verify_bulk_step_up(
            session, proof, binding, [(audit_target, audit_details or {})]
        )

    async def verify_bulk_step_up(
        self,
        session: ConsoleSession,
        proof: StepUpProof,
        binding: StepUpBinding,
        audits: Sequence[tuple[str, Mapping[str, Any]]],
    ) -> str:
        """One assertion for one binding; every audit target gets its own confirmation event."""
        stored = await self.store.consume_challenge(
            proof.challenge_id, PURPOSE_STEP_UP, session.session_ref
        )
        if not hmac.compare_digest(stored.binding.encode(), binding.canonical().encode()):
            _log_rejection("hardware-key-binding-mismatch")
            raise HttpError(
                409,
                "hardware_key_binding_mismatch",
                "the security key confirmation was made for another action, item, or digest",
            )
        reference = await self._verify_assertion(stored.challenge, proof.credential)
        at = iso_now()
        for audit_target, audit_details in audits:
            details: dict[str, Any] = {"action": binding.action, "credential": reference}
            details.update(audit_details)
            await self.store.audit(
                at,
                AuditRecord(
                    audit_target,
                    STEP_UP_EVENT,
                    details,
                    f"hardware_key:{reference}",
                ),
            )
        # A verified assertion is the proof that a sign-in needs, so it renews the session.
        await self.store.extend_session(
            session.session_ref, self.settings.session_ttl_seconds * 1000
        )
        return reference

    async def consent_options(self, binding: str) -> dict[str, Any]:
        """Options for an OAuth consent; the binding is the canonical authorization request."""
        return dict(await self._assertion_options(PURPOSE_OAUTH_CONSENT, binding, None))

    async def verify_consent(self, proof: StepUpProof, binding: str) -> str:
        stored = await self.store.consume_challenge(proof.challenge_id, PURPOSE_OAUTH_CONSENT, None)
        if not hmac.compare_digest(stored.binding.encode(), binding.encode()):
            _log_rejection("hardware-key-binding-mismatch")
            raise HttpError(
                409,
                "hardware_key_binding_mismatch",
                "the security key confirmation was made for another authorization request",
            )
        return await self._verify_assertion(stored.challenge, proof.credential)

    async def _verify_assertion(self, challenge: str, credential: dict[str, Any]) -> str:
        try:
            parsed = parse_authentication_credential_json(credential)
        except (WebAuthnException, ValueError, TypeError):
            _log_rejection("hardware-key-assertion-invalid")
            raise assertion_invalid() from None
        reference = credential_ref(parsed.raw_id)
        stored = await self.store.credential(reference)
        if stored is None:
            _log_rejection("hardware-key-unknown-credential")
            raise assertion_invalid()
        try:
            verified = verify_authentication_response(
                credential=parsed,
                expected_challenge=base64url_to_bytes(challenge),
                expected_rp_id=self.settings.rp_id,
                expected_origin=list(self.settings.origins),
                credential_public_key=base64url_to_bytes(stored.public_key),
                credential_current_sign_count=stored.sign_count,
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, TypeError):
            _log_rejection("hardware-key-assertion-invalid")
            raise assertion_invalid() from None
        if not await self.store.record_use(
            reference, stored.sign_count, verified.new_sign_count, iso_now()
        ):
            _log_rejection("hardware-key-sign-count-conflict")
            raise assertion_invalid()
        return reference

    async def registration_options(self, label: str, owner: str) -> dict[str, Any]:
        existing = await self.store.credentials()
        options = generate_registration_options(
            rp_id=self.settings.rp_id,
            rp_name=RP_NAME,
            user_name="quarantine-console",
            user_id=b"memory-router-quarantine-console",
            challenge=secrets.token_bytes(32),
            timeout=CEREMONY_TIMEOUT_MS,
            attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.DISCOURAGED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=_descriptors(existing),
        )
        challenge_id = await self.store.create_challenge(
            PURPOSE_REGISTER,
            bytes_to_base64url(options.challenge),
            canonical_json({"label": label}),
            owner,
            CHALLENGE_TTL_MS,
        )
        return {"challenge_id": challenge_id, "public_key": options_to_json_dict(options)}

    async def register(
        self,
        proof: StepUpProof,
        label: str,
        owner: str,
        audit: AuditRecord,
    ) -> StoredCredential:
        stored = await self.store.consume_challenge(proof.challenge_id, PURPOSE_REGISTER, owner)
        if not hmac.compare_digest(
            stored.binding.encode(), canonical_json({"label": label}).encode()
        ):
            raise HttpError(
                409, "hardware_key_binding_mismatch", "the label differs from the enrollment"
            )
        try:
            verified = verify_registration_response(
                credential=proof.credential,
                expected_challenge=base64url_to_bytes(stored.challenge),
                expected_rp_id=self.settings.rp_id,
                expected_origin=list(self.settings.origins),
                require_user_presence=True,
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, TypeError):
            _log_rejection("hardware-key-registration-invalid")
            raise HttpError(
                400,
                "hardware_key_registration_invalid",
                "the security key registration could not be verified",
            ) from None
        credential_id = bytes_to_base64url(verified.credential_id)
        if len(credential_id) > MAX_CREDENTIAL_ID_LENGTH:
            raise HttpError(
                400, "hardware_key_registration_invalid", "the credential id is too long"
            )
        reference = credential_ref(verified.credential_id)
        new = NewCredential(
            credential_ref=reference,
            credential_id=credential_id,
            public_key=bytes_to_base64url(verified.credential_public_key),
            sign_count=verified.sign_count,
            label=label,
        )
        details = {**audit.details, "credential": reference, "label": label}
        at = iso_now()
        await self.store.add_credential(
            new, at, AuditRecord(audit.target, audit.event_type, details, audit.actor)
        )
        return StoredCredential(
            reference, credential_id, new.public_key, new.sign_count, label, at, None
        )


def decrypt_recipient_source(
    service: HardwareKeyService | None, algorithm: str = RSA_DECRYPT_KEY
) -> Callable[[], Awaitable[tuple[str, ...]]] | None:
    """Reads the public keys of the security-key decrypt recipients; None when they are off."""
    if service is None or not service.decrypt_keys_available:
        return None
    store = service.store

    async def source() -> tuple[str, ...]:
        return tuple(key.public_key for key in await store.decrypt_keys(algorithm))

    return source


RecipientSource = Callable[[], Awaitable[tuple[str, ...]]]


def quarantine_recipients(
    service: HardwareKeyService | None, pq_wrap: PqWrapMode
) -> tuple[RecipientSource | None, PqWrapMode, RecipientSource | None]:
    """The QuarantineStore arguments for the RSA decrypt keys, the mode, and the ML-KEM keys."""
    return (
        decrypt_recipient_source(service),
        pq_wrap,
        decrypt_recipient_source(service, PQ_DECRYPT_KEY),
    )


async def start_hardware_key_mode(
    database: Database, settings: WebAuthnSettings | None, public_edge: bool = False
) -> HardwareKeyService | None:
    """Fail closed when the mode lacks two keys or the public edge lacks an owner key.

    Flags a disabled mode with keys still enrolled.
    """
    service: HardwareKeyService | None = None
    if settings is None:
        count = await enrolled_credential_count(database) or 0
    else:
        store = HardwareKeyStore(database)
        await store.initialize()
        count = await store.credential_count()
        if settings.mode and count < MIN_ENROLLED_KEYS:
            raise RuntimeError(
                f"QUARANTINE_HARDWARE_KEY_MODE=true requires at least {MIN_ENROLLED_KEYS} "
                f"enrolled security keys; {count} enrolled. Enroll keys with the mode off first"
            )
        service = HardwareKeyService(settings, store)
        await _check_recipient_limit(service)
    if public_edge and count < 1:
        raise RuntimeError(
            "MEMORY_ROUTER_PUBLIC_EDGE_ENABLED=true requires an enrolled security key. "
            "Enroll one in the console with the public edge off first"
        )
    if (service is None or not service.mode) and count:
        await _record_mode_disabled(database, count)
    return service


async def _check_recipient_limit(service: HardwareKeyService) -> None:
    if service.decrypt_keys_available:
        total = len(service.settings.recipients) + len(await service.store.decrypt_keys())
        if total > MAX_QUARANTINE_RECIPIENTS:
            raise RuntimeError(
                f"quarantine recipients and security-key decrypt keys together must not "
                f"exceed {MAX_QUARANTINE_RECIPIENTS}; {total} found. Remove a recipient, "
                "or start with the mode off and remove a security key"
            )
        if service.settings.pq_wrap != "off" and not await service.store.decrypt_keys(
            PQ_DECRYPT_KEY
        ):
            # The ML-KEM keys are made in the console, thus only after this start.
            log_event(
                logger,
                "warning",
                "configuration_warning",
                operation="startup",
                outcome="degraded",
                reason="pq-wrap-without-ml-kem-key",
            )


async def _record_mode_disabled(database: Database, count: int) -> None:
    log_event(
        logger,
        "warning",
        "hardware_key_mode_disabled",
        operation="startup",
        outcome="degraded",
        reason="hardware-key-mode-off-with-credentials",
    )
    async with database.transaction() as tx:
        await insert_event(
            tx,
            CREDENTIAL_AUDIT_ID,
            "hardware_key_mode_disabled",
            iso_now(),
            {"enrolled_credentials": count},
            actor="startup",
        )
