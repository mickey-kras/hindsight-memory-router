"""HTTP surface of the hardware-key console mode: /auth/console/* and the /admin/* gate."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import Request, Response
from fastapi.responses import JSONResponse

from . import finding_exceptions
from .admin import AdminActor, log_admin_action
from .auth import AuthFailureAuditor
from .bulk_review import (
    BULK_ACTIONS,
    BULK_PATH_PREFIX,
    BulkEntry,
    bulk_digest,
    parse_bulk_entries,
    review_changed,
)
from .connectors_admin import REVOKE_ALL_PATH as CONNECTORS_REVOKE_ALL_PATH
from .connectors_admin import REVOKE_PATH as CONNECTOR_REVOKE_PATH
from .enrolled_admin import STEP_UP_ACTIONS as PRINCIPAL_STEP_UP_ACTIONS
from .enrolled_admin import step_up_detail as principal_detail
from .enrolled_admin import step_up_request as principal_request
from .envelope import (
    MAX_QUARANTINE_RECIPIENTS,
    QUARANTINE_ID_RE,
    RECIPIENT_KEY_ID_RE,
    decode_der_public_key,
    recipient_key_id,
)
from .errors import HttpError
from .hardware_key import (
    ENABLE_DECRYPT,
    MAX_CREDENTIAL_ID_LENGTH,
    HardwareKeyService,
    StepUpBinding,
    StepUpProof,
    parse_step_up,
    validate_label,
)
from .hardware_key_store import (
    CLEANUP_AUDIT_ID,
    CREDENTIAL_AUDIT_ID,
    PQ_DECRYPT_KEY,
    RSA_DECRYPT_KEY,
    AuditRecord,
    ConsoleSession,
    DecryptKey,
    StoredCredential,
)
from .intake_admin import ACTION_PATH as INTAKE_ACTION_PATH
from .intake_admin import ACTIONS as INTAKE_ACTIONS
from .intake_bulk import (
    INTAKE_BULK_PATH,
    INTAKE_BULK_STEP_UP_ACTIONS,
    intake_bulk_digest,
    parse_intake_entries,
)
from .intake_contributors import (
    CONTRIBUTOR_ACTION_PATH,
    CONTRIBUTOR_ACTIONS,
    CONTRIBUTORS_PATH,
    key_id_segment,
)
from .intake_invites import INVITES_PATH
from .intake_operator import OPERATOR_UPLOAD_PATH, UPLOAD_ACTION, upload_fields, upload_header
from .mask_review import parse_masked_sha256
from .paths import _decode_path_segment
from .pq_wrap import decode_pq_public_key, pq_recipient_key_id
from .repository import QuarantineRepository
from .request_outcomes import RejectionResponse
from .timestamps import iso_format, iso_now

CONSOLE_PREFIX = "/auth/console/"
ITEM_ACTIONS = frozenset({"approve", "approve_masked", "reject", "postpone", "reconcile", "revoke"})
_BULK_STEP_UP_ACTIONS = {f"bulk_{action}": action for action in BULK_ACTIONS}
# Intake actions have their own names, so a quarantine proof never confirms an intake action.
INTAKE_STEP_UP_ACTIONS = frozenset(f"intake_{action}" for action in INTAKE_ACTIONS)
CONNECTOR_STEP_UP_ACTIONS = frozenset({"connector_revoke", "connector_revoke_all"})
CONTRIBUTOR_ENROLL = "intake_contributor_enroll"
CONTRIBUTOR_INVITE = "intake_contributor_invite"
CONTRIBUTOR_STEP_UP_ACTIONS = frozenset(
    {
        CONTRIBUTOR_ENROLL,
        CONTRIBUTOR_INVITE,
        *(f"intake_contributor_{action}" for action in CONTRIBUTOR_ACTIONS),
    }
)
STEP_UP_ACTIONS = (
    ITEM_ACTIONS
    | {"cleanup", "enroll_key", "remove_key", ENABLE_DECRYPT}
    | {"create_exception", "revoke_exception"}
    | set(_BULK_STEP_UP_ACTIONS)
    | INTAKE_STEP_UP_ACTIONS
    | set(INTAKE_BULK_STEP_UP_ACTIONS)
    | CONNECTOR_STEP_UP_ACTIONS
    | CONTRIBUTOR_STEP_UP_ACTIONS
    | PRINCIPAL_STEP_UP_ACTIONS
    | {UPLOAD_ACTION}
)
_CREDENTIAL_REF_RE = re.compile(r"[0-9a-f]{64}")
_BASE64URL_RE = re.compile(r"[A-Za-z0-9_-]+")
# AES-GCM of an RSA PKCS8 private key of at most 4096 bits, as base64url.
_MAX_ENCRYPTED_PRIVATE_KEY_LENGTH = 8_192
_ITEM_ACTION_PATH = re.compile(
    r"/admin/quarantine/items/([^/]+)/(approve|approve_masked|reject|postpone|reconcile|revoke)"
)
_REMOVE_PATH = re.compile(r"credentials/([0-9a-f]{64})/remove")
_REVOKE_EXCEPTION_PATH = re.compile(r"exceptions/([0-9a-f-]{36})/revoke")
_NO_STORE = {"Cache-Control": "no-store"}
_SESSION_REQUIRED = {
    "error": "hardware_key_session_required",
    "message": "hardware-key mode is on: sign in to the console with an enrolled security key; "
    "admin and principal bearer tokens are not accepted on admin routes",
}


@dataclass(frozen=True, slots=True)
class ConsoleDeps:
    service: HardwareKeyService
    repository: QuarantineRepository
    auditor: AuthFailureAuditor
    json_body: Callable[[Request], Awaitable[Any]]
    admin_auth: Callable[[Request, str], Awaitable[bool]]
    admin_rate: Callable[[str], Awaitable[None]]
    auth_failure_rate: Callable[[str], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class _Caller:
    """Who calls an enrollment route: a console session (mode on) or an admin token (mode off)."""

    session: ConsoleSession | None
    owner: str
    actor: str
    token_scope: str | None = None


def _json(content: dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(content, status_code=status_code, headers=_NO_STORE)


def _mode_off() -> HttpError:
    return HttpError(409, "hardware_key_mode_off", "hardware-key mode is off")


def _expires_at(milliseconds: int) -> str:
    return iso_format(datetime.fromtimestamp(milliseconds / 1000, UTC))


def _credential_view(credential: StoredCredential) -> dict[str, Any]:
    return {
        "credential": credential.credential_ref,
        "label": credential.label,
        "created_at": credential.created_at,
        "last_used_at": credential.last_used_at,
    }


async def _object_body(request: Request, deps: ConsoleDeps) -> dict[str, Any]:
    body = await deps.json_body(request)
    if not isinstance(body, dict):
        raise HttpError(400, "invalid_request", "request body must be an object")
    return body


async def _session(request: Request, deps: ConsoleDeps) -> ConsoleSession | None:
    session = await deps.service.store.authenticate(request.headers.get("authorization"))
    if session is None:
        deps.auditor.log_failure("admin", reason="hardware-key-session-required")
        await deps.auth_failure_rate("admin")
    return session


def _session_required() -> Response:
    return RejectionResponse(
        _SESSION_REQUIRED,
        status_code=401,
        error_code="hardware_key_session_required",
        headers=_NO_STORE,
    )


async def _caller(request: Request, deps: ConsoleDeps, scope: str) -> _Caller | Response:
    if deps.service.mode:
        session = await _session(request, deps)
        if session is None:
            return _session_required()
        await deps.admin_rate(request.method)
        return _Caller(
            session, session.session_ref, f"hardware_key_session:{session.credential_ref}"
        )
    # Mode off: the review-scope admin token bootstraps enrollment.
    if not await deps.admin_auth(request, scope):
        return RejectionResponse(
            {"error": "unauthorized", "message": "authentication required"},
            status_code=401,
            error_code="unauthorized",
        )
    await deps.admin_rate(request.method)
    return _Caller(None, f"admin_token:{scope}", f"admin_token:{scope}", scope)


async def console_response(request: Request, operation: str, deps: ConsoleDeps) -> Response:
    method = request.method
    if method == "GET" and operation == "mode":
        return _mode_state(deps.service)
    if method == "GET" and operation == "session":
        return await _session_state(request, deps)
    if method == "POST" and operation in {"login/options", "login", "logout", "step-up/options"}:
        return await _session_operation(request, operation, deps)
    if operation == "credentials" and method in {"GET", "POST"}:
        return await _credentials(request, deps)
    if operation == "decrypt-keys" and method in {"GET", "POST"}:
        return await _decrypt_keys(request, deps)
    if method == "POST" and operation == "credentials/options":
        return await _registration_options(request, deps)
    if operation == "exceptions" and method in {"GET", "POST"}:
        return await _exceptions(request, deps)
    if method != "POST":
        raise HttpError(404, "not_found", "not found")
    return await _console_resource_action(request, operation, deps)


async def _console_resource_action(request: Request, operation: str, deps: ConsoleDeps) -> Response:
    removal = _REMOVE_PATH.fullmatch(operation)
    if removal is not None:
        return await _remove_credential(request, removal.group(1), deps)
    revoked = _REVOKE_EXCEPTION_PATH.fullmatch(operation)
    if revoked is not None:
        return await _revoke_exception(request, revoked.group(1), deps)
    raise HttpError(404, "not_found", "not found")


def _mode_state(service: HardwareKeyService) -> Response:
    return _json(
        {
            "hardware_key_mode": service.mode,
            "postpone_step_up": service.mode and service.settings.postpone_step_up,
            "recipients": [
                {"key_id": recipient.key_id, "attested": recipient.attested}
                for recipient in service.settings.recipients
            ],
            "pq_wrap": service.settings.pq_wrap if service.mode else "off",
        }
    )


async def _session_state(request: Request, deps: ConsoleDeps) -> Response:
    if not deps.service.mode:
        raise _mode_off()
    session = await _session(request, deps)
    if session is None:
        return _session_required()
    await deps.admin_rate(request.method)
    return _json(
        {"expires_at": _expires_at(session.expires_at_ms), "credential": session.credential_ref}
    )


async def _session_operation(request: Request, operation: str, deps: ConsoleDeps) -> Response:
    if not deps.service.mode:
        raise _mode_off()
    if operation == "login/options":
        return _json(await deps.service.login_options())
    if operation == "login":
        proof = parse_step_up(await _object_body(request, deps))
        try:
            issued = await deps.service.login(proof)
        except HttpError as error:
            if error.status == 401:
                deps.auditor.log_failure("admin", reason="hardware-key-assertion-invalid")
                await deps.auth_failure_rate("admin")
                await deps.auditor.persist("admin", "admin")
            raise
        return _json(
            {
                "token": issued.token,
                "expires_at": _expires_at(issued.session.expires_at_ms),
                "credential": issued.session.credential_ref,
            }
        )
    session = await _session(request, deps)
    if session is None:
        return _session_required()
    await deps.admin_rate("POST")
    if operation == "logout":
        await deps.service.store.revoke_session(session.session_ref)
        return _json({"signed_out": True})
    binding = await requested_binding(await _object_body(request, deps), deps)
    return _json(await deps.service.step_up_options(session, binding))


async def _credentials(request: Request, deps: ConsoleDeps) -> Response:
    caller = await _caller(request, deps, "read" if request.method == "GET" else "review")
    if isinstance(caller, Response):
        return caller
    if request.method == "GET":
        credentials = await deps.service.store.credentials()
        return _json(
            {
                "credentials": [_credential_view(item) for item in credentials],
                "hardware_key_mode": deps.service.mode,
            }
        )
    body = await _object_body(request, deps)
    label = validate_label(body.get("label"))
    proof = parse_step_up({key: body.get(key) for key in ("challenge_id", "credential")})
    audit = AuditRecord(CREDENTIAL_AUDIT_ID, "credential_enrolled", {}, caller.actor)
    if caller.session is not None:
        new_id = proof.credential.get("rawId")
        if not isinstance(new_id, str):
            raise HttpError(400, "hardware_key_registration_invalid", "credential rawId is missing")
        binding = StepUpBinding("enroll_key", detail={"credential_id": new_id})
        confirmed = await _confirm(caller.session, body, binding, CREDENTIAL_AUDIT_ID, deps)
        audit = AuditRecord(
            CREDENTIAL_AUDIT_ID,
            "credential_enrolled",
            {"confirmed_by": confirmed},
            f"hardware_key:{confirmed}",
        )
    credential = await deps.service.register(proof, label, caller.owner, audit)
    log_admin_action("enroll_key", _admin_actor(caller, audit))
    return _json({"enrolled": True, **_credential_view(credential)}, status_code=201)


async def _registration_options(request: Request, deps: ConsoleDeps) -> Response:
    caller = await _caller(request, deps, "review")
    if isinstance(caller, Response):
        return caller
    label = validate_label((await _object_body(request, deps)).get("label"))
    return _json(await deps.service.registration_options(label, caller.owner))


async def _remove_credential(request: Request, reference: str, deps: ConsoleDeps) -> Response:
    caller = await _caller(request, deps, "review")
    if isinstance(caller, Response):
        return caller
    details: dict[str, Any] = {"credential": reference}
    actor = caller.actor
    if caller.session is not None:
        binding = StepUpBinding("remove_key", detail={"credential": reference})
        body = await _object_body(request, deps)
        confirmed = await _confirm(caller.session, body, binding, CREDENTIAL_AUDIT_ID, deps)
        details["confirmed_by"] = confirmed
        actor = f"hardware_key:{confirmed}"
    audit = AuditRecord(CREDENTIAL_AUDIT_ID, "credential_removed", details, actor)
    await deps.service.store.remove_credential(reference, iso_now(), audit)
    log_admin_action("remove_key", _admin_actor(caller, audit))
    return _json({"removed": True, "credential": reference})


def _exception_view(row: dict[str, Any]) -> dict[str, Any]:
    return {
        key: row[key]
        for key in (
            "exception_id",
            "created_at",
            "expires_at",
            "writer_id",
            "bank_id",
            "category",
            "rule",
            "max_uses",
            "uses",
            "created_by",
            "source_quarantine_id",
            "revoked_at",
            "revoked_by",
        )
    }


async def _exception_binding(
    body: dict[str, Any], deps: ConsoleDeps
) -> tuple[StepUpBinding, dict[str, Any]]:
    """The binding and the validated row of an exception, checked before any touch."""
    quarantine_id = _string(body.get("quarantine_id"), "quarantine_id")
    if not QUARANTINE_ID_RE.fullmatch(quarantine_id):
        raise HttpError(400, "invalid_quarantine_id", "invalid quarantine_id")
    row = finding_exceptions.new_exception(await deps.repository.get(quarantine_id), body)
    detail = {
        "category": row["category"],
        "rule": row["rule"],
        "excerpt_sha256": row["excerpt_sha256"],
        "bank_id": row["bank_id"],
        "expires_in_days": body["expires_in_days"],
        "max_uses": row["max_uses"],
    }
    return StepUpBinding("create_exception", quarantine_id, detail=detail), row


async def _exceptions(request: Request, deps: ConsoleDeps) -> Response:
    caller = await _caller(request, deps, "read" if request.method == "GET" else "review")
    if isinstance(caller, Response):
        return caller
    if request.method == "GET":
        rows = await finding_exceptions.listed(deps.repository.db)
        return _json({"exceptions": [_exception_view(row) for row in rows]})
    body = await _object_body(request, deps)
    binding, row = await _exception_binding(body, deps)
    actor = caller.actor
    if caller.session is not None:
        target = str(binding.quarantine_id)
        actor = f"hardware_key:{await _confirm(caller.session, body, binding, target, deps)}"
    row = await finding_exceptions.insert(deps.repository.db, row, actor)
    log_admin_action("create_exception", _exception_actor(caller, actor))
    return _json(_exception_view(row), status_code=201)


async def _revoke_exception(request: Request, exception_id: str, deps: ConsoleDeps) -> Response:
    caller = await _caller(request, deps, "review")
    if isinstance(caller, Response):
        return caller
    actor = caller.actor
    if caller.session is not None:
        binding = StepUpBinding("revoke_exception", detail={"exception_id": exception_id})
        body = await _object_body(request, deps)
        audit_target = finding_exceptions.EXCEPTION_AUDIT_ID
        actor = f"hardware_key:{await _confirm(caller.session, body, binding, audit_target, deps)}"
    row = await finding_exceptions.revoke(deps.repository.db, exception_id, actor)
    log_admin_action("revoke_exception", _exception_actor(caller, actor))
    return _json(_exception_view(row))


def _exception_actor(caller: _Caller, actor: str) -> AdminActor:
    if actor.startswith("hardware_key:"):
        return AdminActor(credential_ref=actor.removeprefix("hardware_key:"), step_up=True)
    return AdminActor(token_scope=caller.token_scope)


def _decrypt_key_view(key: DecryptKey) -> dict[str, Any]:
    return {
        "credential": key.credential_ref,
        "credential_id": key.credential_id,
        "key_id": key.key_id,
        "encrypted_private_key": key.encrypted_private_key,
        "created_at": key.created_at,
        "algorithm": key.algorithm,
    }


def _base64url(value: Any, name: str, limit: int) -> str:
    if not isinstance(value, str) or len(value) > limit or not _BASE64URL_RE.fullmatch(value):
        raise HttpError(400, "invalid_request", f"{name} must be base64url")
    return value


def _new_decrypt_key(body: dict[str, Any], algorithm: str) -> DecryptKey:
    reference = body.get("credential")
    if not isinstance(reference, str) or not _CREDENTIAL_REF_RE.fullmatch(reference):
        raise HttpError(400, "invalid_request", "credential must be a credential reference")
    if body.get("algorithm", RSA_DECRYPT_KEY) != algorithm:
        raise HttpError(
            409, "decrypt_key_algorithm", f"a new decrypt key must be a {algorithm} key"
        )
    public_key = body.get("public_key")
    try:
        encoded = _string(public_key, "public_key")
        key_id = (
            pq_recipient_key_id(decode_pq_public_key(encoded))
            if algorithm == PQ_DECRYPT_KEY
            else recipient_key_id(decode_der_public_key(encoded))
        )
    except ValueError as exc:
        raise HttpError(400, "invalid_request", str(exc)) from None
    return DecryptKey(
        credential_ref=reference,
        credential_id=_base64url(
            body.get("credential_id"), "credential_id", MAX_CREDENTIAL_ID_LENGTH
        ),
        key_id=key_id,
        public_key=str(public_key),
        encrypted_private_key=_base64url(
            body.get("encrypted_private_key"),
            "encrypted_private_key",
            _MAX_ENCRYPTED_PRIVATE_KEY_LENGTH,
        ),
        created_at=iso_now(),
        algorithm=algorithm,
    )


async def _decrypt_keys(request: Request, deps: ConsoleDeps) -> Response:
    """Security-key decrypt recipients (WebAuthn PRF); the browser keeps the private keys."""
    if not deps.service.mode:
        raise _mode_off()
    session = await _session(request, deps)
    if session is None:
        return _session_required()
    await deps.admin_rate(request.method)
    available = deps.service.decrypt_keys_available
    if request.method == "GET":
        store = deps.service.store
        keys = (
            [*await store.decrypt_keys(), *await store.decrypt_keys(PQ_DECRYPT_KEY)]
            if available
            else []
        )
        return _json(
            {
                "available": available,
                "rp_id": deps.service.settings.rp_id,
                "algorithm": deps.service.decrypt_key_algorithm,
                "keys": [_decrypt_key_view(key) for key in keys],
            }
        )
    if not available:
        raise HttpError(
            409,
            "decrypt_keys_unavailable",
            "security-key decryption needs QUARANTINE_WRAP_PROVIDER=rsa-oaep",
        )
    body = await _object_body(request, deps)
    key = _new_decrypt_key(body, deps.service.decrypt_key_algorithm)
    configured = {recipient.key_id for recipient in deps.service.settings.recipients}
    if key.key_id in configured:
        raise HttpError(409, "decrypt_key_exists", "this public key is a recipient already")
    binding = StepUpBinding(
        ENABLE_DECRYPT, detail={"credential": key.credential_ref, "key_id": key.key_id}
    )
    confirmed = await _confirm(session, body, binding, CREDENTIAL_AUDIT_ID, deps)
    if confirmed != key.credential_ref:
        raise HttpError(
            409,
            "hardware_key_binding_mismatch",
            "the security key confirmation was made with another security key",
        )
    audit = AuditRecord(
        CREDENTIAL_AUDIT_ID,
        "decrypt_key_enabled",
        {
            "credential": key.credential_ref,
            "key_id": key.key_id,
            "algorithm": key.algorithm,
            "confirmed_by": confirmed,
        },
        f"hardware_key:{confirmed}",
    )
    # The ML-KEM keys have their own list in the envelope, with the same limit.
    used = 0 if key.algorithm == PQ_DECRYPT_KEY else len(configured)
    await deps.service.store.add_decrypt_key(key, MAX_QUARANTINE_RECIPIENTS - used, audit)
    log_admin_action(ENABLE_DECRYPT, AdminActor(credential_ref=confirmed, step_up=True))
    return _json({"enabled": True, **_decrypt_key_view(key)}, status_code=201)


def _admin_actor(caller: _Caller, audit: AuditRecord) -> AdminActor:
    confirmed = audit.details.get("confirmed_by")
    if isinstance(confirmed, str):
        return AdminActor(credential_ref=confirmed, step_up=True)
    return AdminActor(token_scope=caller.token_scope)


async def _confirm(
    session: ConsoleSession,
    body: dict[str, Any],
    binding: StepUpBinding,
    audit_target: str,
    deps: ConsoleDeps,
    audit_details: dict[str, Any] | None = None,
) -> str:
    proof: StepUpProof = parse_step_up(body.get("step_up"))
    return await deps.service.verify_step_up(session, proof, binding, audit_target, audit_details)


def _string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise HttpError(400, "invalid_request", f"{name} must be a non-empty string")
    return value


async def _item_binding(
    deps: ConsoleDeps, action: str, quarantine_id: str, detail: dict[str, Any]
) -> tuple[StepUpBinding, dict[str, Any]]:
    if not QUARANTINE_ID_RE.fullmatch(quarantine_id):
        raise HttpError(400, "invalid_quarantine_id", "invalid quarantine_id")
    item = await deps.repository.get(quarantine_id)
    if item is None:
        raise HttpError(404, "quarantine_not_found", "quarantine item not found")
    return StepUpBinding(action, quarantine_id, str(item["sha256"]), detail), item


async def _bulk_binding(
    deps: ConsoleDeps, action: str, body: dict[str, Any]
) -> tuple[StepUpBinding, list[tuple[BulkEntry, dict[str, Any]]]]:
    """One binding for one action on a set; every item must still be the snapshot named."""
    entries = parse_bulk_entries(body)
    found: list[tuple[BulkEntry, dict[str, Any]]] = []
    for entry in entries:
        item = await deps.repository.get(entry.quarantine_id)
        if item is None:
            raise HttpError(404, "quarantine_not_found", "quarantine item not found")
        if not entry.matches(item):
            raise review_changed()
        found.append((entry, item))
    binding = StepUpBinding(
        f"bulk_{action}", sha256=bulk_digest(entries), detail={"count": len(entries)}
    )
    return binding, found


async def _bulk_step_up(
    session: ConsoleSession, action: str, body: dict[str, Any], deps: ConsoleDeps
) -> AdminActor:
    """Verify one assertion for the whole set before the admin service applies any item."""
    binding, found = await _bulk_binding(deps, action, body)
    audits: list[tuple[str, dict[str, Any]]] = []
    for entry, item in found:
        details: dict[str, Any] = {"bulk_sha256": binding.sha256, "bulk_count": len(found)}
        key_id = _decrypt_key_id(entry.body, item) if action == "approve" else None
        if key_id:
            details["decrypt_key_id"] = key_id
        audits.append((entry.quarantine_id, details))
    proof: StepUpProof = parse_step_up(body.get("step_up"))
    reference = await deps.service.verify_bulk_step_up(session, proof, binding, audits)
    return AdminActor(credential_ref=reference, step_up=True)


# Actions that submit the decrypted item, so the audit can name the key that opened it.
_DECRYPTED_ACTIONS = frozenset({"approve", "approve_masked"})


def _item_detail(action: str, body: dict[str, Any], reconcile_action: Any) -> dict[str, Any]:
    if action == "reconcile":
        return {"reconcile_action": reconcile_action, "decision": body.get("decision")}
    if action == "approve_masked":
        # The touch confirms the masked text of the preview, not only the item.
        return {"masked_sha256": parse_masked_sha256(body)}
    return {}


def _cleanup_detail(body: dict[str, Any]) -> dict[str, Any]:
    return {
        "scope": body.get("scope", "pending"),
        "reasons": body.get("reasons"),
        "older_than": body.get("older_than"),
        "expected_count": body.get("expected_count"),
    }


# The body field that names the security key of each key action.
_KEY_FIELDS = {"enroll_key": "credential_id", "remove_key": "credential"}


async def requested_binding(body: dict[str, Any], deps: ConsoleDeps) -> StepUpBinding:
    """The binding a console asks to confirm; item actions must name the digest they saw."""
    action = body.get("action")
    if not isinstance(action, str) or action not in STEP_UP_ACTIONS:
        raise HttpError(400, "invalid_request", "action is not a step-up action")
    if action == "cleanup":
        return StepUpBinding("cleanup", detail=_cleanup_detail(body.get("cleanup") or {}))
    if action in _KEY_FIELDS:
        field = _KEY_FIELDS[action]
        return StepUpBinding(action, detail={field: _string(body.get(field), field)})
    if action == ENABLE_DECRYPT:
        return _enable_decrypt_binding(body)
    if action in _BULK_STEP_UP_ACTIONS:
        return (await _bulk_binding(deps, _BULK_STEP_UP_ACTIONS[action], body))[0]
    if action == "create_exception":
        return (await _exception_binding(body, deps))[0]
    if action == "revoke_exception":
        return await _revoke_exception_binding(body, deps)
    if action in CONNECTOR_STEP_UP_ACTIONS:
        return _connector_binding(action, body.get("family_id"))
    if action in CONTRIBUTOR_STEP_UP_ACTIONS:
        return _contributor_binding(action, body)
    if action in PRINCIPAL_STEP_UP_ACTIONS:
        return StepUpBinding(action, detail=principal_detail(action, body))
    if action == UPLOAD_ACTION:
        sha256 = _string(body.get("expected_sha256"), "expected_sha256")
        return _upload_binding(_string(body.get("source_id"), "source_id"), sha256)
    if action in INTAKE_BULK_STEP_UP_ACTIONS:
        return await _intake_bulk_binding(deps, action, body)
    if action in INTAKE_STEP_UP_ACTIONS:
        return await _requested_intake_binding(action, body, deps)
    return await _requested_item_binding(action, body, deps)


async def _requested_intake_binding(
    action: str, body: dict[str, Any], deps: ConsoleDeps
) -> StepUpBinding:
    binding = await _intake_binding(
        deps, action, _string(body.get("document_id"), "document_id"), _replaces(body)
    )
    if binding.sha256 != _string(body.get("expected_sha256"), "expected_sha256"):
        raise HttpError(409, "intake_document_changed", "the document changed before confirmation")
    return binding


def _enable_decrypt_binding(body: dict[str, Any]) -> StepUpBinding:
    key_id = _string(body.get("key_id"), "key_id")
    if not RECIPIENT_KEY_ID_RE.fullmatch(key_id):
        raise HttpError(400, "invalid_recipient_key_id", "key_id must be a lowercase SHA-256 hex")
    reference = _string(body.get("credential"), "credential")
    return StepUpBinding(ENABLE_DECRYPT, detail={"credential": reference, "key_id": key_id})


async def _requested_item_binding(
    action: str, body: dict[str, Any], deps: ConsoleDeps
) -> StepUpBinding:
    quarantine_id = _string(body.get("quarantine_id"), "quarantine_id")
    expected = _string(body.get("expected_sha256"), "expected_sha256")
    detail = _item_detail(action, body, body.get("reconcile_action"))
    binding, _ = await _item_binding(deps, action, quarantine_id, detail)
    if binding.sha256 != expected:
        raise HttpError(
            409, "quarantine_review_changed", "quarantine item changed before confirmation"
        )
    return binding


def _connector_binding(action: str, family_id: object = None) -> StepUpBinding:
    """Revoke all binds the action alone; revoke binds the family ID too."""
    if action == "connector_revoke_all":
        return StepUpBinding(action)
    path = f"/admin/connectors/families/{_string(family_id, 'family_id')}/revoke"
    if not CONNECTOR_REVOKE_PATH.fullmatch(path):
        raise HttpError(400, "invalid_request", "family_id is not a family ID")
    return StepUpBinding(action, detail={"family_id": family_id})


def _contributor_binding(action: str, body: dict[str, Any]) -> StepUpBinding:
    """An enrolment binds the key and its sources; a renewal or a revocation binds the key ID.

    An invite binds the display name and the sources: the key does not exist yet.
    """
    if action == CONTRIBUTOR_INVITE:
        sources = body.get("sources")
        if not isinstance(sources, list) or not all(isinstance(s, str) for s in sources):
            raise HttpError(400, "invalid_request", "sources must be a list of strings")
        name = _string(body.get("display_name"), "display_name")
        return StepUpBinding(action, detail={"display_name": name, "sources": sources})
    # `key_id` of a step-up request is the recipient key of enable_decrypt, so this is `contributor`.
    detail: dict[str, Any] = {"key_id": _string(body.get("contributor"), "contributor")}
    if action == CONTRIBUTOR_ENROLL:
        sources = body.get("sources")
        if not isinstance(sources, list) or not all(isinstance(s, str) for s in sources):
            raise HttpError(400, "invalid_request", "sources must be a list of strings")
        detail["public_key"] = _string(body.get("public_key"), "public_key")
        detail["sources"] = sources
    return StepUpBinding(action, detail=detail)


async def _contributor_step_up(
    request: Request, action: str, key_id: str | None, session: ConsoleSession, deps: ConsoleDeps
) -> AdminActor:
    body = await _object_body(request, deps)
    requested = {**body, "contributor": body.get("key_id") if key_id is None else key_id}
    binding = _contributor_binding(action, requested)
    target = binding.detail.get("key_id") or binding.detail["display_name"]
    reference = await _confirm(session, body, binding, target, deps)
    return AdminActor(credential_ref=reference, step_up=True)


def _upload_binding(source_id: str, sha256: str) -> StepUpBinding:
    """An operator upload binds the source and the digest of the file."""
    if not _CREDENTIAL_REF_RE.fullmatch(sha256):
        raise HttpError(400, "invalid_request", "expected_sha256 is not a SHA-256")
    return StepUpBinding(UPLOAD_ACTION, sha256=sha256, detail={"source_id": source_id})


def _replaces(body: dict[str, Any]) -> str | None:
    """The matched document that an approval replaces. The assertion binds it (#1182)."""
    replaces = body.get("replaces")
    return None if replaces is None else _string(replaces, "replaces")


async def _intake_binding(
    deps: ConsoleDeps, action: str, document_id: str, replaces: str | None = None
) -> StepUpBinding:
    async with deps.repository.db.transaction() as tx:
        row = await tx.fetchone(
            "SELECT file_sha256 FROM intake_documents WHERE document_id=?", (document_id,)
        )
    if row is None:
        raise HttpError(404, "intake_document_not_found", "intake document not found")
    detail = {"document_id": document_id}
    if replaces is not None:
        detail["replaces"] = replaces
    return StepUpBinding(action, sha256=str(row["file_sha256"]), detail=detail)


async def _intake_bulk_binding(
    deps: ConsoleDeps, action: str, body: dict[str, Any]
) -> StepUpBinding:
    """One binding for one action on a set; every file must still be the file named."""
    entries = parse_intake_entries(body)
    for entry in entries:
        single = await _intake_binding(deps, action, entry.document_id)
        if single.sha256 != entry.expected_sha256:
            raise HttpError(
                409, "intake_document_changed", "a document changed before confirmation"
            )
    return StepUpBinding(action, sha256=intake_bulk_digest(entries), detail={"count": len(entries)})


async def _revoke_exception_binding(body: dict[str, Any], deps: ConsoleDeps) -> StepUpBinding:
    exception_id = _string(body.get("exception_id"), "exception_id")
    if not _REVOKE_EXCEPTION_PATH.fullmatch(f"exceptions/{exception_id}/revoke"):
        raise HttpError(400, "invalid_request", "exception_id is not an exception id")
    if await finding_exceptions.get(deps.repository.db, exception_id) is None:
        raise HttpError(404, "exception_not_found", "exception not found")
    return StepUpBinding("revoke_exception", detail={"exception_id": exception_id})


def _decrypt_key_id(body: dict[str, Any], item: dict[str, Any]) -> str | None:
    """Validate the recipient key id the console says it decrypted with."""
    key_id = body.get("key_id")
    if key_id is None:
        return None
    if not isinstance(key_id, str) or not RECIPIENT_KEY_ID_RE.fullmatch(key_id):
        raise HttpError(400, "invalid_recipient_key_id", "key_id must be a lowercase SHA-256 hex")
    encrypted = item.get("encrypted")
    encryption = encrypted.get("encryption") if isinstance(encrypted, dict) else None
    wraps = [
        entry
        for field in ("wrapped_keys", "pq_wrapped_keys")
        for entry in (encryption.get(field) or [] if isinstance(encryption, dict) else [])
    ]
    if not any(isinstance(entry, dict) and entry.get("key_id") == key_id for entry in wraps):
        raise HttpError(
            409,
            "recipient_key_mismatch",
            "key_id is not a recipient of this quarantine item's envelope",
        )
    return key_id


async def _cleanup_step_up(
    request: Request, session: ConsoleSession, deps: ConsoleDeps
) -> AdminActor | None:
    body = await _object_body(request, deps)
    if body.get("dry_run") is not False:
        return None
    binding = StepUpBinding("cleanup", detail=_cleanup_detail(body))
    reference = await _confirm(session, body, binding, CLEANUP_AUDIT_ID, deps)
    return AdminActor(credential_ref=reference, step_up=True)


async def _connector_step_up(
    request: Request, family_id: str | None, session: ConsoleSession, deps: ConsoleDeps
) -> AdminActor:
    binding = _connector_binding(
        "connector_revoke" if family_id is not None else "connector_revoke_all", family_id
    )
    body = await _object_body(request, deps)
    reference = await _confirm(session, body, binding, family_id or "all", deps)
    return AdminActor(credential_ref=reference, step_up=True)


async def _admin_step_up(
    request: Request, pathname: str, method: str, session: ConsoleSession, deps: ConsoleDeps
) -> AdminActor | None:
    if method != "POST":
        return None
    if pathname == "/admin/quarantine/cleanup":
        return await _cleanup_step_up(request, session, deps)
    if pathname.startswith(BULK_PATH_PREFIX):
        return await _bulk_path_step_up(request, pathname, session, deps)
    connector = CONNECTOR_REVOKE_PATH.fullmatch(pathname)
    if connector is not None or pathname == CONNECTORS_REVOKE_ALL_PATH:
        return await _connector_step_up(
            request, connector.group(1) if connector else None, session, deps
        )
    if (upload := OPERATOR_UPLOAD_PATH.fullmatch(pathname)) is not None:
        return await _upload_step_up(request, upload.group(1), session, deps)
    if (principal := principal_request(pathname)) is not None:
        return await _principal_step_up(request, principal, session, deps)
    if pathname == INVITES_PATH:
        return await _contributor_step_up(request, CONTRIBUTOR_INVITE, None, session, deps)
    if pathname == CONTRIBUTORS_PATH:
        return await _contributor_step_up(request, CONTRIBUTOR_ENROLL, None, session, deps)
    if (contributor := CONTRIBUTOR_ACTION_PATH.fullmatch(pathname)) is not None:
        action = f"intake_contributor_{contributor.group(2)}"
        key_id = key_id_segment(contributor.group(1))
        return await _contributor_step_up(request, action, key_id, session, deps)
    if (bulk := INTAKE_BULK_PATH.fullmatch(pathname)) is not None:
        return await _intake_bulk_step_up(request, bulk.group(1), session, deps)
    if (intake := INTAKE_ACTION_PATH.fullmatch(pathname)) is not None:
        return await _intake_step_up(request, intake, session, deps)
    return await _item_step_up(request, pathname, session, deps)


async def _bulk_path_step_up(
    request: Request, pathname: str, session: ConsoleSession, deps: ConsoleDeps
) -> AdminActor | None:
    bulk_action = pathname.removeprefix(BULK_PATH_PREFIX)
    if bulk_action not in BULK_ACTIONS or not deps.service.needs_step_up(bulk_action):
        return None
    return await _bulk_step_up(session, bulk_action, await _object_body(request, deps), deps)


async def _upload_step_up(
    request: Request, source_id: str, session: ConsoleSession, deps: ConsoleDeps
) -> AdminActor:
    # The body is the file, so the header holds the assertion. The gate reads no body.
    header = upload_header(request)
    sha256 = upload_fields(header).sha256
    binding = _upload_binding(source_id, sha256)
    target = f"upload:{source_id}:{sha256}"
    reference = await _confirm(session, header, binding, target, deps)
    return AdminActor(credential_ref=reference, step_up=True, confirmed_sha256=sha256)


async def _principal_step_up(
    request: Request,
    principal: tuple[str, dict[str, str]],
    session: ConsoleSession,
    deps: ConsoleDeps,
) -> AdminActor:
    body = await _object_body(request, deps)
    action, from_path = principal
    binding = StepUpBinding(action, detail=principal_detail(action, {**body, **from_path}))
    target = binding.detail["principal_id"]
    reference = await _confirm(session, body, binding, target, deps)
    return AdminActor(credential_ref=reference, step_up=True)


async def _intake_step_up(
    request: Request, intake: re.Match[str], session: ConsoleSession, deps: ConsoleDeps
) -> AdminActor:
    document_id = _decode_path_segment(intake.group(1))
    body = await _object_body(request, deps)
    # The assertion also binds the matched document that an approval replaces.
    binding = await _intake_binding(deps, f"intake_{intake.group(2)}", document_id, _replaces(body))
    reference = await _confirm(session, body, binding, document_id, deps)
    return AdminActor(credential_ref=reference, step_up=True, confirmed_sha256=binding.sha256)


async def _intake_bulk_step_up(
    request: Request, action: str, session: ConsoleSession, deps: ConsoleDeps
) -> AdminActor:
    """Verify one assertion for the whole set before the first document changes."""
    body = await _object_body(request, deps)
    binding = await _intake_bulk_binding(deps, f"intake_bulk_{action}", body)
    entries = parse_intake_entries(body)
    details = {"bulk_sha256": binding.sha256, "bulk_count": len(entries)}
    reference = await deps.service.verify_bulk_step_up(
        session,
        parse_step_up(body.get("step_up")),
        binding,
        [(entry.document_id, details) for entry in entries],
    )
    return AdminActor(credential_ref=reference, step_up=True)


async def _item_step_up(
    request: Request, pathname: str, session: ConsoleSession, deps: ConsoleDeps
) -> AdminActor | None:
    match = _ITEM_ACTION_PATH.fullmatch(pathname)
    if match is None or not deps.service.needs_step_up(match.group(2)):
        return None
    action = match.group(2)
    body = await _object_body(request, deps)
    detail = _item_detail(action, body, body.get("action"))
    quarantine_id = _decode_path_segment(match.group(1))
    binding, item = await _item_binding(deps, action, quarantine_id, detail)
    key_id = _decrypt_key_id(body, item) if action in _DECRYPTED_ACTIONS else None
    audit_details = {"decrypt_key_id": key_id} if key_id else None
    reference = await _confirm(session, body, binding, quarantine_id, deps, audit_details)
    return AdminActor(
        credential_ref=reference,
        step_up=True,
        decrypt_key_id=key_id,
        confirmed_sha256=binding.sha256,
    )


async def admin_gate(
    request: Request, pathname: str, method: str, deps: ConsoleDeps
) -> AdminActor | Response:
    """With the mode on, /admin/* takes a console session and a fresh assertion per action."""
    session = await _session(request, deps)
    if session is None:
        return _session_required()
    await deps.admin_rate(method)
    try:
        confirmed = await _admin_step_up(request, pathname, method, session, deps)
    except ValueError as exc:
        raise HttpError(400, "invalid_request", "step-up binding values must be JSON") from exc
    return confirmed or AdminActor(credential_ref=session.credential_ref)
