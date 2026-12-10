from __future__ import annotations

import asyncio
import re
import secrets
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, cast

from .audit_summary import security_audit_summary
from .canonical import canonical_json, sha256_hex
from .capacity import Capacity
from .db import Tx
from .dedupe import request_family_identity, security_event_identity
from .envelope import (
    ENVELOPE_PQ_RECIPIENTS_FIELD,
    ENVELOPE_RECIPIENTS_FIELD,
    _create_prepared_pq_envelope,
    _create_prepared_provider_envelope,
    _create_prepared_recipient_envelope,
    _estimate_prepared_envelope_size,
    _prepare_decrypted,
    _PreparedDecrypted,
    decode_der_public_key,
)
from .errors import HttpError
from .key_wrap import RsaOaepWrapProvider, WrapProvider, provider_envelope_metadata
from .pq_wrap import (
    HYBRID_KEY_WRAP,
    PQ_ONLY_KEY_WRAP,
    PqRecipientWrap,
    PqWrapMode,
    decode_pq_public_key,
    pq_recipient_key_id,
    seal_share,
)
from .rate_limit import Bucket, Distinct, RateLimitConsumer, RateLimiter
from .repository import (
    PENDING,
    REVIEW_IN_PROGRESS,
    REVIEWABLE_STATUSES,
    SUPERSEDED,
    AdmissionEvidence,
    AdmissionSnapshot,
    QuarantineRepository,
)
from .request_client import current_client
from .timestamps import iso_format, parse_iso

_DEDUPE_DIGEST_PREFIX_LENGTH = 48
_MAX_CONCURRENT_WRAPS = 5
RecipientSource = Callable[[], Awaitable[Sequence[str]]]


class _PqRecipients:
    """The ML-KEM-768 keys of the security keys that open new items."""

    def __init__(self, public_keys: Sequence[str]) -> None:
        self.source = tuple(public_keys)
        keys = [decode_pq_public_key(key) for key in public_keys]
        self._keys = tuple((pq_recipient_key_id(key), key) for key in keys)
        self.key_ids = tuple(key_id for key_id, _ in self._keys)

    def seal(self, share: bytes) -> tuple[PqRecipientWrap, ...]:
        return tuple(seal_share(key, key_id, share) for key_id, key in self._keys)


def blocked_content_item_id(exception_key: str) -> str:
    """Return the ID of the blocked-content item that holds one exact decision."""
    return _deduped_id("blocked", f"blocked-content:{exception_key}")


def _deduped_id(prefix: str, key: str) -> str:
    digest = sha256_hex(key)
    return (
        f"q_{prefix}{digest[:_DEDUPE_DIGEST_PREFIX_LENGTH]}_{digest[_DEDUPE_DIGEST_PREFIX_LENGTH:]}"
    )


@dataclass(frozen=True, slots=True)
class QuarantineLimits:
    max_item_bytes: int = 1_048_576
    max_pending_items: int = 1_000
    # None splits max_pending_items across retain_principals; 0 disables the writer limit.
    max_pending_items_per_writer: int | None = None
    max_pending_items_per_bank: int = 0
    max_encrypted_bytes: int = 104_857_600
    rate_limit_max: int = 30
    rate_limit_window_ms: int = 60_000
    rate_limit_global_max: int = 300
    distinct_family_limit_max: int = 10
    requarantine_ops_max: int = 1_000
    item_ttl_days: int = 0
    # 0 gives security events the TTL of the other items.
    security_event_ttl_days: int = 0
    # 0 removes the limit. At the limit, a new event removes the oldest one.
    max_security_events: int = 10_000
    retain_principals: int = 1
    read_principals: int = 1


def quarantine_limits(
    settings: Any, retain_principals: int, read_principals: int
) -> QuarantineLimits:
    return QuarantineLimits(
        max_item_bytes=settings.quarantine_max_item_bytes,
        max_pending_items=settings.quarantine_max_pending_items,
        max_pending_items_per_writer=settings.quarantine_max_pending_items_per_writer,
        max_pending_items_per_bank=settings.quarantine_max_pending_items_per_bank,
        max_encrypted_bytes=settings.quarantine_max_encrypted_bytes,
        rate_limit_max=settings.quarantine_rate_limit_max,
        rate_limit_window_ms=settings.quarantine_rate_limit_window_ms,
        rate_limit_global_max=settings.quarantine_rate_limit_global_max,
        distinct_family_limit_max=settings.quarantine_distinct_family_limit_max,
        requarantine_ops_max=settings.quarantine_requarantine_ops_max,
        item_ttl_days=settings.quarantine_item_ttl_days,
        security_event_ttl_days=settings.quarantine_security_event_ttl_days,
        max_security_events=settings.quarantine_max_security_events,
        retain_principals=retain_principals,
        read_principals=read_principals,
    )


class QuarantineStore:
    def __init__(
        self,
        public_key: str,
        repository: QuarantineRepository,
        limits: QuarantineLimits,
        rate_limiter: RateLimiter,
        wrap_provider: WrapProvider | None = None,
        decrypt_recipients: RecipientSource | None = None,
        pq_wrap: PqWrapMode = "off",
        pq_recipients: RecipientSource | None = None,
    ) -> None:
        self.public_key = public_key
        self.wrap_provider = wrap_provider or RsaOaepWrapProvider(public_key)
        # Public keys of security-key decrypt recipients; they can change while the router runs.
        self._decrypt_recipients = decrypt_recipients
        self._extended: tuple[tuple[str, ...], RsaOaepWrapProvider] | None = None
        # ML-KEM keys of security keys. Without one, the router writes the RSA envelopes.
        self._pq_source = pq_recipients if pq_wrap != "off" else None
        self._pq_key_wrap = PQ_ONLY_KEY_WRAP if pq_wrap == "pq-only" else HYBRID_KEY_WRAP
        self._pq: _PqRecipients | None = None
        self.repository = repository
        self.limits = limits
        self.rate_limiter = rate_limiter
        # Bound provider work without borrowing shared limiter connections.
        self._wrap_slots = asyncio.Semaphore(_MAX_CONCURRENT_WRAPS)
        self.capacity = Capacity(
            limits.max_pending_items,
            _effective_writer_limit(limits),
            limits.max_encrypted_bytes,
            limits.max_pending_items_per_bank,
            max_pending_reads_per_principal=_bounded_share(
                limits, max(1, limits.max_pending_items // max(1, limits.read_principals))
            ),
            unknown_writer_reserve=unknown_writer_reserve(limits),
            max_security_events=limits.max_security_events,
        )

    async def _find_existing(
        self, input_: dict[str, Any], quarantine_id: str
    ) -> tuple[str, dict[str, Any] | None]:
        """Return how the item is identified and the stored item with that identity."""
        if input_["kind"] == "recalled_memory":
            bank = input_.get("sourceBank")
            memory = input_.get("sourceMemoryId")
            if bank is None or memory is None:
                return "memory", None
            return "memory", await self.repository.find_memory_state(bank, memory)
        if input_["kind"] in {"retain_request", "recall_request"} and input_.get("dedupeKey"):
            return "request", await self.repository.find_request_state(
                input_["dedupeKey"], legacy_dedupe_key=input_.get("legacyDedupeKey")
            )
        return "id", await self.repository.get(quarantine_id)

    async def put(self, input_: dict[str, Any]) -> dict[str, str]:
        input_ = dict(input_)
        if input_["kind"] == "security_event":
            input_ = {**input_, "dedupeKey": security_event_identity(input_)}
        quarantine_id = self._resolve_id(input_)
        await self._refresh_recipients()
        mode, existing_for_charge = await self._find_existing(input_, quarantine_id)
        snapshot = AdmissionSnapshot.capture(existing_for_charge)
        if existing_for_charge is not None:
            quarantine_id = str(existing_for_charge["quarantine_id"])
        prepared = self._assert_item_size(input_, quarantine_id)
        family = request_family_identity(
            input_["kind"], input_["reason"], input_.get("writerId"), input_["payload"]
        )
        known = self._known_identity(input_, existing_for_charge is not None)
        await self._charge(input_, known, self.rate_limiter, family=family)
        self._assert_writable(input_, existing_for_charge)

        evidence = AdmissionEvidence(prepared.plaintext)
        # The digest covers only the plaintext; the envelope is set after the wrap.
        item = self._build_item(input_, quarantine_id, {"sha256": sha256_hex(prepared.plaintext)})
        if existing_for_charge is not None and mode == "id":
            # A repeated security event or blocked content keeps the envelope a reviewer read.
            repeated = await self.repository.count_repeat(
                item, evidence, input_["timestamp"], self._wrap_is_current
            )
            if repeated is not None:
                return {"quarantine_id": quarantine_id, "sha256": repeated}

        async with self._wrap_slots:
            encrypted = await self._encrypt(input_, quarantine_id, prepared=prepared)
        item["encrypted"] = encrypted

        async def operation(_session: RateLimitConsumer) -> dict[str, str]:
            existing = await self.repository.get(quarantine_id)
            self._assert_writable(input_, existing)
            capacity = self.capacity
            if _anonymous_auth_failure(input_):
                capacity = Capacity(
                    capacity.max_pending_items,
                    0,
                    capacity.max_encrypted_bytes,
                    0,
                    max_security_events=capacity.max_security_events,
                )

            async def charge_current_identity(tx: Tx, current: dict[str, Any] | None) -> None:
                # Preserve the committed early attempt. If storage now sees a different
                # admission class, charge that class in the same transaction as the item.
                current_known = self._known_identity(input_, current is not None)
                if current_known != known:
                    await self._charge(
                        input_,
                        current_known,
                        self.rate_limiter.consumer_for_transaction(tx),
                        family=family,
                    )

            await self.repository.store(
                item,
                capacity,
                mode=mode,
                at=input_["timestamp"],
                require_reviewable_request=True,
                expected_snapshot=snapshot,
                incoming_evidence=evidence,
                before_store=charge_current_identity,
            )
            return {"quarantine_id": quarantine_id, "sha256": str(encrypted["sha256"])}

        return cast(
            dict[str, str], await self.rate_limiter.with_identity_lock(quarantine_id, operation)
        )

    @staticmethod
    def _assert_writable(input_: dict[str, Any], existing: dict[str, Any] | None) -> None:
        if (
            input_["kind"] in {"retain_request", "recall_request"}
            and input_.get("dedupeKey")
            and existing
            and existing["status"] not in REVIEWABLE_STATUSES | {SUPERSEDED}
        ):
            raise HttpError(
                409,
                "quarantine_request_in_review",
                "matching quarantine request is already being reviewed",
            )
        if existing and existing["status"] == REVIEW_IN_PROGRESS:
            raise HttpError(
                409,
                "quarantine_item_in_review",
                "matching quarantine item is already being reviewed",
            )

    def _decrypted(self, input_: dict[str, Any], quarantine_id: str) -> dict[str, Any]:
        decrypted: dict[str, Any] = {
            "quarantine_id": quarantine_id,
            "created_at": input_["timestamp"],
            "reason": input_["reason"],
            "payload": input_["payload"],
        }
        if input_.get("writerId") is not None:
            decrypted["writer_id"] = input_["writerId"]
        if input_.get("source") is not None:
            decrypted["source"] = input_["source"]
        if input_.get("scanFindings"):
            decrypted["scan_findings"] = input_["scanFindings"]
        return decrypted

    def _assert_item_size(self, input_: dict[str, Any], quarantine_id: str) -> _PreparedDecrypted:
        prepared = _prepare_decrypted(self._decrypted(input_, quarantine_id))
        recipient_provider = self._recipient_provider()
        pq = self._pq_recipients()
        encrypted_bytes = _estimate_prepared_envelope_size(
            prepared,
            self.wrap_provider.wrapped_key_bytes,
            key_wrap=self._key_wrap(),
            provider=provider_envelope_metadata(self.wrap_provider.envelope_provider()),
            recipients=recipient_provider.recipients if recipient_provider else (),
            pq_recipients=pq.key_ids if pq else (),
        )
        if encrypted_bytes > self.limits.max_item_bytes:
            raise HttpError(
                413,
                "quarantine_item_too_large",
                "encrypted quarantine item exceeds configured size limit",
            )
        return prepared

    async def _encrypt(
        self,
        input_: dict[str, Any],
        quarantine_id: str,
        *,
        prepared: _PreparedDecrypted | None = None,
    ) -> dict[str, Any]:
        prepared = prepared or _prepare_decrypted(self._decrypted(input_, quarantine_id))
        recipients = self._recipient_provider()
        pq = self._pq_recipients()
        if pq is not None:
            return await _create_prepared_pq_envelope(
                prepared,
                self._pq_key_wrap,
                recipients.wrap_recipients if recipients else None,
                pq.seal,
            )
        if recipients is not None:
            return await _create_prepared_recipient_envelope(prepared, recipients.wrap_recipients)
        return await _create_prepared_provider_envelope(prepared, self.wrap_provider)

    def _wrap_is_current(self, envelope: dict[str, Any] | None) -> bool:
        """Whether a stored envelope has the key wrap, provider, and recipients in use now."""
        encryption = envelope.get("encryption") if envelope is not None else None
        if not isinstance(encryption, dict):
            return False
        recipients = self._recipient_provider()
        pq = self._pq_recipients()
        if (
            recipients is None
            and pq is None
            and isinstance(self.wrap_provider, RsaOaepWrapProvider)
        ):
            # A single-recipient envelope does not record its key. It can be from a replaced key.
            return False
        stored_recipients = encryption.get(ENVELOPE_RECIPIENTS_FIELD, [])
        stored_pq = encryption.get(ENVELOPE_PQ_RECIPIENTS_FIELD, [])
        return (
            encryption.get("key_wrap") == self._key_wrap()
            and isinstance(stored_pq, list)
            and tuple(entry.get("key_id") for entry in stored_pq if isinstance(entry, dict))
            == (pq.key_ids if pq else ())
            and encryption.get("provider")
            == provider_envelope_metadata(self.wrap_provider.envelope_provider())
            and isinstance(stored_recipients, list)
            and [entry.get("key_id") for entry in stored_recipients if isinstance(entry, dict)]
            == [key_id for key_id, _ in (recipients.recipients if recipients else ())]
        )

    async def _refresh_recipients(self) -> None:
        """Add the current security-key decrypt recipients to a multi-recipient provider."""
        if self._pq_source is not None:
            pq_keys = tuple(await self._pq_source())
            if self._pq is None or self._pq.source != pq_keys:
                self._pq = _PqRecipients(pq_keys)
        base = self.wrap_provider
        if (
            self._decrypt_recipients is None
            or not isinstance(base, RsaOaepWrapProvider)
            or not base.recipients
        ):
            return
        keys = tuple(await self._decrypt_recipients())
        if self._extended is None or self._extended[0] != keys:
            self._extended = (
                keys,
                base.with_recipients([decode_der_public_key(key) for key in keys]),
            )

    def _recipient_provider(self) -> RsaOaepWrapProvider | None:
        # Only the native RSA-OAEP provider with additional recipients writes v2 envelopes.
        # The ML-KEM-only wrap has no RSA recipients.
        provider = self._extended[1] if self._extended else self.wrap_provider
        pq_only = self._pq_recipients() is not None and self._pq_key_wrap == PQ_ONLY_KEY_WRAP
        if isinstance(provider, RsaOaepWrapProvider) and provider.recipients and not pq_only:
            return provider
        return None

    def _pq_recipients(self) -> _PqRecipients | None:
        """The ML-KEM recipients of a version 3 envelope; None writes the RSA envelopes."""
        pq = self._pq
        if pq is None or not pq.key_ids:
            return None
        provider = self._extended[1] if self._extended else self.wrap_provider
        rsa_recipients = isinstance(provider, RsaOaepWrapProvider) and bool(provider.recipients)
        # The hybrid wrap needs RSA recipients, each with its key id.
        return pq if rsa_recipients or self._pq_key_wrap == PQ_ONLY_KEY_WRAP else None

    def _key_wrap(self) -> str:
        return self._pq_key_wrap if self._pq_recipients() else self.wrap_provider.key_wrap

    def _build_item(
        self, input_: dict[str, Any], quarantine_id: str, encrypted: dict[str, Any]
    ) -> dict[str, Any]:
        item: dict[str, Any] = {
            "quarantine_id": quarantine_id,
            "created_at": input_["timestamp"],
            "updated_at": input_["timestamp"],
            "kind": input_["kind"],
            "reason": input_["reason"],
            "writer_id": input_.get("writerId"),
            "source": input_.get("source"),
            "source_bank": input_.get("sourceBank"),
            "source_memory_id": input_.get("sourceMemoryId"),
            "source_content_sha256": input_.get("sourceContentSha256"),
            "dedupe_key": input_.get("dedupeKey"),
            "legacy_dedupe_key": input_.get("legacyDedupeKey"),
            "bank_id": input_.get("bankId"),
            "document_key": input_.get("documentKey"),
            "full_document": bool(input_.get("fullDocument")),
            "audit_summary": security_audit_summary(input_, current_client()),
            "review_banks": input_.get("reviewBanks", []),
            "sha256": encrypted["sha256"],
            "encrypted": encrypted,
            "status": PENDING,
            "postpone_count": 0,
            "requarantine_count": 0,
        }
        ttl_days = self.limits.item_ttl_days
        if input_["kind"] == "security_event" and self.limits.security_event_ttl_days > 0:
            ttl_days = self.limits.security_event_ttl_days
        if ttl_days > 0:
            try:
                created = parse_iso(input_["timestamp"])
            except ValueError as exc:
                raise HttpError(
                    400,
                    "invalid_quarantine_timestamp",
                    "quarantine timestamp must be an ISO timestamp",
                ) from exc
            item["expires_at"] = iso_format(created + timedelta(days=ttl_days))
        return item

    def _known_identity(self, input_: dict[str, Any], item_exists: bool) -> bool:
        if input_.get("dedupeKey") and input_["kind"] in {
            "security_event",
            "blocked_content",
            "retain_request",
            "recall_request",
        }:
            return item_exists
        if (
            input_["kind"] == "recalled_memory"
            and input_.get("sourceBank") is not None
            and input_.get("sourceMemoryId") is not None
        ):
            return item_exists
        return False

    async def _charge(
        self,
        input_: dict[str, Any],
        known: bool,
        session: RateLimitConsumer,
        *,
        family: tuple[str, str] | None = None,
    ) -> None:
        window = self.limits.rate_limit_window_ms
        auth_audit = _anonymous_auth_failure(input_)
        if known:
            key = (
                "quarantine-requarantine-ops:auth-audit"
                if auth_audit
                else "quarantine-requarantine-ops"
            )
            await session.consume_many([Bucket(key, self.limits.requarantine_ops_max, window)])
            return
        if self.limits.rate_limit_max <= 0:
            return
        if auth_audit:
            await session.consume_many(
                [Bucket("quarantine-writes:auth-audit", self.limits.rate_limit_global_max, window)]
            )
            return
        writer = (
            "unknown-writer"
            if input_["reason"] == "unknown_writer"
            else input_.get("writerId") or "unknown-writer"
        )
        family = family or request_family_identity(
            input_["kind"], input_["reason"], input_.get("writerId"), input_["payload"]
        )
        identities: list[Distinct] = []
        if family:
            identities.append(
                Distinct(
                    f"quarantine-request-family:{family[0]}",
                    family[1],
                    self.limits.distinct_family_limit_max,
                    window,
                )
            )
        await session.consume_many_distinct(
            [
                Bucket(f"quarantine-writes:writer:{writer}", self.limits.rate_limit_max, window),
                Bucket("quarantine-writes", self.limits.rate_limit_global_max, window),
            ],
            identities,
        )

    def _resolve_id(self, input_: dict[str, Any]) -> str:
        if input_["kind"] == "security_event" and input_.get("dedupeKey"):
            return _deduped_id("security", input_["dedupeKey"])
        if input_["kind"] == "blocked_content" and input_.get("dedupeKey"):
            return _deduped_id("blocked", input_["dedupeKey"])
        if input_["kind"] in {"retain_request", "recall_request"} and input_.get("dedupeKey"):
            return _deduped_id("request", input_["dedupeKey"])
        if (
            input_["kind"] == "recalled_memory"
            and input_.get("sourceBank") is not None
            and input_.get("sourceMemoryId") is not None
        ):
            # Separate the unambiguous tuple encoding from legacy colon-joined IDs.
            return _deduped_id(
                "memoryv2", canonical_json([input_["sourceBank"], input_["sourceMemoryId"]])
            )
        stamp = re.sub(r"[^0-9A-Za-z]", "", input_["timestamp"])
        return f"q_{stamp}_{secrets.token_hex(8)}"


def _anonymous_auth_failure(input_: dict[str, Any]) -> bool:
    return (
        input_["kind"] == "security_event"
        and input_["reason"] == "auth_failed"
        and input_.get("writerId") is None
        and input_.get("bankId") is None
    )


UNKNOWN_WRITER_RESERVE = 10


def unknown_writer_reserve(limits: QuarantineLimits) -> int:
    """Pending slots for unregistered writers, taken off the top of an automatic split."""
    if limits.max_pending_items_per_writer is not None:
        return 0
    return min(UNKNOWN_WRITER_RESERVE, limits.max_pending_items // 10)


def _effective_writer_limit(limits: QuarantineLimits) -> int:
    if limits.max_pending_items_per_writer is None:
        shared = limits.max_pending_items - unknown_writer_reserve(limits)
        return _bounded_share(limits, max(1, shared // max(1, limits.retain_principals)))
    if limits.max_pending_items_per_writer <= 0:
        return 0
    return _bounded_share(limits, limits.max_pending_items_per_writer)


def _bounded_share(limits: QuarantineLimits, requested: int) -> int:
    return min(
        requested,
        max(0, limits.max_pending_items - 1),
        max(0, (limits.max_encrypted_bytes - 1) // limits.max_item_bytes),
    )
