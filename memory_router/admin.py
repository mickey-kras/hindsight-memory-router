from __future__ import annotations

import hmac
import logging
from dataclasses import dataclass
from typing import Any, cast

from .bulk_review import BulkEntry, parse_bulk_entries, review_changed
from .canonical import sha256_hex
from .capacity import Capacity
from .envelope import QUARANTINE_ID_RE, canonical_decrypted, parse_decrypted
from .errors import HttpError
from .hindsight import HindsightGatewayError
from .logging import log_event
from .maintenance import cleanup, preview_breakdown, preview_cleanup
from .mask_review import (
    assert_maskable,
    confirmed_mask,
    mask_incomplete,
    parse_masked_sha256,
    preview_mask,
)
from .observability import current_request_id
from .policy import prepare_retain_body
from .principals import SCOPE_MEMORY_RETAIN, PrincipalResolver
from .reevaluation import reevaluation_record, rescan
from .repository import (
    PENDING,
    POSTPONED,
    REVIEW_IN_PROGRESS,
    REVIEW_SIDE_EFFECT_COMPLETED,
    REVIEW_SIDE_EFFECT_STARTED,
    REVIEWABLE_STATUSES,
    REVIEWED_BLOCKED,
    STAT_KEYS,
    QueueFilter,
    insert_event,
    is_expired,
)
from .review_repository import (
    REVIEW_STALE_SECONDS,
    assert_review_snapshot,
    claim_review,
    classify_blocked_content,
    complete_side_effect,
    confirm_side_effect_applied,
    confirm_side_effect_not_applied,
    finish_approve_memory,
    finish_approve_retain,
    finish_reject_memory,
    interrupt_review,
    not_pending_review,
    remove,
    store_reevaluation,
)
from .review_repository import postpone as postpone_item
from .scan_executor import scan_request
from .timestamps import iso_now
from .validation import parse_retain_body

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AdminActor:
    # principal/token_key_id are forward API for principal-mode admin mutations; token mode sets token_scope only.
    token_scope: str | None = None
    principal: str | None = None
    token_key_id: str | None = None
    # Hardware-key mode: the enrolled credential behind the console session or step-up.
    credential_ref: str | None = None
    step_up: bool = False
    # Recipient key id the console reports for the decrypt that preceded an approval.
    decrypt_key_id: str | None = None
    # Item digest a hardware-key step-up confirmed; the mutation must act on that snapshot.
    confirmed_sha256: str | None = None
    # Review version a bulk request selected; the mutation must act on that version.
    selected_updated_at: str | None = None

    def bound_sha256(self, expected_sha256: str | None) -> str | None:
        """The digest a mutation must match: the confirmed one when a step-up bound it."""
        if self.confirmed_sha256 is None:
            return expected_sha256
        if expected_sha256 is not None and expected_sha256 != self.confirmed_sha256:
            raise HttpError(
                409,
                "quarantine_review_changed",
                "quarantine item changed before review could be claimed",
            )
        return self.confirmed_sha256

    def for_bulk_entry(self, entry: BulkEntry) -> AdminActor:
        """This actor, bound to the snapshot one bulk entry selected."""
        key_id = entry.body.get("key_id")
        return AdminActor(
            token_scope=self.token_scope,
            principal=self.principal,
            token_key_id=self.token_key_id,
            credential_ref=self.credential_ref,
            step_up=self.step_up,
            decrypt_key_id=key_id if self.step_up and isinstance(key_id, str) else None,
            confirmed_sha256=entry.expected_sha256,
            selected_updated_at=entry.expected_updated_at,
        )

    @property
    def label(self) -> str:
        if self.credential_ref is not None:
            kind = "hardware_key" if self.step_up else "hardware_key_session"
            return f"{kind}:{self.credential_ref}"
        return self.principal or self.token_scope or "unknown"


@dataclass(frozen=True, slots=True)
class ReconcileContext:
    item: dict[str, Any]
    decision: Any
    expected_sha256: str
    expected_updated_at: str
    actor: str


_ACTION_OPERATIONS = {
    "cleanup": "quarantine_maintenance",
    "enroll_key": "configuration",
    "remove_key": "configuration",
    "enable_decrypt": "configuration",
    **{
        f"principal_{action}": "configuration"
        for action in ("create", "code", "suspend", "resume", "revoke")
    },
}


def log_admin_action(
    action: str,
    actor: AdminActor,
    quarantine_id: str | None = None,
    *,
    target_principal: str | None = None,
) -> None:
    log_event(
        logger,
        "info",
        "admin_action",
        request_id=current_request_id(),
        operation=_ACTION_OPERATIONS.get(action, "quarantine_review"),
        route_class="admin",
        action=action,
        quarantine_id=quarantine_id,
        admin_token_scope=actor.token_scope,
        # An action on an enrolled principal names that principal; the actor has other fields.
        principal=target_principal or actor.principal,
        token_key_id=actor.token_key_id,
        credential_ref=actor.credential_ref,
        decrypt_key_id=actor.decrypt_key_id,
        source="http",
        outcome="healthy",
    )


class QuarantineAdminService:
    def __init__(
        self,
        repository: Any,
        hindsight: Any,
        registry: Any,
        limits: Any,
        max_postpones: int = 3,
        review_stale_seconds: int = REVIEW_STALE_SECONDS,
        principal_resolver: PrincipalResolver | None = None,
        capacity: Capacity | None = None,
        expiry_warning_days: int = 7,
    ) -> None:
        self.repository = repository
        self.hindsight = hindsight
        self.registry = registry
        self.limits = limits
        self.max_postpones = max_postpones
        self.review_stale_seconds = review_stale_seconds
        self.principal_resolver = principal_resolver
        self.capacity = capacity
        self.expiry_warning_days = expiry_warning_days

    async def list_queue(
        self, limit: int, offset: int, filter_: QueueFilter | None = None
    ) -> dict[str, Any]:
        at = iso_now()
        items = await self.repository.list_reviewable(limit, offset, at, filter_)
        if filter_ is not None and filter_.active():
            total = await self.repository.count_reviewable(at, filter_)
        else:
            stats = await self.repository.stats(at)
            total = (
                stats["pending_items"]
                + stats["postponed_items"]
                + stats["review_side_effect_started_items"]
                + stats["review_side_effect_completed_items"]
            )
        return {"items": items, "total": total}

    async def read_item(self, quarantine_id: str) -> dict[str, Any]:
        item = await self._require_reviewable(quarantine_id)
        if item.get("encrypted") is None:
            raise HttpError(
                409, "quarantine_payload_unavailable", "quarantine payload is no longer available"
            )
        record = {
            key: value for key, value in item.items() if key != "encrypted" and value is not None
        }
        return {"record": record, "encrypted": item["encrypted"]}

    async def reevaluate(
        self, quarantine_id: str, body: dict[str, Any], actor: AdminActor
    ) -> dict[str, Any]:
        """Scan the decrypted item with the current rules. Nothing goes to Hindsight."""
        item = await self._require_item(quarantine_id)
        if item["status"] not in REVIEWABLE_STATUSES:
            raise not_pending_review()
        self._assert_not_expired(item)
        decrypted = self._verify_exact(item, body.get("decrypted"))
        scan, location = await rescan(item, decrypted["payload"])
        record = reevaluation_record(scan, str(item["sha256"]), iso_now())
        await store_reevaluation(
            self.repository, quarantine_id, record, record["evaluated_at"], actor=actor.label
        )
        log_admin_action("reevaluate", actor, quarantine_id)
        return {
            "reevaluated": True,
            "quarantine_id": quarantine_id,
            "would_pass": record["would_pass"],
            "reevaluation": record,
            # Matched text goes only to the reviewer who supplied the plaintext; it is not stored.
            "scan_findings": location.findings(scan),
        }

    async def approve(
        self, quarantine_id: str, body: dict[str, Any], actor: AdminActor
    ) -> dict[str, Any]:
        item = await self._require_claim_candidate(quarantine_id)
        assert_review_snapshot(item, actor.bound_sha256(None), actor.selected_updated_at)
        decrypted = self._verify_exact(item, body.get("decrypted"))
        if item["kind"] == "blocked_content":
            result = await self._classify_blocked_content(item, "false_positive", actor.label)
        elif item["kind"] == "retain_request":
            result = await self._approve_retain(quarantine_id, item, decrypted, actor.label)
        elif item["kind"] == "recalled_memory":
            result = await self._approve_recalled_memory(
                quarantine_id, item, decrypted, actor.label
            )
        else:
            raise HttpError(
                409, "invalid_review_action", "this quarantine item cannot be approved into memory"
            )
        log_admin_action("approve", actor, quarantine_id)
        return result

    async def mask_preview(
        self, quarantine_id: str, body: dict[str, Any], actor: AdminActor
    ) -> dict[str, Any]:
        """Show what a masked approval would replace. Nothing is stored or forwarded."""
        item = await self._require_item(quarantine_id)
        if item["status"] not in REVIEWABLE_STATUSES:
            raise not_pending_review()
        self._assert_not_expired(item)
        decrypted = self._verify_exact(item, body.get("decrypted"))
        assert_maskable(item)
        preview = await preview_mask(item, decrypted["payload"])
        log_admin_action("mask_preview", actor, quarantine_id)
        return {"quarantine_id": quarantine_id, **preview}

    async def approve_masked(
        self, quarantine_id: str, body: dict[str, Any], actor: AdminActor
    ) -> dict[str, Any]:
        """Store a held write with its secret values replaced, exactly as previewed."""
        masked_sha256 = parse_masked_sha256(body)
        item = await self._require_claim_candidate(quarantine_id)
        assert_review_snapshot(item, actor.bound_sha256(None), actor.selected_updated_at)
        decrypted = self._verify_exact(item, body.get("decrypted"))
        assert_maskable(item)
        result = await self._approve_retain(
            quarantine_id, item, decrypted, actor.label, masked_sha256=masked_sha256
        )
        log_admin_action("approve_masked", actor, quarantine_id)
        return result

    async def bulk(self, action: str, body: dict[str, Any], actor: AdminActor) -> dict[str, Any]:
        """Approve, reject or postpone a set of items; each item keeps its checks and audit event."""
        entries = parse_bulk_entries(body)
        # Refuse the whole set before the first side effect when an item is not what was selected.
        for entry in entries:
            item = await self._require_claim_candidate(entry.quarantine_id)
            if not entry.matches(item):
                raise review_changed()
            if action == "approve":
                self._verify_exact(item, entry.body.get("decrypted"))
        results: list[dict[str, Any]] = []
        for entry in entries:
            item_actor = actor.for_bulk_entry(entry)
            try:
                if action == "approve":
                    result = await self.approve(entry.quarantine_id, entry.body, item_actor)
                elif action == "postpone":
                    result = await self.postpone(entry.quarantine_id, item_actor)
                else:
                    result = await self.reject(entry.quarantine_id, item_actor)
            except HttpError as error:
                results.append(
                    {
                        "quarantine_id": entry.quarantine_id,
                        "ok": False,
                        "status": error.status,
                        "error": error.code,
                        "message": error.message,
                    }
                )
            else:
                results.append({"quarantine_id": entry.quarantine_id, "ok": True, "result": result})
        succeeded = sum(1 for result in results if result["ok"])
        return {
            "bulk": True,
            "action": action,
            "total": len(results),
            "succeeded": succeeded,
            "failed": len(results) - succeeded,
            "results": results,
        }

    async def _classify_blocked_content(
        self, item: dict[str, Any], classification: str, actor: str
    ) -> dict[str, Any]:
        quarantine_id = str(item["quarantine_id"])
        await classify_blocked_content(
            self.repository,
            item,
            classification,
            iso_now(),
            actor=actor,
        )
        return {
            "reviewed": True,
            "classification": classification,
            "quarantine_id": quarantine_id,
            "runtime_block_unchanged": not (
                classification == "false_positive" and bool(item.get("source_content_sha256"))
            ),
            "exception_active": classification == "false_positive"
            and bool(item.get("source_content_sha256")),
            "exception_id": quarantine_id
            if classification == "false_positive" and item.get("source_content_sha256")
            else None,
        }

    async def revoke(self, quarantine_id: str, actor: AdminActor) -> dict[str, object]:
        if not QUARANTINE_ID_RE.fullmatch(quarantine_id):
            raise HttpError(400, "invalid_quarantine_id", "invalid quarantine_id")
        async with self.repository.db.transaction() as tx:
            item = await tx.fetchone(
                tx.select_for_update("SELECT * FROM quarantine_items WHERE quarantine_id=?"),
                (quarantine_id,),
            )
            if not item:
                raise HttpError(404, "quarantine_not_found", "quarantine item not found")
            if item["kind"] != "blocked_content" or item["status"] != "reviewed_allowed":
                raise HttpError(
                    409, "invalid_review_action", "item has no active blocked-content exception"
                )
            assert_review_snapshot({"sha256": item["sha256"]}, actor.bound_sha256(None))
            await tx.execute(
                "DELETE FROM quarantine_items WHERE kind='blocked_content' AND source_content_sha256=?",
                (item["source_content_sha256"],),
            )
            await insert_event(
                tx,
                quarantine_id,
                "blocked_content_revoked",
                iso_now(),
                {"sha256": item["sha256"]},
                actor=actor.label,
            )
        log_admin_action("revoke", actor, quarantine_id)
        return {"revoked": True, "exception_id": quarantine_id}

    async def _approve_retain(
        self,
        quarantine_id: str,
        item: dict[str, Any],
        decrypted: dict[str, Any],
        actor: str,
        *,
        masked_sha256: str | None = None,
    ) -> dict[str, Any]:
        payload = decrypted["payload"]
        if not isinstance(payload, dict) or payload.get("action") != "retain":
            raise HttpError(
                409, "invalid_quarantine_payload", "retain approval requires a retain request"
            )
        writer_id = payload.get("writer_id")
        if not isinstance(writer_id, str) or not writer_id:
            raise HttpError(400, "invalid_request", "writer_id is required")
        target_bank = await self._retain_target(item, payload, writer_id)
        retain_body = parse_retain_body(payload.get("body"))
        masked_values: dict[str, int] | None = None
        if masked_sha256 is not None:
            retain_body, masked_values = await confirmed_mask(retain_body, writer_id, masked_sha256)
        scan = await scan_request(retain_body, operation="retain", writer_id=writer_id)
        if masked_values is not None and not scan.safe:
            raise mask_incomplete()
        if not scan.safe and item.get("reason") not in {"suspicious_content", "scan_incomplete"}:
            raise HttpError(
                409,
                "quarantine_security_review_required",
                "unsafe retain cannot be approved from an unknown-writer review; resubmit after registering the writer so it is classified as suspicious_content",
            )
        self.limits.assert_retain_bounds(retain_body)
        approved_body = prepare_retain_body(
            retain_body,
            writer_id,
            str(item.get("source") or "quarantine_review"),
            target_bank,
            decision="approved",
        )
        details: dict[str, Any] = {
            "writer_id": writer_id,
            "target_bank": target_bank,
            "actor": actor,
        }
        if item["status"] == REVIEW_SIDE_EFFECT_COMPLETED:
            await finish_approve_retain(
                self.repository,
                quarantine_id,
                str(item["updated_at"]),
                details,
                expected_sha256=str(item["sha256"]),
            )
        else:
            await self._execute_retain_approval(
                quarantine_id,
                item,
                writer_id,
                target_bank,
                approved_body,
                details,
                masked_values=masked_values,
            )
        return {"approved": True, "quarantine_id": quarantine_id, "target_bank": target_bank}

    async def _retain_target(
        self, item: dict[str, Any], payload: dict[str, Any], writer_id: str
    ) -> str:
        if writer_id != item.get("writer_id"):
            raise HttpError(
                409, "quarantine_metadata_mismatch", "retain identity differs from stored metadata"
            )
        completed_bank = item.get("bank_id")
        if item["status"] == REVIEW_SIDE_EFFECT_COMPLETED and isinstance(completed_bank, str):
            return completed_bank
        mode = payload.get("identity_mode")
        if mode is None and item.get("reason") == "unknown_writer":
            mode = "legacy"
        if mode is None:
            raise HttpError(
                409,
                "quarantine_provenance_missing",
                "retain origin cannot be verified; reject and resubmit through the current router",
            )
        if mode not in ("legacy", "principal"):
            raise HttpError(409, "invalid_quarantine_payload", "invalid retain identity mode")
        target_bank = payload.get("target_bank")
        if mode == "legacy" and item.get("reason") == "unknown_writer" and target_bank is None:
            return self._legacy_retain_bank(writer_id)
        if not isinstance(target_bank, str) or not target_bank:
            raise HttpError(409, "invalid_quarantine_payload", "retain target bank is required")
        if target_bank != item.get("bank_id"):
            raise HttpError(
                409, "quarantine_metadata_mismatch", "retain bank differs from stored metadata"
            )
        if mode == "principal":
            await self._require_principal_retain_grant(writer_id, target_bank)
        elif target_bank != self._legacy_retain_bank(writer_id):
            raise HttpError(
                409,
                "quarantine_target_changed",
                "writer bank changed; restore its original bank or reject and resubmit",
            )
        return target_bank

    def _legacy_retain_bank(self, writer_id: str) -> str:
        writer = self.registry.writers.get(writer_id)
        if writer is None:
            raise HttpError(
                409,
                "writer_not_registered",
                "register the writer before approving its original retain request",
            )
        return str(writer.write_bank)

    async def _require_principal_retain_grant(self, principal_id: str, target_bank: str) -> None:
        resolver = self.principal_resolver
        if resolver is None or not await resolver.authorize_now(
            principal_id, SCOPE_MEMORY_RETAIN, target_bank
        ):
            raise HttpError(
                403,
                "authorization_denied",
                "original principal no longer has memory.retain for the quarantined bank",
            )

    async def _execute_retain_approval(
        self,
        quarantine_id: str,
        item: dict[str, Any],
        writer_id: str,
        bank: str,
        approved_body: dict[str, Any],
        details: dict[str, Any],
        *,
        masked_values: dict[str, int] | None = None,
    ) -> None:
        await self.limits.consume_retain(writer_id)
        at = iso_now()
        claimed = await claim_review(
            self.repository,
            quarantine_id,
            "retain_request",
            at,
            self.review_stale_seconds,
            True,
            expected_sha256=str(item["sha256"]),
            expected_updated_at=_optional_str(item.get("updated_at")),
            target_bank=bank,
            masked_values=masked_values,
        )
        try:
            await self.hindsight.retain(bank, approved_body)
        except Exception as exc:
            if _side_effect_definitely_failed(exc):
                await interrupt_review(self.repository, claimed, at, exc)
            raise
        await complete_side_effect(
            self.repository, quarantine_id, at, expected_sha256=str(item["sha256"])
        )
        await finish_approve_retain(
            self.repository, quarantine_id, at, details, expected_sha256=str(item["sha256"])
        )

    async def _approve_recalled_memory(
        self, quarantine_id: str, item: dict[str, Any], decrypted: dict[str, Any], actor: str
    ) -> dict[str, Any]:
        payload = decrypted["payload"]
        if (
            not isinstance(payload, dict)
            or payload.get("action") != "recalled_memory"
            or not isinstance(payload.get("result"), dict)
        ):
            raise HttpError(
                409,
                "invalid_quarantine_payload",
                "recalled memory approval requires a recalled memory payload",
            )
        bank_id = payload.get("bank_id")
        result = payload["result"]
        if bank_id != item.get("source_bank") or result.get("id") != item.get("source_memory_id"):
            raise HttpError(
                409,
                "quarantine_source_mismatch",
                "recalled memory source does not match quarantine metadata",
            )
        at = iso_now()
        claimed = await claim_review(
            self.repository,
            quarantine_id,
            "recalled_memory",
            at,
            self.review_stale_seconds,
            expected_sha256=str(item["sha256"]),
            expected_updated_at=_optional_str(item.get("updated_at")),
        )
        try:
            await finish_approve_memory(
                self.repository,
                quarantine_id,
                at,
                expected_sha256=str(item["sha256"]),
                actor=actor,
            )
        except Exception as exc:
            await interrupt_review(self.repository, claimed, at, exc)
            raise
        return {
            "reviewed": True,
            "allowed": True,
            "quarantine_id": quarantine_id,
            "source_bank": bank_id,
            "source_memory_id": result["id"],
        }

    async def reject(
        self, quarantine_id: str, actor: AdminActor, *, expected_sha256: str | None = None
    ) -> dict[str, Any]:
        expected_sha256 = actor.bound_sha256(expected_sha256)
        item = await self._require_claim_candidate(quarantine_id)
        assert_review_snapshot(item, expected_sha256, actor.selected_updated_at)
        if item["kind"] == "blocked_content":
            result = await self._classify_blocked_content(item, "true_positive", actor.label)
        elif item["kind"] == "recalled_memory":
            bank_id = item.get("source_bank")
            memory_id = item.get("source_memory_id")
            if not bank_id or not memory_id:
                raise HttpError(
                    409, "quarantine_source_missing", "recalled memory source metadata is missing"
                )
            at = str(item["updated_at"])
            if item["status"] != REVIEW_SIDE_EFFECT_COMPLETED:
                at = iso_now()
                claimed = await claim_review(
                    self.repository,
                    quarantine_id,
                    "recalled_memory",
                    at,
                    self.review_stale_seconds,
                    True,
                    expected_sha256=str(item["sha256"]),
                    expected_updated_at=_optional_str(item.get("updated_at")),
                )
                try:
                    await self.hindsight.invalidate_memory(
                        bank_id,
                        memory_id,
                        f"Rejected by memory-router quarantine review {quarantine_id}",
                    )
                except Exception as exc:
                    if _side_effect_definitely_failed(exc):
                        await interrupt_review(self.repository, claimed, at, exc)
                    raise
                await complete_side_effect(
                    self.repository,
                    quarantine_id,
                    at,
                    expected_sha256=str(item["sha256"]),
                )
            await finish_reject_memory(
                self.repository,
                quarantine_id,
                at,
                expected_sha256=str(item["sha256"]),
                actor=actor.label,
            )
            result = {
                "reviewed": True,
                "allowed": False,
                "quarantine_id": quarantine_id,
                "source_bank": bank_id,
                "source_memory_id": memory_id,
            }
        else:
            await remove(
                self.repository,
                quarantine_id,
                "rejected",
                iso_now(),
                self.review_stale_seconds,
                actor=actor.label,
                expected_sha256=expected_sha256,
            )
            result = {"rejected": True, "quarantine_id": quarantine_id}
        log_admin_action("reject", actor, quarantine_id)
        return result

    async def postpone(
        self, quarantine_id: str, actor: AdminActor, *, expected_sha256: str | None = None
    ) -> dict[str, Any]:
        expected_sha256 = actor.bound_sha256(expected_sha256)
        await self._require_claim_candidate(quarantine_id)
        next_item = await postpone_item(
            self.repository,
            quarantine_id,
            iso_now(),
            self.review_stale_seconds,
            self.max_postpones,
            actor=actor.label,
            expected_sha256=expected_sha256,
            expected_updated_at=actor.selected_updated_at,
        )
        log_admin_action("postpone", actor, quarantine_id)
        return {
            POSTPONED: True,
            "quarantine_id": quarantine_id,
            "count": next_item["postpone_count"],
        }

    async def reconcile(
        self, quarantine_id: str, body: dict[str, Any], actor: AdminActor
    ) -> dict[str, Any]:
        action = body.get("action")
        if not isinstance(action, str) or action not in {
            "confirmed_applied",
            "confirmed_not_applied",
        }:
            raise HttpError(
                400,
                "invalid_request",
                "action must be confirmed_applied or confirmed_not_applied",
            )
        expected_sha256 = body.get("expected_sha256")
        expected_updated_at = body.get("expected_updated_at")
        if (
            not isinstance(expected_sha256, str)
            or not expected_sha256
            or not isinstance(expected_updated_at, str)
            or not expected_updated_at
        ):
            raise HttpError(
                400, "invalid_request", "expected_sha256 and expected_updated_at are required"
            )
        actor.bound_sha256(expected_sha256)
        item = await self._require_item(quarantine_id)
        if item["status"] != REVIEW_SIDE_EFFECT_STARTED:
            raise HttpError(
                409,
                "invalid_review_action",
                "quarantine item is not awaiting side-effect reconciliation",
            )
        at = iso_now()
        if action == "confirmed_not_applied":
            await confirm_side_effect_not_applied(
                self.repository,
                quarantine_id,
                at,
                expected_sha256=expected_sha256,
                expected_updated_at=expected_updated_at,
                actor=actor.label,
            )
            status = POSTPONED
        else:
            status = await self._reconcile_applied(
                quarantine_id,
                at,
                ReconcileContext(
                    item=item,
                    decision=body.get("decision"),
                    expected_sha256=expected_sha256,
                    expected_updated_at=expected_updated_at,
                    actor=actor.label,
                ),
            )
        log_admin_action("reconcile", actor, quarantine_id)
        return {
            "reconciled": True,
            "action": action,
            "quarantine_id": quarantine_id,
            "status": status,
        }

    async def _reconcile_applied(
        self, quarantine_id: str, at: str, context: ReconcileContext
    ) -> str:
        if context.item["kind"] == "retain_request":
            if context.decision not in (None, "approve"):
                raise HttpError(
                    409,
                    "invalid_review_action",
                    "only an approve side effect can be reconciled for a retain request",
                )
            await confirm_side_effect_applied(
                self.repository,
                quarantine_id,
                at,
                expected_sha256=context.expected_sha256,
                expected_updated_at=context.expected_updated_at,
                actor=context.actor,
            )
            writer_id = _optional_str(context.item.get("writer_id"))
            details = {
                "writer_id": writer_id,
                "target_bank": context.item.get("bank_id"),
                "actor": context.actor,
            }
            await finish_approve_retain(
                self.repository, quarantine_id, at, details, expected_sha256=context.expected_sha256
            )
            return "approved"
        if context.item["kind"] == "recalled_memory":
            if context.decision not in (None, "reject"):
                raise HttpError(
                    409,
                    "invalid_review_action",
                    "only a reject side effect can be reconciled for a recalled memory",
                )
            await confirm_side_effect_applied(
                self.repository,
                quarantine_id,
                at,
                expected_sha256=context.expected_sha256,
                expected_updated_at=context.expected_updated_at,
                actor=context.actor,
            )
            await finish_reject_memory(
                self.repository,
                quarantine_id,
                at,
                expected_sha256=context.expected_sha256,
                actor=context.actor,
            )
            return REVIEWED_BLOCKED
        raise HttpError(409, "invalid_review_action", "this quarantine item cannot be reconciled")

    async def stats(self, bank_ids: tuple[str, ...] | None = None) -> dict[str, Any]:
        at = iso_now()
        stats = await self.repository.stats(at)
        banks = await self.repository.bank_stats(at, bank_ids)
        result: dict[str, Any] = {key: stats[key] for key in STAT_KEYS if key != "expired_items"}
        result["banks"] = banks
        if self.capacity is not None:
            result["capacity"] = await self.repository.capacity_usage(at, self.capacity)
        result["warnings"] = await self.warnings(at)
        return result

    async def warnings(self, at: str | None = None) -> dict[str, Any]:
        """Per-principal pending limits and expiries that need attention soon."""
        warnings: dict[str, Any] = await self.repository.warnings(
            at or iso_now(), self.capacity, self.expiry_warning_days
        )
        return warnings

    async def bank_stats(self, bank_ids: tuple[str, ...]) -> dict[str, Any]:
        return {"banks": await self.repository.bank_stats(iso_now(), bank_ids)}

    async def cleanup(self, body: dict[str, Any], actor: AdminActor) -> dict[str, Any]:
        scope = body.get("scope", PENDING)
        if not isinstance(scope, str) or scope not in {PENDING, "all"}:
            raise HttpError(400, "invalid_request", "scope must be pending or all")
        reasons = body.get("reasons")
        older_than = body.get("older_than")
        if body.get("dry_run") is not False:
            breakdown = await preview_breakdown(self.repository, scope, reasons, older_than)
            return {"dry_run": True, **breakdown}
        # The count check runs in cleanup. This call rejects an invalid filter first.
        await preview_cleanup(self.repository, scope, reasons, older_than)
        expected = body.get("expected_count")
        if not isinstance(expected, int) or isinstance(expected, bool) or expected < 0:
            raise HttpError(
                400, "expected_count_required", "expected_count from a dry run is required"
            )
        result = await cleanup(
            self.repository, scope, reasons, older_than, expected, iso_now(), actor=actor.label
        )
        log_admin_action("cleanup", actor)
        return {"dry_run": False, **result}

    async def _require_reviewable(self, quarantine_id: str) -> dict[str, Any]:
        item = await self._require_item(quarantine_id)
        if item["status"] not in REVIEWABLE_STATUSES | {
            REVIEW_SIDE_EFFECT_STARTED,
            REVIEW_SIDE_EFFECT_COMPLETED,
        }:
            raise not_pending_review()
        if item["status"] in REVIEWABLE_STATUSES:
            self._assert_not_expired(item)
        return item

    async def _require_claim_candidate(self, quarantine_id: str) -> dict[str, Any]:
        item = await self._require_item(quarantine_id)
        if item["status"] not in {
            PENDING,
            POSTPONED,
            REVIEW_IN_PROGRESS,
            REVIEW_SIDE_EFFECT_COMPLETED,
        }:
            raise not_pending_review()
        if item["status"] in REVIEWABLE_STATUSES:
            self._assert_not_expired(item)
        return item

    async def _require_item(self, quarantine_id: str) -> dict[str, Any]:
        if not QUARANTINE_ID_RE.fullmatch(quarantine_id):
            raise HttpError(400, "invalid_quarantine_id", "invalid quarantine_id")
        item = await self.repository.get(quarantine_id)
        if item is None:
            raise HttpError(404, "quarantine_not_found", "quarantine item not found")
        return cast(dict[str, Any], item)

    @staticmethod
    def _assert_not_expired(item: dict[str, Any]) -> None:
        if is_expired(item, iso_now()):
            raise HttpError(409, "quarantine_expired", "quarantine item has expired")

    @staticmethod
    def _verify_exact(item: dict[str, Any], value: Any) -> dict[str, Any]:
        if item.get("encrypted") is None:
            raise HttpError(
                409, "quarantine_payload_unavailable", "quarantine payload is no longer available"
            )
        try:
            decrypted = parse_decrypted(value)
        except ValueError as exc:
            raise HttpError(400, "invalid_decrypted_quarantine", str(exc)) from exc
        actual = sha256_hex(canonical_decrypted(decrypted))
        if not hmac.compare_digest(actual, str(item["sha256"])):
            raise HttpError(
                409,
                "quarantine_hash_mismatch",
                "decrypted quarantine content differs from the original item",
            )
        for field in ("quarantine_id", "reason", "writer_id", "source"):
            if decrypted.get(field) != item.get(field):
                raise HttpError(
                    409,
                    "quarantine_metadata_mismatch",
                    "decrypted quarantine metadata differs from the stored item",
                )
        return decrypted


def _side_effect_definitely_failed(error: Exception) -> bool:
    if not isinstance(error, HindsightGatewayError):
        return True
    return (
        error.kind == "http"
        and error.upstream_status is not None
        and 400 <= error.upstream_status < 500
    )


def _optional_str(value: Any) -> str | None:
    return None if value is None else str(value)
