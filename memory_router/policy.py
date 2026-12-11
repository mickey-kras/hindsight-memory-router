from __future__ import annotations

import asyncio
import logging
from collections import Counter
from typing import Any, Literal, get_args, get_origin

from . import blocked_content_review as blocked_review
from . import finding_exceptions
from .audit_summary import denied_endpoint_group, normalized_method, normalized_route
from .blocked_exceptions import ordered_content_digest, scanner_policy_digest
from .canonical import sha256_hex
from .dedupe import document_fields, replacement_document_id, request_dedupe_key
from .errors import QUARANTINE_ERRORS, HttpError
from .hindsight import HindsightGateway, HindsightGatewayError, recall_score_certification
from .limits import HindsightLimits
from .logging import log_event
from .models import RecallResponse, WriterRegistry
from .observability import current_request_id
from .quarantine_findings import ScanLocation, audit_scan_findings
from .quarantine_store import QuarantineStore
from .repository import (
    REVIEW_IN_PROGRESS,
    REVIEW_SIDE_EFFECT_COMPLETED,
    REVIEW_SIDE_EFFECT_STARTED,
    REVIEWABLE_STATUSES,
    REVIEWED_ALLOWED,
    REVIEWED_BLOCKED,
    MemoryIdentity,
    MemoryReviewState,
    QuarantineRepository,
)
from .request_client import current_client
from .review_capture import audit_digest as _audit_digest
from .review_capture import contains_credentials, joined_response_text
from .review_capture import recalled_audit_digest as _recalled_audit_digest
from .review_capture import recalled_content_digest as recalled_content_digest
from .scan_executor import scan_facade_response, scan_recalled, scan_request
from .security import SafetyResult
from .security_provenance import ReviewedSpan
from .timestamps import iso_now

logger = logging.getLogger(__name__)
_RECALL_RESPONSE_MAP_FIELDS = tuple(
    name
    for name, field in RecallResponse.model_fields.items()
    if get_origin(field.annotation) is dict
    or any(get_origin(member) is dict for member in get_args(field.annotation))
)


def prepare_retain_body(
    body: dict[str, Any], writer_id: str, source: str, target_bank: str, decision: str = "allowed"
) -> dict[str, Any]:
    rewritten = dict(body)
    rewritten["items"] = []
    for item in body["items"]:
        copied = dict(item)
        metadata = dict(copied.get("metadata") or {})
        metadata.update(
            {
                "router_writer_id": writer_id,
                "router_source": source,
                "router_decision": decision,
                "router_target_bank": target_bank,
            }
        )
        copied["metadata"] = metadata
        rewritten["items"].append(copied)
    return rewritten


def _drop_replaced_groups(
    reviewed_supplemental: list[ReviewedSpan], positions: list[tuple[str, str]]
) -> None:
    """Drop each approved group that a later bank replaces at one of these positions."""
    replaced = {span.group for span in reviewed_supplemental if (span.field, span.key) in positions}
    reviewed_supplemental[:] = [
        span for span in reviewed_supplemental if span.group not in replaced
    ]


class RouterPolicy:
    def __init__(
        self,
        registry: WriterRegistry,
        hindsight: HindsightGateway,
        limits: HindsightLimits,
        quarantine_store: QuarantineStore,
        repository: QuarantineRepository,
    ) -> None:
        self.registry = registry
        self.hindsight = hindsight
        self.limits = limits
        self.store = quarantine_store
        self.repository = repository

    async def retain(self, writer_id: str, body: dict[str, Any], source: str | None = None) -> Any:
        writer = self.registry.writers.get(writer_id)
        if writer is None:
            return await self._quarantine_retain(
                writer_id, source if source is not None else "openclaw", "unknown_writer", body
            )
        resolved = source if source is not None else str(writer.source)
        return await self._retain_to_bank(writer_id, writer.write_bank, body, resolved)

    async def retain_bank(
        self, principal_id: str, bank: str, body: dict[str, Any], source: str
    ) -> Any:
        return await self._retain_to_bank(principal_id, bank, body, source, "principal")

    async def _retain_to_bank(
        self,
        identity: str,
        target_bank: str,
        body: dict[str, Any],
        source: str,
        identity_mode: Literal["legacy", "principal"] = "legacy",
    ) -> Any:
        await self.limits.consume_retain(identity)
        scan = await finding_exceptions.scan_retain(self.repository, body, identity, target_bank)
        if not scan.safe:
            reason = "scan_incomplete" if scan.incomplete else "suspicious_content"
            return await self._quarantine_retain(
                identity, source, reason, body, target_bank, scan, identity_mode
            )
        rewritten = prepare_retain_body(body, identity, source, target_bank)
        at = iso_now()  # a hold admitted during the write is not in it
        value = await self.hindsight.retain(target_bank, rewritten)
        if isinstance(value, dict) and value.get("success") is True and value.get("async") is False:
            await self.repository.supersede_stored(identity, target_bank, identity_mode, body, at)
        # After the write: never queue a replay or advise a retry when the ack cannot return.
        try:
            response_scan = await scan_facade_response(
                value,
                writer_id=identity,
                include_numbers=True,
                native_retain=True,
                profile="retain",
            )
        except HttpError as exc:
            raise HindsightGatewayError(
                "response-scan-unavailable", operation="retain", method="POST"
            ) from exc
        if not response_scan.safe:
            limits = {"facade_field_limit", "facade_time_limit"}
            kind: Literal["response-scan-unavailable", "unsafe-response"] = (
                "response-scan-unavailable"
                if response_scan.findings
                and all(finding.matched in limits for finding in response_scan.findings)
                else "unsafe-response"
            )
            # The rule name only: a finding's matched text can hold content.
            detector = next(
                (f.detector for f in response_scan.findings if f.detector),
                next((f.reason for f in response_scan.findings), None),
            )
            raise HindsightGatewayError(kind, operation="retain", method="POST", detector=detector)
        return value

    async def recall(
        self, writer_id: str, body: dict[str, Any], source: str | None = None
    ) -> dict[str, Any]:
        writer = self.registry.writers.get(writer_id)
        if writer is None:
            await self._quarantine_recall_or_degrade(
                writer_id, source if source is not None else "openclaw", "unknown_writer", body
            )
            return {"results": []}
        resolved = source if source is not None else str(writer.source)
        return await self._recall_from_read_banks(
            writer_id, list(writer.read_banks), body, resolved
        )

    async def recall_bank(
        self, principal_id: str, bank: str, body: dict[str, Any], source: str
    ) -> dict[str, Any]:
        return await self._recall_from_read_banks(principal_id, [bank], body, source)

    async def _recall_from_read_banks(
        self, writer_id: str, read_banks: list[str], body: dict[str, Any], source: str
    ) -> dict[str, Any]:
        await self.limits.consume_recall(writer_id)
        scan = await scan_request(body, operation="recall", writer_id=writer_id)
        if not scan.safe:
            await self._quarantine_recall_or_degrade(
                writer_id, source, "suspicious_query", body, read_banks, scan
            )
            return {"results": []}
        responses, failed_banks = await self._recall_from_banks(writer_id, read_banks, body)
        context = {
            "bank_ids": read_banks,
            "request_sha256": _audit_digest(body),
            "source_responses": [
                {"bank_id": bank, "response_sha256": _audit_digest(response)}
                for bank, response in responses
            ],
            "credential_bearing": any(
                contains_credentials(response, getattr(self.hindsight, "api_key", None))
                for _, response in responses
            ),
        }
        reviewed_positions: set[int] = set()
        combined: dict[str, Any] = {
            "results": await self._allowed_recall_results(
                writer_id, source, responses, reviewed_positions=reviewed_positions
            )
        }
        reviewed_supplemental: list[ReviewedSpan] = []
        for field in _RECALL_RESPONSE_MAP_FIELDS:
            present, value = await self._merged_recall_field(
                writer_id,
                source,
                responses,
                field,
                context=context,
                reviewed_supplemental=reviewed_supplemental,
            )
            if present:
                combined[field] = value
        if failed_banks:
            combined["partial"] = True
            combined["failed_banks"] = failed_banks
        contributing_results = {id(result) for result in combined["results"]}
        if not await self._allow_recall_aggregate(
            writer_id,
            source,
            combined,
            frozenset(reviewed_positions),
            reviewed_supplemental=reviewed_supplemental,
            bank_id=read_banks[0] if len(read_banks) == 1 else None,
            context={
                **context,
                "contributors": [
                    {
                        "bank_id": bank,
                        "memory_id": result.get("id"),
                        "content_sha256": _audit_digest(result),
                    }
                    for bank, response in responses
                    for result in response.get("results", [])
                    if id(result) in contributing_results
                ],
            },
        ):
            # Distinguish a blocked response from a bank with no matching memories.
            return {
                "results": [],
                "blocked": True,
                **({"partial": True, "failed_banks": failed_banks} if failed_banks else {}),
            }
        return combined

    async def _allow_recall_aggregate(
        self,
        writer_id: str,
        source: str,
        response: dict[str, Any],
        reviewed_positions: frozenset[int],
        *,
        bank_id: str | None = None,
        context: dict[str, Any] | None = None,
        reviewed_supplemental: list[ReviewedSpan] | None = None,
    ) -> bool:
        score_certification = dict(
            Counter(recall_score_certification(result) for result in response.get("results", []))
        )
        scan = await scan_recalled(
            response,
            writer_id=writer_id,
            reviewed_result_positions=reviewed_positions,
            reviewed_supplemental=reviewed_supplemental,
        )
        if scan.safe:
            return True
        digest = _audit_digest(response)
        payload = {
            "response": response,
            "joined_text": joined_response_text(response),
            "context": context or {},
            "content_sha256": digest,
            "score_certification": score_certification,
        }
        if await self.blocked_content_allowed(
            writer_id, source, "recalled_suspicious_aggregate", bank_id, payload, scan
        ):
            return True
        blocked_review.log_blocked_aggregate(writer_id, scan)
        scope = (writer_id, source, "recalled_suspicious_aggregate", bank_id)
        if await blocked_review.capture_blocked_content(
            self,
            scope,
            payload,
            scan,
            scanner_policy_digest,
            location=ScanLocation("recalled_response", "/response", response),
        ):
            return False
        # The router cannot store the content, so an event is the record of the block.
        try:
            await self.quarantine_security_event(
                {
                    "writerId": writer_id,
                    "source": source,
                    "kind": "security_event",
                    "reason": "recalled_suspicious_aggregate",
                    "bankId": bank_id,
                    "dedupeKey": f"recalled-aggregate:{writer_id}:{digest}",
                    "payload": {
                        "action": "recalled_aggregate_blocked",
                        "content_sha256": digest,
                        "score_certification": score_certification,
                        "findings": [
                            {
                                "reason": finding.reason,
                                **({"detector": finding.detector} if finding.detector else {}),
                            }
                            for finding in scan.findings
                        ],
                    },
                    "scanFindings": audit_scan_findings(scan),
                }
            )
        except Exception as exc:
            self._log_degradation(
                "recall_aggregate_audit_unavailable",
                {"writer_id": writer_id, "security_category": "recalled_suspicious_aggregate"},
                exc,
            )
        return False

    async def _allowed_recall_results(
        self,
        writer_id: str,
        source: str,
        responses: list[tuple[str, dict[str, Any]]],
        *,
        reviewed_positions: set[int] | None = None,
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        identities = [
            (bank_id, str(result["id"]))
            for bank_id, response in responses
            for result in response.get("results", [])
            if isinstance(result, dict) and "id" in result
        ]
        # External review decisions follow this request's pre-scan snapshot.
        states = await self.repository.find_memory_review_states(identities) if identities else {}
        dirty: set[MemoryIdentity] = set()
        for bank_id, response in responses:
            for result in response.get("results", []):
                identity = (bank_id, str(result["id"]))
                await self._refresh_dirty_review_state(identity, states, dirty)
                if await self._allow_recalled_or_degrade(
                    writer_id, source, bank_id, result, review_states=states, invalidated=dirty
                ):
                    state = states.get(identity)
                    if (
                        reviewed_positions is not None
                        and state
                        and state.status == REVIEWED_ALLOWED
                        and state.source_content_sha256 == recalled_content_digest(result)
                    ):
                        reviewed_positions.add(len(results))
                    results.append(result)
        return results

    async def _refresh_dirty_review_state(
        self,
        identity: MemoryIdentity,
        states: dict[MemoryIdentity, MemoryReviewState],
        dirty: set[MemoryIdentity],
    ) -> None:
        # A previous result may have reopened or quarantined this identity.
        # Refresh after mutation attempts, including failed or uncertain commits,
        # rather than allowing them from stale approved/absent metadata.
        if identity not in dirty:
            return
        refreshed = await self.repository.find_memory_review_states([identity])
        states.pop(identity, None)
        states.update(refreshed)
        dirty.remove(identity)

    async def _merged_recall_field(
        self,
        writer_id: str,
        source: str,
        responses: list[tuple[str, dict[str, Any]]],
        field: str,
        *,
        context: dict[str, Any],
        reviewed_supplemental: list[ReviewedSpan] | None = None,
    ) -> tuple[bool, dict[str, Any] | None]:
        merged: dict[str, Any] = {}
        present = False
        map_present = False
        for position, (bank_id, response) in enumerate(responses):
            if field not in response:
                continue
            present = True
            value = response[field]
            if not isinstance(value, dict):
                continue
            map_present = True
            await self._merge_recall_map(
                writer_id,
                source,
                bank_id,
                field,
                value,
                merged,
                reviewed_supplemental=reviewed_supplemental,
                context={
                    **context,
                    "response_sha256": context["source_responses"][position]["response_sha256"],
                },
            )
        if field == "trace" and reviewed_supplemental is not None:
            groups: dict[str, list[str]] = {}
            for span in reviewed_supplemental:
                if span.field == field:
                    groups.setdefault(span.group, []).append(span.key)
            keys = list(merged)
            positions = {key: index for index, key in enumerate(keys)}
            intact = {
                group
                for group, group_keys in groups.items()
                if (start := positions.get(group_keys[0])) is not None
                and keys[start : start + len(group_keys)] == group_keys
            }
            reviewed_supplemental[:] = [
                span
                for span in reviewed_supplemental
                if span.field != field or span.group in intact
            ]
        return present, merged if map_present else None

    async def _merge_recall_map(
        self,
        writer_id: str,
        source: str,
        bank_id: str,
        field: str,
        value: dict[str, Any],
        merged: dict[str, Any],
        *,
        context: dict[str, Any] | None = None,
        reviewed_supplemental: list[ReviewedSpan] | None = None,
    ) -> None:
        if field == "trace":
            if await self._allow_recall_supplemental_or_degrade(
                writer_id,
                source,
                bank_id,
                field,
                None,
                value,
                context=context,
                reviewed_supplemental=reviewed_supplemental,
            ):
                merged.update(value)
            return
        for key, entry in value.items():
            if await self._allow_recall_supplemental_or_degrade(
                writer_id,
                source,
                bank_id,
                field,
                str(key),
                entry,
                context=context,
                reviewed_supplemental=reviewed_supplemental,
            ):
                merged[key] = entry

    async def deny_endpoint(
        self,
        method: str,
        path: str,
        writer_id: str | None = None,
        bank_id: str | None = None,
    ) -> dict[str, str]:
        dedupe = denied_endpoint_group(method, path, current_client() if writer_id else None)
        await self.quarantine_security_event(
            {
                "writerId": writer_id,
                "source": "http",
                "kind": "security_event",
                "reason": "denied_endpoint",
                "bankId": bank_id,
                "dedupeKey": dedupe,
                "payload": {
                    "action": "denied_endpoint",
                    "method": normalized_method(method),
                    "path": normalized_route(path),
                },
            }
        )
        return {"error": "endpoint denied by memory-router policy"}

    async def _recall_from_banks(
        self, writer_id: str, banks: list[str], body: dict[str, Any]
    ) -> tuple[list[tuple[str, dict[str, Any]]], int]:
        outcomes = await asyncio.gather(
            *(self.hindsight.recall(bank, body) for bank in banks), return_exceptions=True
        )
        responses: list[tuple[str, dict[str, Any]]] = []
        failed_banks = 0
        for bank, outcome in zip(banks, outcomes, strict=False):
            if isinstance(outcome, BaseException):
                if not isinstance(outcome, HindsightGatewayError):
                    raise outcome
                failed_banks += 1
                self._log_degradation(
                    "bank_unavailable",
                    {"writer_id": writer_id, "bank_id": bank, **outcome.details()},
                )
                continue
            responses.append((bank, outcome))
        return responses, failed_banks

    async def _allow_recall_supplemental_or_degrade(
        self,
        writer_id: str,
        source: str,
        bank_id: str,
        field: str,
        key: str | None,
        value: Any,
        *,
        context: dict[str, Any] | None = None,
        reviewed_supplemental: list[ReviewedSpan] | None = None,
    ) -> bool:
        evidence = {field: value} if key is None else {field: {key: value}}
        positions = (
            [(field, str(entry_key)) for entry_key in value] if key is None else [(field, key)]
        )
        scan = await scan_recalled(evidence, writer_id=writer_id, structure="supplemental")
        if scan.safe:
            if reviewed_supplemental is not None:
                _drop_replaced_groups(reviewed_supplemental, positions)
            return True
        digest = _audit_digest(evidence)
        payload = {
            "entry": value,
            "field": field,
            "entry_key": key,
            "bank_id": bank_id,
            "context": context or {},
            "content_sha256": digest,
        }
        key_suffix = "" if key is None else f".{key}"
        scope = (writer_id, source, "recalled_suspicious_supplemental", bank_id)
        if await self.blocked_content_allowed(
            writer_id, source, "recalled_suspicious_supplemental", bank_id, payload, scan
        ):
            if reviewed_supplemental is not None:
                _drop_replaced_groups(reviewed_supplemental, positions)
                group = ordered_content_digest(payload)
                reviewed_supplemental.extend(
                    ReviewedSpan(entry_field, entry_key, group)
                    for entry_field, entry_key in positions
                )
            return True
        if await blocked_review.capture_blocked_content(
            self,
            scope,
            payload,
            scan,
            scanner_policy_digest,
            location=ScanLocation(f"recalled_memory.{field}{key_suffix}", "/entry", value),
        ):
            return False
        try:
            await self.quarantine_security_event(
                {
                    "writerId": writer_id,
                    "source": source,
                    "kind": "security_event",
                    "reason": "recalled_suspicious_supplemental",
                    "bankId": bank_id,
                    "dedupeKey": f"recalled-supplemental:{bank_id}:{field}:{key or '-'}:{digest}",
                    "payload": {
                        "action": "recalled_supplemental_blocked",
                        "bank_id": bank_id,
                        "field": field,
                        "entry_key_sha256": sha256_hex(key) if key is not None else None,
                        "content_sha256": digest,
                        "findings": [finding.public() for finding in scan.findings],
                    },
                    "scanFindings": audit_scan_findings(scan),
                }
            )
        except Exception as exc:
            self._log_degradation(
                "recall_supplemental_audit_unavailable",
                {
                    "writer_id": writer_id,
                    "bank_id": bank_id,
                    "field": field,
                    "security_category": "recalled_suspicious_supplemental",
                },
                exc,
            )
        return False

    async def _quarantine_placeholder_or_degrade(
        self, writer_id: str, source: str, bank_id: str, result: dict[str, Any]
    ) -> None:
        try:
            await self._quarantine_oversized_recalled(writer_id, source, bank_id, result)
        except HttpError as placeholder_exc:
            if not self._quarantine_unavailable(placeholder_exc):
                raise
            self._log_degradation(
                "quarantine_placeholder_unavailable",
                {
                    "writer_id": writer_id,
                    "bank_id": bank_id,
                    "memory_id": result.get("id"),
                    "status": placeholder_exc.status,
                    "code": placeholder_exc.code,
                },
            )

    async def _allow_recalled_or_degrade(
        self,
        writer_id: str,
        source: str,
        bank_id: str,
        result: dict[str, Any],
        *,
        review_states: dict[MemoryIdentity, MemoryReviewState] | None = None,
        invalidated: set[MemoryIdentity] | None = None,
    ) -> bool:
        try:
            return await self._allow_recalled(
                writer_id,
                source,
                bank_id,
                result,
                review_states=review_states,
                invalidated=invalidated,
            )
        except ValueError:
            await self._quarantine_placeholder_or_degrade(writer_id, source, bank_id, result)
            return False
        except HttpError as exc:
            if exc.status == 413 and exc.code == "quarantine_item_too_large":
                await self._quarantine_placeholder_or_degrade(writer_id, source, bank_id, result)
                return False
            if not self._quarantine_unavailable(exc):
                raise
            self._log_degradation(
                "quarantine_write_unavailable",
                {
                    "writer_id": writer_id,
                    "bank_id": bank_id,
                    "memory_id": result.get("id"),
                    "status": exc.status,
                    "code": exc.code,
                },
            )
            return False

    async def _allow_recalled(
        self,
        writer_id: str,
        source: str,
        bank_id: str,
        result: dict[str, Any],
        *,
        review_states: dict[MemoryIdentity, MemoryReviewState] | None = None,
        invalidated: set[MemoryIdentity] | None = None,
    ) -> bool:
        if review_states is None:
            row = await self.repository.find_memory_state(bank_id, str(result["id"]))
            state = (
                MemoryReviewState(row["status"], row.get("source_content_sha256")) if row else None
            )
        else:
            state = review_states.get((bank_id, str(result["id"])))
        digest = recalled_content_digest(result)
        if state and state.status in {
            REVIEWED_BLOCKED,
            REVIEW_IN_PROGRESS,
            REVIEW_SIDE_EFFECT_STARTED,
            REVIEW_SIDE_EFFECT_COMPLETED,
        }:
            return False
        if state and state.status == REVIEWED_ALLOWED:
            return await self._allow_reviewed_recalled(
                writer_id, source, bank_id, result, digest, state, invalidated=invalidated
            )
        scan = await scan_recalled(result, writer_id=writer_id, structure="result")
        if state and state.status in REVIEWABLE_STATUSES:
            if state.source_content_sha256 == digest:
                return False
            await self._quarantine_recalled(
                writer_id, source, bank_id, result, digest, scan, invalidated=invalidated
            )
            return False
        if scan.safe:
            return True
        await self._quarantine_recalled(
            writer_id, source, bank_id, result, digest, scan, invalidated=invalidated
        )
        return False

    async def _allow_reviewed_recalled(
        self,
        writer_id: str,
        source: str,
        bank_id: str,
        result: dict[str, Any],
        digest: str,
        state: MemoryReviewState,
        *,
        invalidated: set[MemoryIdentity] | None = None,
    ) -> bool:
        if state.source_content_sha256 == digest:
            scan = await scan_recalled(
                result, writer_id=writer_id, reviewed_stable=True, structure="result"
            )
            if scan.safe:
                return True
            await self._quarantine_recalled(
                writer_id, source, bank_id, result, digest, scan, invalidated=invalidated
            )
            return False
        scan = await scan_recalled(result, writer_id=writer_id, structure="result")
        await self._quarantine_recalled(
            writer_id, source, bank_id, result, digest, scan, invalidated=invalidated
        )
        return False

    async def _quarantine_recalled(
        self,
        writer_id: str,
        source: str,
        bank_id: str,
        result: dict[str, Any],
        digest: str,
        scan: SafetyResult,
        *,
        invalidated: set[MemoryIdentity] | None = None,
    ) -> None:
        if invalidated is not None:
            invalidated.add((bank_id, str(result["id"])))
        payload: dict[str, Any] = {
            "action": "recalled_memory",
            "bank_id": bank_id,
            "result": result,
        }
        payload = self._with_transformations(payload, scan)
        await self.quarantine_security_event(
            {
                "writerId": writer_id,
                "source": source,
                "kind": "recalled_memory",
                "reason": "recalled_suspicious_memory",
                "bankId": bank_id,
                "sourceBank": bank_id,
                "sourceMemoryId": result["id"],
                "sourceContentSha256": digest,
                "payload": payload,
                "scanFindings": ScanLocation("recalled_memory", "/result", result).findings(scan),
            }
        )

    async def _quarantine_oversized_recalled(
        self, writer_id: str, source: str, bank_id: str, result: dict[str, Any]
    ) -> None:
        digest = _recalled_audit_digest(result)
        scan = await scan_recalled(result, writer_id=writer_id, structure="result")
        memory_id = str(result.get("id", "unknown"))
        await self.quarantine_security_event(
            {
                "writerId": writer_id,
                "source": source,
                "kind": "security_event",
                "reason": "recalled_suspicious_memory",
                "bankId": bank_id,
                "dedupeKey": f"oversized-recalled:{bank_id}:{memory_id}:{digest}",
                "payload": {
                    "action": "recalled_memory_too_large",
                    "bank_id": bank_id,
                    "memory_id": memory_id,
                    "content_sha256": digest,
                    "findings": [finding.public() for finding in scan.findings],
                },
                "scanFindings": audit_scan_findings(scan),
            }
        )

    async def _quarantine_oversized_recall_request(
        self,
        writer_id: str,
        source: str,
        reason: str,
        body: dict[str, Any],
        scan: SafetyResult | None,
        bank_id: str | None = None,
    ) -> None:
        digest = _audit_digest(body)
        findings = [] if scan is None else [finding.public() for finding in scan.findings]
        await self.quarantine_security_event(
            {
                "writerId": writer_id,
                "source": source,
                "kind": "security_event",
                "reason": reason,
                "bankId": bank_id,
                "dedupeKey": f"oversized-recall:{writer_id}:{reason}:{digest}",
                "payload": {
                    "action": "recall_request_too_large",
                    "writer_id": writer_id,
                    "content_sha256": digest,
                    "findings": findings,
                },
                "scanFindings": audit_scan_findings(scan),
            }
        )

    async def _quarantine_retain(
        self,
        writer_id: str,
        source: str,
        reason: str,
        body: dict[str, Any],
        target_bank: str | None = None,
        scan: SafetyResult | None = None,
        identity_mode: Literal["legacy", "principal"] = "legacy",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action": "retain",
            "writer_id": writer_id,
            "body": body,
            "identity_mode": identity_mode,
            "target_bank": target_bank,
        }
        exact_key = request_dedupe_key("retain_request", writer_id, target_bank, payload)
        document_id = replacement_document_id(body["items"]) if target_bank is not None else None
        identity: dict[str, str] = {"dedupeKey": exact_key}
        if document_id is not None:
            identity = {
                "dedupeKey": request_dedupe_key(
                    "retain_document",
                    writer_id,
                    target_bank,
                    {"document_id": document_id, "identity_mode": identity_mode},
                ),
                "legacyDedupeKey": exact_key,
            }
        payload = self._with_transformations(payload, scan)
        result = await self.quarantine_security_event(
            {
                "writerId": writer_id,
                "source": source,
                "kind": "retain_request",
                "reason": reason,
                "bankId": target_bank,
                **identity,
                **document_fields(writer_id, target_bank, identity_mode, body["items"]),
                "payload": payload,
                "scanFindings": ScanLocation("retain", "/body", body).findings(scan),
            }
        )
        response: dict[str, Any] = {
            "queued": True,
            "reason": reason,
            "quarantine_id": result["quarantine_id"],
        }
        if scan is not None:
            response["findings"] = [finding.public() for finding in scan.findings]
        return response

    async def _quarantine_recall_or_degrade(
        self,
        writer_id: str,
        source: str,
        reason: str,
        body: dict[str, Any],
        target_banks: list[str] | None = None,
        scan: SafetyResult | None = None,
    ) -> None:
        try:
            payload: dict[str, Any] = {"action": "recall", "writer_id": writer_id, "body": body}
            payload = self._with_transformations(payload, scan)
            target = ",".join(sorted(target_banks)) if target_banks else None
            await self.quarantine_security_event(
                {
                    "writerId": writer_id,
                    "source": source,
                    "kind": "recall_request",
                    "reason": reason,
                    "bankId": target_banks[0] if target_banks and len(target_banks) == 1 else None,
                    "dedupeKey": request_dedupe_key(
                        "recall_request",
                        writer_id,
                        target,
                        {"action": "recall", "writer_id": writer_id, "body": body},
                    ),
                    "payload": payload,
                    "scanFindings": ScanLocation("recall", "/body", body).findings(scan),
                }
            )
        except HttpError as exc:
            if exc.status == 413 and exc.code == "quarantine_item_too_large":
                await self._quarantine_oversized_recall_or_degrade(
                    writer_id, source, reason, body, target_banks, scan
                )
                return
            if not self._quarantine_unavailable(exc):
                raise
            self._log_degradation(
                "quarantine_write_unavailable",
                {"writer_id": writer_id, "reason": reason, "status": exc.status, "code": exc.code},
            )

    async def _quarantine_oversized_recall_or_degrade(
        self,
        writer_id: str,
        source: str,
        reason: str,
        body: dict[str, Any],
        target_banks: list[str] | None,
        scan: SafetyResult | None,
    ) -> None:
        target_bank = target_banks[0] if target_banks and len(target_banks) == 1 else None
        try:
            await self._quarantine_oversized_recall_request(
                writer_id, source, reason, body, scan, target_bank
            )
        except HttpError as exc:
            if not self._quarantine_unavailable(exc):
                raise
            self._log_degradation(
                "quarantine_placeholder_unavailable",
                {
                    "writer_id": writer_id,
                    "reason": reason,
                    "status": exc.status,
                    "code": exc.code,
                },
            )

    def blocked_content_key(
        self,
        writer_id: str,
        source: str,
        reason: str,
        bank_id: str | None,
        payload: dict[str, Any],
        scan: SafetyResult,
    ) -> str | None:
        return blocked_review.blocked_content_key(
            self, (writer_id, source, reason, bank_id), payload, scan, scanner_policy_digest
        )

    async def blocked_content_allowed(
        self,
        writer_id: str,
        source: str,
        reason: str,
        bank_id: str | None,
        payload: dict[str, Any],
        scan: SafetyResult,
    ) -> bool:
        try:
            key = self.blocked_content_key(writer_id, source, reason, bank_id, payload, scan)
            if key is None:
                return False
            async with self.repository.db.transaction() as tx:
                row = await tx.fetchone(
                    "SELECT quarantine_id FROM quarantine_items WHERE kind='blocked_content' AND status='reviewed_allowed' AND source_content_sha256=? AND (expires_at IS NULL OR expires_at>?) LIMIT 1",
                    (key, iso_now()),
                )
            return row is not None
        except Exception as exc:
            self._log_degradation(
                "blocked_content_capture_unavailable",
                {"writer_id": writer_id, "security_category": reason},
                exc,
            )
            return False

    async def capture_blocked_content(
        self,
        writer_id: str,
        source: str,
        reason: str,
        bank_id: str | None,
        payload: dict[str, Any],
        scan: SafetyResult | None = None,
        location: ScanLocation | None = None,
    ) -> bool:
        scope = (writer_id, source, reason, bank_id)
        return await blocked_review.capture_blocked_content(
            self, scope, payload, scan, scanner_policy_digest, location=location
        )

    async def quarantine_security_event(self, values: dict[str, Any]) -> dict[str, str]:
        return await self.store.put({"timestamp": iso_now(), **values})

    @staticmethod
    def _with_transformations(payload: dict[str, Any], scan: SafetyResult | None) -> dict[str, Any]:
        if scan is None or not scan.transformations:
            return payload
        return {**payload, "safety": {"transformations": sorted(scan.transformations)}}

    @staticmethod
    def _quarantine_unavailable(error: HttpError) -> bool:
        expected_status, _ = QUARANTINE_ERRORS.get(error.code, (None, None))
        return error.status in {507, 429} or error.status == expected_status

    @staticmethod
    def _log_degradation(
        event: str, details: dict[str, Any], error: Exception | None = None
    ) -> None:
        if isinstance(error, HttpError):
            details = {**details, "status": error.status, "code": error.code}
        raw_error_kind = (
            details.get("error_kind") or details.get("code") or details.get("error_type")
        )
        if raw_error_kind is None and error is not None:
            raw_error_kind = "unexpected"
        fallback_kind = "capacity" if details.get("status") == 507 else raw_error_kind
        _, error_kind = QUARANTINE_ERRORS.get(str(raw_error_kind), (None, fallback_kind))
        log_event(
            logger,
            "error"
            if event
            in {"recall_supplemental_audit_unavailable", "recall_aggregate_audit_unavailable"}
            else "warning",
            event,
            request_id=current_request_id(),
            operation="recall",
            upstream_method="POST",
            error_kind=error_kind,
            upstream_status=details.get("upstream_status"),
            http_status=details.get("status") if isinstance(details.get("status"), int) else None,
            error_fingerprint=type(error).__name__ if error is not None else None,
            error=error,
            outcome="degraded",
            route_class="memory",
            writer_id=(
                "unknown-writer"
                if details.get("reason") == "unknown_writer"
                else details.get("writer_id")
            ),
            reason=details.get("security_category"),
        )
