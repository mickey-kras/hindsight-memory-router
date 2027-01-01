from __future__ import annotations

import json
import logging
import math
from typing import Any
from urllib.parse import quote, urlencode

from . import finding_exceptions
from .canonical import canonical_json, sha256_hex
from .errors import HttpError
from .facade_routes import GRAPH_EDGE_BOUNDS, MAX_FACADE_RESPONSE_BYTES, FacadeRoute
from .hindsight import HindsightGatewayError
from .logging import log_event
from .logging_contract import DETECTORS, LimitCheck
from .observability import current_request_id
from .openclaw_contracts import validate_facade_response, validate_openclaw_response
from .quarantine_findings import ScanLocation, audit_scan_findings
from .review_capture import context_digest
from .scan_executor import scan_facade_response, scan_request, scan_unavailable
from .security import MAX_FACADE_SCAN_FIELDS, SafetyResult
from .security_exceptions import ScanException
from .timestamps import iso_now

logger = logging.getLogger(__name__)


def _response_context(
    resource: str,
    route: FacadeRoute | None,
    request_context: dict[str, Any] | None,
    bank_id: str | None,
    bank_ids: list[str] | None,
) -> dict[str, Any]:
    """The context that a reviewer reads with a blocked provider response."""
    context: dict[str, Any] = {"resource": resource}
    if route is not None:
        context.update(_operation_context(route))
    elif request_context is not None:
        context.update(
            {key: request_context[key] for key in ("method", "operation") if key in request_context}
        )
    response_bank_ids = [bank_id] if bank_id else []
    context.update(
        {
            "bank_ids": bank_ids if bank_ids is not None else response_bank_ids,
            "request_sha256": context_digest(request_context or {}),
        }
    )
    return context


class OpenClawFacade:
    def __init__(self, policy: Any) -> None:
        self.policy = policy

    async def forward(
        self,
        *,
        route: FacadeRoute,
        writer_id: str,
        params: dict[str, str],
        body: dict[str, Any] | None = None,
        query: list[tuple[str, str]] | None = None,
        bank_override: str | None = None,
        source: str = "openclaw",
    ) -> Any:
        target_bank = await self._target_bank(route, writer_id, bank_override, source)

        forwarded_query = [
            (key, value) for key, value in (query or []) if key in route.query_params
        ]
        max_limit = _query_limit(route, forwarded_query)
        if max_limit is not None:
            forwarded_query = _clamp_limit(forwarded_query, max_limit, route.upstream_limit)
        _validate_required_query(route, forwarded_query)
        if route.template == "pages/search":
            _validate_page_scores(forwarded_query)
        request_evidence = _request_evidence(route, writer_id, params, body, forwarded_query)

        self._validate_request_bounds(route, body)

        if route.read:
            await self.policy.limits.consume_recall(writer_id)
        else:
            await self.policy.limits.consume_retain(writer_id)

        # Route metadata and free-text query values are not persisted payload. Query
        # values decode valid Base64 but do not fail closed on ordinary URL syntax.
        await self._validate_safe_request(
            route, writer_id, source, request_evidence, forwarded_query, target_bank
        )
        path = _facade_path(route, target_bank, params, forwarded_query)

        try:
            value = await self.policy.hindsight.openclaw_request(
                f"openclaw_{route.operation}",
                route.method,
                path,
                body,
                expected_status=route.success_status,
                allow_empty_response=route.allow_empty_response,
                response_limit=route.upstream_limit_bytes,
            )
        except HindsightGatewayError as exc:
            if route.read and exc.kind == "response-too-large":
                raise _read_too_large(route, exc) from exc
            raise
        max_edges = GRAPH_EDGE_BOUNDS.get(route.response_profile)
        if max_edges is not None:
            value = bound_graph_edges(value, max_edges)
            _assert_bounded_graph_size(route, value)
        if value is not None:
            await self._scan_upstream_response(
                route, writer_id, source, value, target_bank, request_evidence
            )
        try:
            if route.strict_contract:
                validate_openclaw_response(
                    route.method, route.resource, params.get("mental_model_id"), value
                )
            else:
                validate_facade_response(
                    value, route.response, allow_empty=route.allow_empty_response
                )
        except ValueError as exc:
            raise HindsightGatewayError(
                "invalid-response", operation=f"openclaw_{route.operation}", method=route.method
            ) from exc
        return value

    async def _scan_upstream_response(
        self,
        route: FacadeRoute,
        writer_id: str,
        source: str,
        value: Any,
        target_bank: str,
        request_evidence: dict[str, Any],
    ) -> None:
        try:
            await self.validate_safe_response(
                route.resource,
                writer_id,
                source,
                value,
                target_bank,
                route=route,
                request_context=request_evidence,
            )
        except HttpError as exc:
            if route.read or exc.code != "facade_scan_unavailable":
                raise
            raise HindsightGatewayError(
                "response-scan-unavailable",
                operation=f"openclaw_{route.operation}",
                method=route.method,
                write_uncertain=True,
            ) from exc

    async def _validate_safe_request(
        self,
        route: FacadeRoute,
        writer_id: str,
        source: str,
        evidence: dict[str, Any],
        query: list[tuple[str, str]],
        bank_id: str | None = None,
    ) -> None:
        scan_input = {
            key: value for key, value in evidence.items() if key not in {"resource", "query"}
        }
        scan = await scan_request(
            scan_input,
            operation="recall" if route.request_scan == "recall" else "retain",
            writer_id=writer_id,
            query=query,
        )
        if scan.safe:
            return
        payload = {"request": evidence, "context": _operation_context(route)}
        if await self.policy.blocked_content_allowed(
            writer_id, source, "suspicious_request", bank_id, payload, scan
        ):
            return
        # The blocked-content item holds the findings. An event is the record only
        # when the router cannot store the content.
        if not await self.policy.capture_blocked_content(
            writer_id,
            source,
            "suspicious_request",
            bank_id,
            payload,
            scan,
            location=ScanLocation(
                "recall" if route.request_scan == "recall" else "retain", "/request", evidence
            ),
        ):
            await self._audit(writer_id, "suspicious_request", evidence, scan, source, bank_id)
        raise HttpError(422, "suspicious_content", "request blocked by memory-router policy")

    async def _target_bank(
        self, route: FacadeRoute, writer_id: str, override: str | None, source: str
    ) -> str:
        if override is not None:
            return override
        writer = self.policy.registry.writers.get(writer_id)
        if writer is not None:
            return str(writer.write_bank)
        await self._audit(
            writer_id,
            "unknown_api_writer",
            {"method": route.method, "resource": route.resource},
            None,
            source,
        )
        raise HttpError(404, "unknown_writer", "writer is not registered")

    def _validate_request_bounds(self, route: FacadeRoute, body: dict[str, Any] | None) -> None:
        if body is None:
            return
        if route.method == "PATCH" and route.template == "config":
            _reject_cross_bank_config(body)
        if route.resource == "reflect":
            self.policy.limits.assert_recall_bounds(body)
        if route.template != "memories/dry-run-extract":
            return
        if not isinstance(body.get("items"), list):
            raise HttpError(400, "invalid_request", "items must be an array")
        self.policy.limits.assert_retain_bounds(body)

    async def _read_exceptions(
        self, reader_id: str, bank_id: str | None, route: FacadeRoute | None
    ) -> list[ScanException]:
        """Reviewer exceptions for a read. Other responses apply none."""
        repository = getattr(self.policy, "repository", None)
        if route is None or not route.read or repository is None:
            return []
        return await finding_exceptions.active_for_read(
            repository.db, reader_id, bank_id, iso_now()
        )

    async def validate_safe_response(
        self,
        resource: str,
        writer_id: str,
        source: str,
        value: Any,
        bank_id: str | None = None,
        *,
        route: FacadeRoute | None = None,
        request_context: dict[str, Any] | None = None,
        bank_ids: list[str] | None = None,
    ) -> None:
        response_scan = await scan_facade_response(
            value,
            writer_id=writer_id,
            exceptions=await self._read_exceptions(writer_id, bank_id, route),
            separate_page_ids=bool(
                route is not None and route.method == "POST" and route.template == "pages"
            ),
            profile=route.response_profile if route is not None else None,
            max_response_bytes=(
                route.response_limit_bytes if route is not None else MAX_FACADE_RESPONSE_BYTES
            ),
        )
        matched = {finding.matched for finding in response_scan.findings}
        if route is not None and route.read and matched and matched <= _BUDGET_FINDINGS:
            # A dense read exhausts the split Base64 budget the same way on every retry.
            split = "facade_field_limit" not in matched
            raise _read_too_large(route, None, split_base64=split)
        if _only_scan_limit_findings(response_scan):
            error_kind = (
                "timeout"
                if any(finding.matched == "facade_time_limit" for finding in response_scan.findings)
                else "response-too-large"
            )
            raise scan_unavailable(
                "response exceeded safety scan limits",
                error_kind=error_kind,
                writer_id=writer_id,
            )
        if response_scan.safe:
            return
        context = _response_context(resource, route, request_context, bank_id, bank_ids)
        payload = {"response": value, "context": context}
        if await self.policy.blocked_content_allowed(
            writer_id,
            source,
            "suspicious_provider_response",
            bank_id,
            payload,
            response_scan,
        ):
            return
        if not await self.policy.capture_blocked_content(
            writer_id,
            source,
            "suspicious_provider_response",
            bank_id,
            payload,
            response_scan,
            location=ScanLocation("facade_response", "/response", value),
        ):
            await self._audit(
                writer_id,
                "suspicious_provider_response",
                {"resource": resource, "response": value},
                response_scan,
                source,
                bank_id,
            )
        raise HttpError(
            502,
            "hindsight_unsafe_response",
            "upstream memory service returned unsafe content",
        )

    async def _audit(
        self,
        writer_id: str,
        reason: str,
        value: Any,
        scan: SafetyResult | None,
        source: str = "openclaw",
        bank_id: str | None = None,
    ) -> None:
        try:
            digest = sha256_hex(canonical_json(value))
        except (ValueError, RecursionError):
            digest = sha256_hex(repr(type(value)))
        findings = [] if scan is None else [finding.public() for finding in scan.findings]
        try:
            await self.policy.quarantine_security_event(
                {
                    "writerId": writer_id,
                    "source": source,
                    "kind": "security_event",
                    "reason": reason,
                    "bankId": bank_id,
                    "dedupeKey": f"{reason}:{writer_id}:{digest}",
                    "payload": {
                        "action": reason,
                        **(
                            {"method": value.get("method"), "resource": value.get("resource")}
                            if reason == "unknown_api_writer" and isinstance(value, dict)
                            else {}
                        ),
                        "content_sha256": digest,
                        "findings": findings,
                    },
                    "scanFindings": audit_scan_findings(scan),
                }
            )
        except Exception as exc:
            # Blocking is independent from audit availability; never log raw payload/content.
            detector = (
                next(
                    (
                        finding.detector
                        for finding in scan.findings
                        if finding.detector in DETECTORS
                    ),
                    None,
                )
                if scan is not None
                else None
            )
            log_event(
                logger,
                "error",
                "openclaw_security_audit_failed",
                error=exc,
                request_id=current_request_id(),
                operation="security_audit",
                error_kind="unexpected",
                outcome="failed",
                route_class="openclaw",
                writer_id=(
                    "unknown-writer"
                    if reason in {"unknown_writer", "unknown_api_writer"}
                    else writer_id
                ),
                reason=reason,
                detector=detector,
            )


def _operation_context(route: FacadeRoute) -> dict[str, str]:
    return {
        "method": route.method,
        "resource": route.resource,
        "template": route.template,
        "operation": route.operation,
    }


def _query_limit(route: FacadeRoute, query: list[tuple[str, str]]) -> int | None:
    if route.max_grouped_limit is not None and any(
        key == "group" and value.lower() not in _FALSE_QUERY_VALUES for key, value in query
    ):
        return route.max_grouped_limit
    return route.max_limit


def _clamp_limit(
    query: list[tuple[str, str]], maximum: int, upstream_default: int | None
) -> list[tuple[str, str]]:
    """Cap every `limit` value. Add one when absent, unless the upstream default is in the cap."""
    clamped = [
        (key, str(maximum))
        if key == "limit" and not _within_limit(value, maximum)
        else (key, value)
        for key, value in query
    ]
    if all(key != "limit" for key, _ in clamped) and (
        upstream_default is None or upstream_default > maximum
    ):
        clamped.append(("limit", str(maximum)))
    return clamped


def _within_limit(value: str, maximum: int) -> bool:
    # Bound the length first: int() rejects digit strings above the interpreter limit.
    return (
        value.isascii()
        and value.isdigit()
        and len(value) <= len(str(maximum))
        and int(value) <= maximum
    )


def _read_too_large(
    route: FacadeRoute, upstream: HindsightGatewayError | None, *, split_base64: bool = False
) -> HindsightGatewayError:
    # Retrying the same read cannot succeed, so this is a client error with a remedy.
    # The detail names the bound that tripped; no upstream error means the scan budget.
    check: LimitCheck | None = "scan-fields"
    size: int | None = None
    limit: int | None = MAX_FACADE_SCAN_FIELDS
    bound = f"the response exceeded the safety scan budget of {limit} fields"
    if split_base64:
        check, limit = "scan-split-base64", None
        bound = "the response exceeded the split Base64 safety scan budget"
    if upstream is not None:
        check, size, limit = upstream.limit_check, upstream.response_bytes, upstream.response_limit
        bound = f"the response exceeded the limit of {limit} bytes"
    return HindsightGatewayError(
        "response-too-large",
        upstream_status=upstream.upstream_status if upstream is not None else None,
        operation=f"openclaw_{route.operation}",
        method=route.method,
        client_status=422,
        detail=f"{bound}; request fewer items, for example with a lower limit query parameter",
        limit_check=check,
        response_bytes=size,
        response_limit=limit,
    )


def _assert_bounded_graph_size(route: FacadeRoute, value: Any) -> None:
    """Reject a graph that is still too large after the edge bound, before the scan.

    The scanner measures the same compact JSON. Its size error is a retryable 503,
    but a retry of this read gets the same graph, so the router sends the permanent 422.
    """
    size = len(
        json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    )
    if size > route.response_limit_bytes:
        bounded = HindsightGatewayError(
            "response-too-large",
            limit_check="bounded-graph",
            response_bytes=size,
            response_limit=route.response_limit_bytes,
        )
        raise _read_too_large(route, bounded)


def _edge_weight(edge: Any) -> float:
    data = edge.get("data") if isinstance(edge, dict) else None
    weight = data.get("weight") if isinstance(data, dict) else None
    return (
        float(weight) if isinstance(weight, int | float) and not isinstance(weight, bool) else 0.0
    )


def _edge_ends(edge: Any) -> list[str]:
    data = edge.get("data") if isinstance(edge, dict) else None
    if not isinstance(data, dict):
        return []
    return [end for end in (data.get("source"), data.get("target")) if isinstance(end, str)]


def _total_edges(graph: dict[str, Any], received: int) -> int:
    # The entity graph reports its own total. The memory graph has none.
    reported = graph.get("total_edges")
    return reported if type(reported) is int else received


def bound_graph_edges(value: Any, maximum: int) -> Any:
    """Keep at most `maximum` edges of a graph response, the strongest edges of each node first.

    Round N takes the N-th strongest edge of each node, so every node keeps its best
    edges before any node gets more. A bounded graph gets `total_edges`, the upstream
    edge count, unless the upstream graph reports its own total. An edge without a source or a target node is dropped when the graph is bounded.
    """
    if not isinstance(value, dict) or not isinstance(value.get("edges"), list):
        return value
    edges: list[Any] = value["edges"]
    if len(edges) <= maximum:
        return value
    # sorted() is stable: equal weights keep the upstream order.
    ranked = sorted(range(len(edges)), key=lambda index: -_edge_weight(edges[index]))
    per_node: dict[str, list[int]] = {}
    for index in ranked:
        for end in _edge_ends(edges[index]):
            per_node.setdefault(end, []).append(index)
    kept: set[int] = set()
    depth = max((len(queue) for queue in per_node.values()), default=0)
    for round_index in range(depth):
        for queue in per_node.values():
            if len(kept) == maximum:
                break
            if round_index < len(queue):
                kept.add(queue[round_index])
    return {
        **value,
        "edges": [edge for index, edge in enumerate(edges) if index in kept],
        "total_edges": _total_edges(value, len(edges)),
    }


# The spellings that Hindsight reads as false. Each other value gets the stricter cap.
_FALSE_QUERY_VALUES = frozenset({"0", "f", "false", "n", "no", "off"})
# Findings that report an exhausted scan budget, not content. They never quarantine.
_BUDGET_FINDINGS = frozenset({"facade_field_limit", "split_base64_limit"})


def _only_scan_limit_findings(scan: SafetyResult) -> bool:
    limits = {*_BUDGET_FINDINGS, "facade_time_limit"}
    return bool(scan.findings) and all(finding.matched in limits for finding in scan.findings)


# Bank config keys that make Hindsight read other banks. Writer ACLs are enforced
# per bank by the router, so a bank must not be able to name additional banks.
_CROSS_BANK_CONFIG_KEYS = frozenset({"knowledge_banks"})


def _reject_cross_bank_config(body: dict[str, Any]) -> None:
    updates = body.get("updates")
    if not isinstance(updates, dict):
        return
    for key in updates:
        normalized = key.lower() if isinstance(key, str) else ""
        normalized = normalized.removeprefix("hindsight_api_")
        if normalized in _CROSS_BANK_CONFIG_KEYS:
            raise HttpError(
                403, "cross_bank_config_denied", "bank config must not reference other banks"
            )


def _request_evidence(
    route: FacadeRoute,
    writer_id: str,
    params: dict[str, str],
    body: dict[str, Any] | None,
    query: list[tuple[str, str]],
) -> dict[str, Any]:
    evidence: dict[str, Any] = {
        "bank_id": writer_id,
        "resource": route.resource,
        "query": [{"key": key, "value": value} for key, value in query],
    }
    for name in route.params:
        evidence[name] = params[name]
    if body is not None:
        evidence["body"] = body
    return evidence


def _score_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    scores = dict(pairs)
    if len(scores) != len(pairs):
        raise ValueError("duplicate score floor")
    return scores


def _validate_page_scores(query: list[tuple[str, str]]) -> None:
    values = [value for key, value in query if key == "min_scores"]
    if not values:
        return
    if len(values) != 1:
        raise HttpError(400, "invalid_request", "supply min_scores only once")
    try:
        scores = json.loads(values[0], object_pairs_hook=_score_object)
    except (ValueError, RecursionError) as exc:
        raise HttpError(400, "invalid_request", "invalid min_scores JSON") from exc
    if not isinstance(scores, dict) or scores.keys() - {"semantic", "keyword"}:
        raise HttpError(400, "invalid_request", "min_scores accepts only semantic and keyword")
    for name, floor in scores.items():
        if floor is None:
            continue
        if (
            isinstance(floor, bool)
            or not isinstance(floor, (int, float))
            or (isinstance(floor, float) and not math.isfinite(floor))
            or floor < 0
            or (name == "semantic" and floor > 1)
        ):
            raise HttpError(400, "invalid_request", f"invalid {name} score floor")


def _validate_required_query(route: FacadeRoute, query: list[tuple[str, str]]) -> None:
    supplied = {key for key, _ in query}
    missing = [name for name in route.required_query_params if name not in supplied]
    if missing:
        raise HttpError(400, "invalid_request", f"missing required query parameter: {missing[0]}")


def _facade_path(
    route: FacadeRoute,
    bank_id: str,
    params: dict[str, str],
    query: list[tuple[str, str]],
) -> str:
    suffix = route.template
    for name in route.params:
        suffix = suffix.replace("{" + name + "}", quote(params[name], safe=""))
    path = f"/v1/default/banks/{quote(bank_id, safe='')}"
    if suffix:
        path += f"/{suffix}"
    if query:
        path += "?" + urlencode(query)
    return path
