from __future__ import annotations

import asyncio
import json
import math
import time
from collections.abc import Sequence
from typing import Any, Literal, NoReturn, cast
from urllib.parse import quote, urlencode

import httpx
from pydantic import BaseModel, ConfigDict, StrictBool, StrictStr, ValidationError

from . import metrics
from .canonical import assert_json_depth, canonical_json, clean_json_body, reject_json_constant
from .errors import HttpError
from .facade_routes import MAX_FACADE_RESPONSE_BYTES
from .logging_contract import LimitCheck
from .models import RecallResponse
from .observability import current_duration_ms, current_request_id

DEFAULT_HINDSIGHT_TIMEOUT_MS = 10_000
DEFAULT_HINDSIGHT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_HINDSIGHT_JSON_DEPTH = 64
BANK_LIST_PAGE_LIMIT = 500
MAX_BANK_LIST_PAGES = 1_000
_UNSUPPORTED_FACADE_FEATURES = (
    "mcp",
    "bank_llm_health",
    "file_upload_api",
    "document_export_api",
    "document_import_api",
)


class _HindsightHealthResponse(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True)

    status: Literal["healthy"]
    database: Literal["connected"]
    db_acquire_ms: float | None = None
    db_pool_waiting: int | None = None


class _HindsightFeaturesInfo(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True)

    observations: StrictBool
    mcp: StrictBool
    worker: StrictBool
    bank_config_api: StrictBool
    bank_llm_health: StrictBool
    file_upload_api: StrictBool
    document_export_api: StrictBool
    document_import_api: StrictBool
    audit_log: StrictBool
    llm_trace: StrictBool
    store_document_text: StrictBool


class _HindsightVersionResponse(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True)

    api_version: StrictStr
    features: _HindsightFeaturesInfo


class HindsightGatewayError(HttpError):
    def __init__(
        self,
        kind: Literal[
            "timeout",
            "http",
            "invalid-response",
            "network",
            "response-too-large",
            "unsafe-response",
            "response-scan-unavailable",
        ],
        *,
        upstream_status: int | None = None,
        operation: str | None = None,
        method: str | None = None,
        timeout_ms: int | None = None,
        client_status: int | None = None,
        write_uncertain: bool = False,
        detail: str | None = None,
        limit_check: LimitCheck | None = None,
        response_bytes: int | None = None,
        response_limit: int | None = None,
        detector: str | None = None,
    ) -> None:
        code = {
            "timeout": "hindsight_timeout",
            "http": "hindsight_http_error",
            "invalid-response": "hindsight_invalid_response",
            "network": "hindsight_unavailable",
            "response-too-large": "hindsight_response_too_large",
            "unsafe-response": "hindsight_unsafe_response",
            "response-scan-unavailable": "hindsight_response_scan_unavailable",
        }[kind]
        message = {
            "timeout": "Upstream memory service timed out",
            "http": "Upstream memory service request failed",
            "invalid-response": "Upstream memory service returned an invalid response",
            "network": "Upstream memory service is unavailable",
            "response-too-large": "Upstream memory service response exceeded the size limit",
            "unsafe-response": "Upstream memory service returned unsafe content",
            "response-scan-unavailable": "Upstream memory service response could not be safety checked",
        }[kind]
        if (operation == "retain" or write_uncertain) and not (
            kind == "http" and upstream_status is not None and 400 <= upstream_status < 500
        ):
            message += "; the write may already have completed; verify its status before retrying"
        if detail is not None:
            message += f"; {detail}"
        default_status = 504 if kind == "timeout" else 502
        status = client_status if client_status is not None else default_status
        super().__init__(status, code, message)
        self.kind = kind
        self.upstream_status = upstream_status
        self.context = {"operation": operation, "method": method, "timeout_ms": timeout_ms}
        # The bound that a response-too-large error tripped, for the log line.
        self.limit_check = limit_check
        self.response_bytes = response_bytes
        self.response_limit = response_limit
        # The scanner rule of an unsafe response. The log keeps known names only.
        self.detector = detector

    def details(self) -> dict[str, Any]:
        details: dict[str, Any] = {"error_kind": self.kind, "status": self.status}
        if self.upstream_status is not None:
            details["upstream_status"] = self.upstream_status
        for key in ("operation", "method", "timeout_ms"):
            if self.context[key] is not None:
                details[key] = self.context[key]
        return details


def _assert_response_depth(value: Any) -> None:
    try:
        assert_json_depth(value, max_depth=MAX_HINDSIGHT_JSON_DEPTH)
    except ValueError as exc:
        raise ValueError("upstream JSON nesting depth exceeds limit") from exc


def _assert_finite_numbers(value: Any) -> None:
    stack = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, float) and not math.isfinite(current):
            raise ValueError("upstream JSON contains a non-finite number")
        if isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def _validated_bank_page(value: Any) -> tuple[list[dict[str, Any]], int]:
    try:
        banks = value["banks"]
        total = value["total"]
    except (KeyError, TypeError) as exc:
        raise ValueError("invalid bank list") from exc
    if not isinstance(banks, list) or not isinstance(total, int) or total < 0:
        raise ValueError("invalid bank list")
    for bank in banks:
        if not isinstance(bank, dict) or not isinstance(bank.get("bank_id"), str):
            raise ValueError("invalid bank entry")
    return banks, total


_RECALL_SCORE_FIELDS = frozenset({"final", "reranker", "semantic", "keyword"})


def _valid_recall_scores(value: object) -> bool:
    if not isinstance(value, dict) or "final" not in value or value.keys() - _RECALL_SCORE_FIELDS:
        return False
    for key, score in value.items():
        if score is None and key != "final":
            continue
        if (
            type(score) not in (int, float)
            or score < 0
            or (isinstance(score, float) and not math.isfinite(score))
            or (key in {"reranker", "semantic"} and score > 1)
        ):
            return False
    return True


class _HindsightRecallResult(dict[str, object]):
    def __init__(self, value: dict[str, object], scores: dict[str, object]) -> None:
        super().__init__(value)
        self._scores = scores.copy()

    def scan_view(self) -> dict[str, object]:
        scores = self.get("scores")
        if not isinstance(scores, dict) or scores.keys() != self._scores.keys():
            return self
        if any(
            type(scores[key]) is not type(value) or scores[key] != value
            for key, value in self._scores.items()
        ):
            return self
        # Certified scores are structure, not content. A null value yields no scan field.
        return {**self, "scores": dict.fromkeys(self._scores)}


def recall_score_certification(
    result: dict[str, object],
) -> Literal["certified", "snapshot_changed", "eligible_without_provenance", "ineligible"]:
    if isinstance(result, _HindsightRecallResult):
        return "certified" if result.scan_view() is not result else "snapshot_changed"
    return (
        "eligible_without_provenance"
        if _valid_recall_scores(result.get("scores"))
        else "ineligible"
    )


class HindsightGateway:
    def __init__(
        self,
        base_url: str,
        api_key: str | None,
        timeout_ms: int = DEFAULT_HINDSIGHT_TIMEOUT_MS,
        max_response_bytes: int = DEFAULT_HINDSIGHT_MAX_RESPONSE_BYTES,
    ) -> None:
        if timeout_ms <= 0:
            raise RuntimeError("Hindsight timeout must be a positive integer")
        if max_response_bytes <= 0:
            raise RuntimeError("Hindsight response size limit must be a positive integer")
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_ms = timeout_ms
        self.max_response_bytes = max_response_bytes
        self.client = httpx.AsyncClient(timeout=httpx.Timeout(timeout_ms / 1000.0))

    async def close(self) -> None:
        await self.client.aclose()

    async def health(self) -> dict[str, Any]:
        value = await self._request("health", "GET", "/health")
        try:
            response = _HindsightHealthResponse.model_validate(value)
        except ValidationError as exc:
            raise HindsightGatewayError(
                "invalid-response", operation="health", method="GET"
            ) from exc
        return response.model_dump(exclude_none=True)

    async def version(self) -> dict[str, Any]:
        value = await self._request("version", "GET", "/version")
        try:
            response = _HindsightVersionResponse.model_validate(value)
        except ValidationError as exc:
            raise HindsightGatewayError(
                "invalid-response", operation="version", method="GET"
            ) from exc
        facade = response.model_dump()
        for feature in _UNSUPPORTED_FACADE_FEATURES:
            facade["features"][feature] = False
        return facade

    async def retain(self, bank_id: str, body: dict[str, Any]) -> dict[str, Any]:
        value = await self._request(
            "retain", "POST", f"/v1/default/banks/{quote(bank_id, safe='')}/memories", body
        )
        if not isinstance(value, dict):
            raise HindsightGatewayError("invalid-response", operation="retain", method="POST")
        return value

    async def recall(self, bank_id: str, body: dict[str, Any]) -> dict[str, Any]:
        try:
            value = await self._request(
                "recall",
                "POST",
                f"/v1/default/banks/{quote(bank_id, safe='')}/memories/recall",
                body,
            )
            try:
                _assert_response_depth(value)
                RecallResponse.model_validate(value)
                for result in value.get("results", []):
                    canonical_json({"id": result["id"], "text": result["text"]})
                value["results"] = [
                    _HindsightRecallResult(result, result["scores"])
                    if _valid_recall_scores(result.get("scores"))
                    else result
                    for result in value["results"]
                ]
            except ValueError as exc:
                raise HindsightGatewayError(
                    "invalid-response", operation="recall", method="POST"
                ) from exc
        except HindsightGatewayError:
            metrics.record_recall_degraded_bank()
            raise
        return cast(dict[str, Any], value)

    async def list_banks(
        self,
        allowed_banks: list[str],
        *,
        q: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        allowed = set(allowed_banks)
        try:
            async with asyncio.timeout(self.timeout_ms / 1000.0):
                visible = await self._list_visible_banks(allowed, q)
        except TimeoutError as exc:
            raise HindsightGatewayError(
                "timeout",
                operation="list_banks",
                method="GET",
                timeout_ms=self.timeout_ms,
            ) from exc
        return {
            "banks": visible[offset : offset + limit],
            "total": len(visible),
            "limit": limit,
            "offset": offset,
        }

    async def _list_visible_banks(self, allowed: set[str], q: str | None) -> list[dict[str, Any]]:
        visible: list[dict[str, Any]] = []
        upstream_offset = 0
        for _ in range(MAX_BANK_LIST_PAGES):
            query: dict[str, str | int] = {
                "limit": BANK_LIST_PAGE_LIMIT,
                "offset": upstream_offset,
            }
            if q is not None:
                query["q"] = q
            value = await self._request(
                "list_banks", "GET", f"/v1/default/banks?{urlencode(query)}"
            )
            try:
                banks, total = _validated_bank_page(value)
            except ValueError as exc:
                raise HindsightGatewayError(
                    "invalid-response", operation="list_banks", method="GET"
                ) from exc
            visible.extend(bank for bank in banks if bank["bank_id"] in allowed)
            upstream_offset += len(banks)
            if not banks or upstream_offset >= total or len(visible) == len(allowed):
                return visible
        raise HindsightGatewayError("invalid-response", operation="list_banks", method="GET")

    async def openclaw_request(
        self,
        operation: str,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        expected_status: int = 200,
        allow_empty_response: bool = False,
        response_limit: int = MAX_FACADE_RESPONSE_BYTES,
    ) -> Any:
        return await self._request(
            operation,
            method,
            path,
            body,
            preserve_http_status=True,
            response_limit=min(self.max_response_bytes, response_limit),
            expected_status=expected_status,
            allow_empty_response=allow_empty_response,
        )

    async def invalidate_memory(self, bank_id: str, memory_id: str, reason: str) -> None:
        await self._request(
            "invalidate_memory",
            "PATCH",
            f"/v1/default/banks/{quote(bank_id, safe='')}/memories/{quote(memory_id, safe='')}",
            {"state": "invalidated", "reason": reason},
        )

    async def _request(
        self,
        operation: str,
        method: str,
        path: str,
        body: Any = None,
        *,
        preserve_http_status: bool = False,
        response_limit: int | None = None,
        expected_status: int | None = None,
        allow_empty_response: bool = False,
    ) -> Any:
        max_response_bytes = self.max_response_bytes if response_limit is None else response_limit
        headers = {"accept-encoding": "identity"}
        if body is not None:
            headers["content-type"] = "application/json"
        if self.api_key:
            headers["authorization"] = f"Bearer {self.api_key}"
        request_id = current_request_id()
        if request_id:
            headers["x-request-id"] = request_id
        request = self.client.build_request(
            method,
            self.base_url + path,
            headers=headers,
            json=body if body is not None else None,
        )
        response: httpx.Response | None = None
        started = time.monotonic()
        try:
            async with asyncio.timeout(self.timeout_ms / 1000.0):
                response = await self.client.send(request, stream=True)
                if not response.is_success:
                    _raise_http_error(response, operation, method, preserve_http_status)
                if expected_status is not None and response.status_code != expected_status:
                    raise HindsightGatewayError(
                        "invalid-response",
                        upstream_status=response.status_code,
                        operation=operation,
                        method=method,
                    )
                declared = _declared_length(response)
                if declared is not None and declared > max_response_bytes:
                    raise HindsightGatewayError(
                        "response-too-large",
                        upstream_status=response.status_code,
                        operation=operation,
                        method=method,
                        limit_check="content-length",
                        response_bytes=declared,
                        response_limit=max_response_bytes,
                    )
                return await _read_response(
                    response, max_response_bytes, operation, method, allow_empty_response
                )
        except (TimeoutError, httpx.TimeoutException) as exc:
            raise HindsightGatewayError(
                "timeout", operation=operation, method=method, timeout_ms=self.timeout_ms
            ) from exc
        except HindsightGatewayError:
            raise
        except httpx.HTTPError as exc:
            raise HindsightGatewayError("network", operation=operation, method=method) from exc
        finally:
            metrics.record_hindsight_request(method, time.monotonic() - started)
            if response is not None:
                await response.aclose()


async def _read_response(
    response: httpx.Response,
    limit: int,
    operation: str,
    method: str,
    allow_empty: bool,
) -> Any:
    if response.headers.get("content-encoding", "identity").strip().lower() != "identity":
        raise HindsightGatewayError(
            "invalid-response",
            upstream_status=response.status_code,
            operation=operation,
            method=method,
        )
    chunks: list[bytes] = []
    size = 0
    async for chunk in response.aiter_bytes():
        size += len(chunk)
        if size > limit:
            raise HindsightGatewayError(
                "response-too-large",
                upstream_status=response.status_code,
                operation=operation,
                method=method,
                limit_check="response-body",
                response_bytes=size,
                response_limit=limit,
            )
        chunks.append(chunk)
    raw = b"".join(chunks)
    if not raw:
        if allow_empty:
            return None
        raise HindsightGatewayError(
            "invalid-response",
            upstream_status=response.status_code,
            operation=operation,
            method=method,
        )
    try:
        value = json.loads(raw, parse_constant=reject_json_constant)
        _assert_response_depth(value)
        _assert_finite_numbers(value)
        return await clean_json_body(value, len(raw))
    except (ValueError, RecursionError) as exc:
        raise HindsightGatewayError(
            "invalid-response",
            upstream_status=response.status_code,
            operation=operation,
            method=method,
        ) from exc


def _raise_http_error(
    response: httpx.Response, operation: str, method: str, preserve_status: bool
) -> NoReturn:
    status = response.status_code
    client_status = (
        status if preserve_status and 400 <= status < 500 and status not in {401, 403} else None
    )
    raise HindsightGatewayError(
        "http",
        upstream_status=status,
        operation=operation,
        method=method,
        client_status=client_status,
    )


def _declared_length(response: httpx.Response) -> int | None:
    content_length = response.headers.get("content-length", "")
    if not (content_length.isascii() and content_length.isdigit()):
        return None
    # More than 18 digits is above any limit; int() rejects very long digit strings.
    return int(content_length) if len(content_length) <= 18 else 10**18


def retain_acknowledgment_error(findings: Sequence[Any] | None) -> HindsightGatewayError:
    """Return the error for a retain acknowledgment that got no scan or did not pass it."""
    limits = {"facade_field_limit", "facade_time_limit"}
    if findings is None or (findings and all(finding.matched in limits for finding in findings)):
        return HindsightGatewayError("response-scan-unavailable", operation="retain", method="POST")
    # The rule name only: a finding's matched text can hold content.
    detector = next(
        (finding.detector for finding in findings if finding.detector),
        next((finding.reason for finding in findings), None),
    )
    return HindsightGatewayError(
        "unsafe-response", operation="retain", method="POST", detector=detector
    )


def hindsight_log_fields(error: HindsightGatewayError) -> dict[str, Any]:
    return {
        "request_id": current_request_id(),
        "operation": error.context.get("operation"),
        "upstream_method": error.context.get("method"),
        "error_kind": error.kind,
        "upstream_status": error.upstream_status,
        "timeout_ms": error.context.get("timeout_ms"),
        "http_status": error.status,
        "request_duration_ms": current_duration_ms(),
        "limit_check": error.limit_check,
        "response_bytes": error.response_bytes,
        "response_limit": error.response_limit,
        "detector": error.detector,
    }
