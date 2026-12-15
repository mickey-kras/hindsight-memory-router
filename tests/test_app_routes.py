from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from urllib.parse import quote

import pytest
from fastapi import Request

from memory_router import app as app_module
from memory_router import probes
from memory_router.admin import AdminActor
from memory_router.errors import HttpError
from memory_router.hindsight import HindsightGatewayError
from memory_router.paths import _MAX_PATH_PROBE_DECODES, _normalize_dot_segments
from memory_router.principals import PrincipalRegistry, PrincipalResolver
from memory_router.rate_limit import InMemoryRateLimiter
from tests.request_helpers import request


def payload(response: object) -> object:
    return json.loads(response.body)  # type: ignore[attr-defined]


@pytest.fixture(autouse=True)
def runtime_state() -> None:
    probes.readiness_log_state = probes.ReadinessLogState()
    probes.storage_readiness_log_state = probes.ReadinessLogState(
        "storage_readiness_failed", "storage_readiness_recovered", "storage_health"
    )
    app_module.runtime.allow_anonymous = True
    app_module.runtime.router_token = None
    app_module.runtime.admin_tokens = {
        "legacy": "admin",
        "read": None,
        "review": None,
        "cleanup": None,
    }
    app_module.runtime.max_body_bytes = 1024
    app_module.runtime.admin_read_max = 120
    app_module.runtime.admin_write_max = 30
    app_module.runtime.admin_window = 60_000
    app_module.runtime.admin_limiter = SimpleNamespace(consume_many=AsyncMock())
    app_module.runtime.auth_limiter = SimpleNamespace(consume_many=AsyncMock())
    app_module.runtime.auth_prefilter = InMemoryRateLimiter()
    app_module.runtime.auth_failure_max = 120
    app_module.runtime.auth_failure_window = 60_000
    app_module.runtime.auditor = SimpleNamespace(log_failure=Mock(), persist=AsyncMock())


@pytest.mark.asyncio
async def test_health_endpoints_and_exception_handlers(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = SimpleNamespace(ping=AsyncMock())
    upstream_health = {
        "status": "healthy",
        "database": "connected",
        "db_acquire_ms": 0.4,
        "db_pool_waiting": 0,
    }
    hindsight = SimpleNamespace(health=AsyncMock(return_value=upstream_health))
    monkeypatch.setattr(app_module.runtime, "repository", repository)
    monkeypatch.setattr(app_module.runtime, "hindsight", hindsight)

    live = await app_module.health_live()
    assert live == {"status": "alive"}
    repository.ping.assert_not_awaited()
    hindsight.health.assert_not_awaited()

    response = await app_module.health_ready(request("GET", "/health/ready"))
    assert response.status_code == 200
    assert payload(response) == upstream_health
    repository.ping.assert_awaited_once()
    hindsight.health.assert_awaited_once()

    response = await app_module.ready(request("GET", "/ready"))
    assert response.status_code == 200
    assert payload(response) == upstream_health
    cached = probes.readiness.cache
    assert cached is not None
    assert isinstance(cached.body, bytes)
    assert probes.readiness.cache is cached

    monkeypatch.setattr(app_module.runtime, "allow_anonymous", False)
    response = await app_module.health_ready(request("GET", "/health/ready"))
    assert response.status_code == 200
    assert payload(response) == {"status": "healthy"}
    monkeypatch.setattr(app_module.runtime, "allow_anonymous", True)

    repository.ping.side_effect = RuntimeError("database down")
    hindsight.health.reset_mock()
    monkeypatch.setattr(probes.readiness, "cache", None)
    response = await app_module.health_ready(request("GET", "/health/ready"))
    assert response.status_code == 503
    assert payload(response) == {"status": "unhealthy"}
    hindsight.health.assert_awaited_once()

    monkeypatch.setattr(app_module.runtime, "allow_anonymous", False)
    response = await app_module.health_ready(request("GET", "/health"))
    assert response.status_code == 503
    assert payload(response) == {"status": "unhealthy"}
    monkeypatch.setattr(app_module.runtime, "allow_anonymous", True)

    repository.ping.side_effect = None
    hindsight.health.side_effect = HindsightGatewayError(
        "network", operation="health", method="GET"
    )
    monkeypatch.setattr(probes.readiness, "cache", None)
    response = await app_module.health_ready(request("GET", "/health/ready"))
    assert response.status_code == 503
    assert payload(response) == {"status": "unhealthy"}

    response = await app_module.http_error_handler(
        request("GET", "/"), HttpError(429, "limited", "slow", {"retry-after": "2"})
    )
    assert response.status_code == 429
    assert response.headers["retry-after"] == "2"
    gateway = HindsightGatewayError("network", operation="recall", method="POST")
    response = await app_module.http_error_handler(request("GET", "/"), gateway)
    assert response.status_code == 502
    assert payload(response)["error"] == "hindsight_unavailable"
    assert "hindsight_request_failed" in caplog.text
    caplog.clear()
    response = await app_module.unhandled_handler(request("GET", "/"), RuntimeError("failure"))
    assert response.status_code == 500
    assert payload(response) == {"error": "internal error"}
    assert "request_failed" in caplog.text


@pytest.mark.asyncio
async def test_principal_mode_readiness_payload_requires_valid_principal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module.runtime, "allow_anonymous", False)
    monkeypatch.setattr(app_module.runtime, "router_token", None)
    monkeypatch.setattr(app_module.runtime, "principal_resolver", _review_resolver())
    monkeypatch.setattr(app_module.runtime, "repository", SimpleNamespace(ping=AsyncMock()))
    upstream_health = {"status": "healthy", "database": "connected", "db_acquire_ms": 0.4}
    monkeypatch.setattr(
        app_module.runtime,
        "hindsight",
        SimpleNamespace(health=AsyncMock(return_value=upstream_health)),
    )

    response = await app_module.health_ready(request("GET", "/health/ready"))
    assert response.status_code == 200
    assert payload(response) == {"status": "healthy"}

    auth = {"authorization": "Bearer mr_review-1_" + "ab" * 32}
    monkeypatch.setattr(probes.readiness, "cache", None)
    response = await app_module.health_ready(request("GET", "/health/ready", headers=auth))
    assert response.status_code == 200
    assert payload(response) == upstream_health

    monkeypatch.setattr(probes.readiness, "cache", None)
    response = await app_module.health_ready(
        request(
            "GET", "/health/ready", headers={"authorization": "Bearer mr_review-1_" + "ff" * 32}
        )
    )
    assert response.status_code == 200
    assert payload(response) == {"status": "healthy"}
    app_module.runtime.auditor.log_failure.assert_called_with("readiness", reason="wrong-secret")


@pytest.mark.asyncio
@pytest.mark.parametrize("healthy", [True, False])
async def test_readiness_legacy_header_is_request_local(
    healthy: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app_module.runtime, "router_token", "legacy-router")  # noqa: S105 - test credential.
    monkeypatch.setattr(app_module.runtime, "allow_anonymous", False)
    monkeypatch.setattr(app_module.runtime, "principal_resolver", _review_resolver())
    repository = SimpleNamespace(ping=AsyncMock(side_effect=None if healthy else RuntimeError()))
    upstream = {"status": "healthy", "database": "connected"}
    monkeypatch.setattr(app_module.runtime, "repository", repository)
    monkeypatch.setattr(
        app_module.runtime, "hindsight", SimpleNamespace(health=AsyncMock(return_value=upstream))
    )
    expected_status = 200 if healthy else 503
    expected_full = upstream if healthy else {"status": "unhealthy"}

    legacy = await app_module.health_ready(
        request("GET", "/health/ready", headers={"authorization": "Bearer legacy-router"})
    )
    assert legacy.status_code == expected_status
    assert payload(legacy) == expected_full
    assert legacy.headers["deprecation"] == "true"
    cached = probes.readiness.cache
    assert cached is not None
    assert "deprecation" not in probes.cached_probe_response(cached).headers
    assert legacy.body == cached.body
    assert legacy.headers["content-type"] == "application/json"

    for authorization in (None, "Bearer wrong", "Bearer mr_review-1_" + "ab" * 32):
        response = await app_module.health_ready(
            request(
                "GET",
                "/health/ready",
                headers={"authorization": authorization} if authorization else {},
            )
        )
        assert response.status_code == expected_status
        assert "deprecation" not in response.headers
        assert payload(response) == (
            expected_full
            if authorization and authorization.startswith("Bearer mr_")
            else {"status": "healthy" if healthy else "unhealthy"}
        )
    assert probes.readiness.cache is cached
    assert "deprecation" not in probes.cached_probe_response(cached).headers
    repository.ping.assert_awaited_once()
    app_module.runtime.hindsight.health.assert_awaited_once()

    monkeypatch.setattr(app_module.runtime, "router_token", None)
    monkeypatch.setattr(app_module.runtime, "allow_anonymous", True)
    anonymous = await app_module.health_ready(request("GET", "/health/ready"))
    assert payload(anonymous) == expected_full
    assert "deprecation" not in anonymous.headers


@pytest.mark.asyncio
async def test_json_body_bounds_empty_body_and_invalid_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module.runtime, "max_body_bytes", 3)
    request_value_2 = request("POST", "/", body=b"{}", headers={"content-length": "4"})
    with pytest.raises(HttpError) as declared:
        await app_module._json_body(request_value_2)
    assert declared.value.status == 413
    assert declared.value.code == "payload_too_large"
    request_value_3 = request("POST", "/", body=b"1234")
    with pytest.raises(HttpError) as actual:
        await app_module._json_body(request_value_3)
    assert actual.value.code == "payload_too_large"
    monkeypatch.setattr(app_module.runtime, "max_body_bytes", 100)
    request_value_4 = request("POST", "/", body=b"{")
    with pytest.raises(HttpError) as invalid:
        await app_module._json_body(request_value_4)
    assert invalid.value.code == "invalid_json"
    assert await app_module._json_body(request("POST", "/")) == {}
    assert await app_module._json_body(request("POST", "/", body={"x": 1})) == {"x": 1}
    assert (
        await app_module._json_body(request("POST", "/"), empty_as_none=True)
        is app_module.EMPTY_BODY
    )
    assert (
        await app_module._json_body(request("POST", "/", body=b"null"), empty_as_none=True) is None
    )


@pytest.mark.asyncio
async def test_router_and_admin_auth_failures_are_audited(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app_module.runtime, "allow_anonymous", False)
    auth_value = "route" + "r"
    monkeypatch.setattr(app_module.runtime, "router_token", auth_value)
    assert not await app_module._router_auth(request("GET", "/version"))
    app_module.runtime.auditor.log_failure.assert_called_with("version")
    app_module.runtime.auditor.persist.assert_awaited_with("router", "version")
    assert await app_module._router_auth(
        request("GET", "/version", headers={"authorization": f"Bearer {auth_value}"})
    )
    assert not await app_module._admin_auth(request("GET", "/admin/quarantine/stats"), "read")
    app_module.runtime.auditor.log_failure.assert_called_with("admin")
    app_module.runtime.auditor.persist.assert_awaited_with("admin", "admin")
    assert await app_module._admin_auth(
        request(
            "GET",
            "/admin/quarantine/stats",
            headers={"authorization": "Bearer admin"},
        ),
        "read",
    )


@pytest.mark.asyncio
async def test_auth_failure_is_logged_but_not_persisted_after_limiter_rejects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module.runtime, "allow_anonymous", False)
    monkeypatch.setattr(app_module.runtime, "router_token", "router-token")  # noqa: S105 - synthetic test credential
    monkeypatch.setattr(
        app_module.runtime.auth_limiter.consume_many,
        "side_effect",
        HttpError(429, "limited", "limited"),
    )

    request_value_5 = request("GET", "/version")
    with pytest.raises(HttpError) as limited:
        await app_module._router_auth(request_value_5)

    assert limited.value.code == "auth_rate_limited"
    app_module.runtime.auditor.log_failure.assert_called_once_with("version")
    app_module.runtime.auditor.persist.assert_not_awaited()


@pytest.mark.asyncio
async def test_admin_rate_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    await app_module._admin_rate("GET")
    assert "admin:read" in str(app_module.runtime.admin_limiter.consume_many.await_args)
    monkeypatch.setattr(
        app_module.runtime.admin_limiter.consume_many, "side_effect", HttpError(429, "x", "x")
    )
    with pytest.raises(HttpError) as limited:
        await app_module._admin_rate("POST")
    assert limited.value.code == "admin_rate_limited"
    monkeypatch.setattr(
        app_module.runtime.admin_limiter.consume_many, "side_effect", HttpError(500, "x", "x")
    )
    with pytest.raises(HttpError) as passthrough:
        await app_module._admin_rate("POST")
    assert passthrough.value.status == 500


@pytest.mark.asyncio
async def test_router_dispatch_version_retain_recall_and_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    limits = SimpleNamespace(assert_retain_bounds=Mock(), assert_recall_bounds=Mock())
    policy = SimpleNamespace(
        limits=limits,
        retain=AsyncMock(return_value={"retained": True}),
        recall=AsyncMock(return_value={"results": []}),
        deny_endpoint=AsyncMock(return_value={"error": "endpoint_not_allowed"}),
    )
    version_response = {
        "api_version": "0.9.0",
        "features": {
            "observations": True,
            "mcp": True,
            "worker": True,
            "bank_config_api": True,
            "bank_llm_health": True,
            "file_upload_api": True,
            "document_export_api": True,
            "document_import_api": True,
            "audit_log": True,
            "llm_trace": True,
            "store_document_text": True,
        },
    }
    hindsight = SimpleNamespace(version=AsyncMock(return_value=version_response))
    monkeypatch.setattr(app_module.runtime, "policy", policy)
    monkeypatch.setattr(app_module.runtime, "hindsight", hindsight)

    monkeypatch.setattr(app_module.runtime, "allow_anonymous", False)
    auth_value = "route" + "r"
    monkeypatch.setattr(app_module.runtime, "router_token", auth_value)
    response = await app_module.dispatch("version", request("GET", "/version"))
    assert response.status_code == 401
    response = await app_module.dispatch(
        "version",
        request("GET", "/version", headers={"authorization": f"Bearer {auth_value}"}),
    )
    assert response.status_code == 200
    assert payload(response) == version_response
    assert response.headers["Deprecation"] == "true"
    hindsight.version.assert_awaited_once()

    monkeypatch.setattr(app_module.runtime, "allow_anonymous", True)
    monkeypatch.setattr(app_module.runtime, "router_token", None)
    response = await app_module.dispatch(
        "v1/default/banks/main/memories",
        request("POST", "/v1/default/banks/main/memories", body={"items": [{"content": "ok"}]}),
    )
    assert payload(response) == {"retained": True}
    assert "Deprecation" not in response.headers
    limits.assert_retain_bounds.assert_called_once()
    policy.retain.assert_awaited_once()

    response = await app_module.dispatch(
        "v1/default/banks/main/memories/recall",
        request(
            "POST",
            "/v1/default/banks/main/memories/recall",
            body={"query": "hello", "trace": False},
        ),
    )
    assert payload(response) == {"results": []}
    limits.assert_recall_bounds.assert_called_once()
    policy.recall.assert_awaited_once()

    response = await app_module.dispatch("missing", request("GET", "/missing"))
    assert response.status_code == 404
    assert payload(response)["error"] == "endpoint_not_allowed"

    monkeypatch.setattr(app_module.runtime, "allow_anonymous", False)
    response = await app_module.dispatch(
        "v1/default/banks/main/memories",
        request("POST", "/v1/default/banks/main/memories", body={"items": [{"content": "ok"}]}),
    )
    assert response.status_code == 401
    assert payload(response) == {
        "error": "unauthorized",
        "message": "authentication required",
    }

    monkeypatch.setattr(app_module.runtime, "router_token", auth_value)
    response = await app_module.dispatch(
        "v1/default/banks/main/memories",
        request(
            "POST",
            "/v1/default/banks/main/memories",
            headers={"authorization": f"Bearer {auth_value}"},
            body={"items": [{"content": "ok"}]},
        ),
    )
    assert payload(response) == {"retained": True}
    assert response.headers["Deprecation"] == "true"


@pytest.mark.asyncio
async def test_encoded_writer_segment_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    limits = SimpleNamespace(assert_retain_bounds=Mock(), assert_recall_bounds=Mock())
    policy = SimpleNamespace(
        limits=limits,
        retain=AsyncMock(return_value={"retained": True}),
        recall=AsyncMock(return_value={"results": []}),
        deny_endpoint=AsyncMock(return_value={"error": "endpoint_not_allowed"}),
    )
    monkeypatch.setattr(app_module.runtime, "policy", policy)

    request_value_6 = request(
        "POST",
        "/v1/default/banks/team%2Fwriter/memories",
        body={"items": [{"content": "ok"}]},
    )
    with pytest.raises(HttpError, match="encoded path separators are not allowed"):
        await app_module.dispatch(
            "unused",
            request_value_6,
        )
    policy.retain.assert_not_awaited()


@pytest.mark.asyncio
async def test_malformed_percent_encoding_falls_through_after_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = SimpleNamespace(
        deny_endpoint=AsyncMock(return_value={"error": "endpoint_not_allowed"})
    )
    monkeypatch.setattr(app_module.runtime, "policy", policy)
    response = await app_module.dispatch("unused", request("GET", "/bad%ZZ"))
    assert response.status_code == 404
    assert payload(response)["error"] == "endpoint_not_allowed"
    policy.deny_endpoint.assert_awaited_with("GET", "/bad%ZZ")


@pytest.mark.asyncio
async def test_denied_bank_path_ignores_malformed_writer_segment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = SimpleNamespace(
        registry=SimpleNamespace(writers={"main": object()}),
        deny_endpoint=AsyncMock(return_value={"error": "endpoint_not_allowed"}),
    )
    monkeypatch.setattr(app_module.runtime, "policy", policy)

    response = await app_module.dispatch("unused", request("GET", "/v1/default/banks/%ZZ/webhooks"))

    assert response.status_code == 404
    policy.deny_endpoint.assert_awaited_once_with("GET", "/v1/default/banks/%ZZ/webhooks")


@pytest.mark.asyncio
async def test_malformed_writer_segment_on_facade_route_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = SimpleNamespace(
        registry=SimpleNamespace(writers={"main": object()}),
        deny_endpoint=AsyncMock(return_value={"error": "endpoint_not_allowed"}),
    )
    monkeypatch.setattr(app_module.runtime, "policy", policy)

    request_value_7 = request("GET", "/v1/default/banks/%ZZ/stats")
    with pytest.raises(HttpError, match="malformed percent-encoding"):
        await app_module.dispatch("unused", request_value_7)
    policy.deny_endpoint.assert_not_awaited()


@pytest.mark.asyncio
async def test_admin_dispatch_all_routes_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    admin = SimpleNamespace(
        list_queue=AsyncMock(return_value={"items": []}),
        stats=AsyncMock(return_value={"total_items": 0}),
        cleanup=AsyncMock(return_value={"count": 0}),
        read_item=AsyncMock(return_value={"quarantine_id": "q"}),
        approve=AsyncMock(return_value={"approved": True}),
        reject=AsyncMock(return_value={"rejected": True}),
        postpone=AsyncMock(return_value={"postponed": True}),
    )
    monkeypatch.setattr(app_module.runtime, "admin", admin)
    auth = {"authorization": "Bearer admin"}
    actor = AdminActor(token_scope="legacy")  # noqa: S106 - label, not a secret

    response = await app_module.dispatch(
        "admin/quarantine/queue",
        request("GET", "/admin/quarantine/queue", headers=auth, query="limit=5&offset=1"),
    )
    assert payload(response) == {"items": []}
    assert response.headers["Deprecation"] == "true"
    admin.list_queue.assert_awaited_with(5, 1, None)
    request_value_8 = request("GET", "/admin/quarantine/queue", headers=auth, query="limit=x")
    with pytest.raises(HttpError) as invalid_int:
        await app_module.dispatch(
            "admin/quarantine/queue",
            request_value_8,
        )
    assert invalid_int.value.code == "invalid_query"
    request_value_9 = request("GET", "/admin/quarantine/queue", headers=auth, query="limit=0")
    with pytest.raises(HttpError):
        await app_module.dispatch(
            "admin/quarantine/queue",
            request_value_9,
        )
    request_value_10 = request(
        "GET",
        "/admin/quarantine/queue",
        headers=auth,
        query="limit=1&limit=2",
    )
    with pytest.raises(HttpError) as duplicate:
        await app_module.dispatch(
            "admin/quarantine/queue",
            request_value_10,
        )
    assert duplicate.value.code == "invalid_query"

    assert payload(
        await app_module.dispatch(
            "admin/quarantine/stats", request("GET", "/admin/quarantine/stats", headers=auth)
        )
    ) == {"total_items": 0}
    assert payload(
        await app_module.dispatch(
            "admin/quarantine/cleanup",
            request("POST", "/admin/quarantine/cleanup", headers=auth),
        )
    ) == {"count": 0}
    admin.cleanup.assert_awaited_with({}, actor)
    request_value_11 = request("POST", "/admin/quarantine/cleanup", headers=auth, body=[])
    with pytest.raises(HttpError):
        await app_module.dispatch(
            "admin/quarantine/cleanup",
            request_value_11,
        )

    assert (
        payload(
            await app_module.dispatch(
                "admin/quarantine/items/q",
                request("GET", "/admin/quarantine/items/q", headers=auth),
            )
        )["quarantine_id"]
        == "q"
    )
    assert (
        payload(
            await app_module.dispatch(
                "admin/quarantine/items/q/approve",
                request("POST", "/admin/quarantine/items/q/approve", headers=auth, body={}),
            )
        )["approved"]
        is True
    )
    admin.approve.assert_awaited_once_with("q", {}, actor)
    request_value_12 = request("POST", "/admin/quarantine/items/q/approve", headers=auth, body=[])
    with pytest.raises(HttpError):
        await app_module.dispatch(
            "admin/quarantine/items/q/approve",
            request_value_12,
        )
    assert (
        payload(
            await app_module.dispatch(
                "admin/quarantine/items/q/reject",
                request("POST", "/admin/quarantine/items/q/reject", headers=auth),
            )
        )["rejected"]
        is True
    )
    admin.reject.assert_awaited_once_with("q", actor, expected_sha256=None)
    assert (
        payload(
            await app_module.dispatch(
                "admin/quarantine/items/q/postpone",
                request("POST", "/admin/quarantine/items/q/postpone", headers=auth),
            )
        )["postponed"]
        is True
    )
    admin.postpone.assert_awaited_once_with("q", actor, expected_sha256=None)
    admin.reconcile = AsyncMock(return_value={"reconciled": True})
    assert (
        payload(
            await app_module.dispatch(
                "admin/quarantine/items/q/reconcile",
                request(
                    "POST",
                    "/admin/quarantine/items/q/reconcile",
                    headers=auth,
                    body={"action": "confirmed_not_applied"},
                ),
            )
        )["reconciled"]
        is True
    )
    admin.reconcile.assert_awaited_once_with("q", {"action": "confirmed_not_applied"}, actor)
    request_value_13 = request("POST", "/admin/quarantine/items/q/reconcile", headers=auth, body=[])
    with pytest.raises(HttpError):
        await app_module.dispatch(
            "admin/quarantine/items/q/reconcile",
            request_value_13,
        )
    response = await app_module.dispatch("admin/nope", request("GET", "/admin/nope", headers=auth))
    assert response.status_code == 404
    assert payload(response)["error"] == "admin_endpoint_not_found"

    response = await app_module.dispatch(
        "admin/quarantine/stats", request("GET", "/admin/quarantine/stats")
    )
    assert response.status_code == 401
    assert payload(response) == {
        "error": "unauthorized",
        "message": "authentication required",
    }


@pytest.mark.asyncio
async def test_lifespan_starts_and_stops_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    start = AsyncMock()
    stop = AsyncMock()
    start_scanner = Mock()
    shutdown_scanner = AsyncMock()
    monkeypatch.setattr(app_module.runtime, "start", start)
    monkeypatch.setattr(app_module.runtime, "stop", stop)
    monkeypatch.setattr(app_module, "start_scan_executor", start_scanner)
    monkeypatch.setattr(app_module, "shutdown_scan_executor_async", shutdown_scanner)
    async with app_module.lifespan(app_module.app):
        start.assert_awaited_once()
        start_scanner.assert_called_once_with(4)
    stop.assert_awaited_once()
    shutdown_scanner.assert_awaited_once_with()


@pytest.mark.asyncio
async def test_lifespan_cleans_up_runtime_when_scanner_start_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    start = AsyncMock()
    stop = AsyncMock()
    start_scanner = Mock(side_effect=RuntimeError("scanner unavailable"))
    shutdown_scanner = AsyncMock()
    monkeypatch.setattr(app_module.runtime, "start", start)
    monkeypatch.setattr(app_module.runtime, "stop", stop)
    monkeypatch.setattr(app_module, "start_scan_executor", start_scanner)
    monkeypatch.setattr(app_module, "shutdown_scan_executor_async", shutdown_scanner)

    with pytest.raises(RuntimeError, match="scanner unavailable"):
        async with app_module.lifespan(app_module.app):
            pass

    start.assert_awaited_once_with()
    start_scanner.assert_called_once_with(4)
    shutdown_scanner.assert_awaited_once_with()
    stop.assert_awaited_once_with()


@pytest.mark.asyncio
async def test_authentication_flood_stops_before_shared_storage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module.runtime, "allow_anonymous", False)
    monkeypatch.setattr(app_module.runtime, "auth_failure_max", 2)
    shared = app_module.runtime.auth_limiter.consume_many
    shared.side_effect = HttpError(429, "limited", "limited")
    for _ in range(10):
        request_value_17 = request("GET", "/v1/default/banks/main/memories")
        with pytest.raises(HttpError) as limited:
            await app_module._router_auth(request_value_17)
        assert limited.value.code == "auth_rate_limited"
    assert shared.await_count == 2
    app_module.runtime.auditor.persist.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", ["auth", "admin"])
async def test_rate_storage_failure_returns_retryable_unavailable(
    scope: str, caplog: pytest.LogCaptureFixture
) -> None:
    limiter = (
        app_module.runtime.auth_limiter if scope == "auth" else app_module.runtime.admin_limiter
    )
    limiter.consume_many.side_effect = OSError("storage offline")
    operation = (
        app_module._auth_failure_rate("router")
        if scope == "auth"
        else app_module._admin_rate("GET")
    )
    with pytest.raises(HttpError) as unavailable:
        await operation
    assert unavailable.value.status == 503
    assert unavailable.value.code == f"{scope}_rate_unavailable"
    assert unavailable.value.headers == {"retry-after": "1"}
    event = next(record for record in caplog.records if record.msg == unavailable.value.code)
    assert event.error_kind == "storage"
    assert event.http_status == 503


def test_json_depth_is_bounded_before_recursive_security_processing() -> None:
    value: object = "leaf"
    for _ in range(app_module._MAX_JSON_DEPTH + 1):
        value = [value]
    with pytest.raises(HttpError) as exc:
        app_module._assert_json_depth(value)
    assert exc.value.code == "json_too_deep"


@pytest.mark.asyncio
async def test_reconcile_is_unreachable_with_read_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        app_module.runtime,
        "admin_tokens",
        {"legacy": None, "read": "read", "review": "review", "cleanup": None},
    )
    monkeypatch.setattr(app_module.runtime, "admin", SimpleNamespace(reconcile=AsyncMock()))

    response = await app_module.dispatch(
        "admin/quarantine/items/q/reconcile",
        request(
            "POST",
            "/admin/quarantine/items/q/reconcile",
            headers={"authorization": "Bearer read"},
            body={"action": "confirmed_not_applied"},
        ),
    )

    assert response.status_code == 401
    app_module.runtime.admin.reconcile.assert_not_awaited()


@pytest.mark.asyncio
async def test_admin_mutation_actor_reflects_matched_token_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        app_module.runtime,
        "admin_tokens",
        {"legacy": None, "read": "read", "review": "review", "cleanup": "clean"},
    )
    admin = SimpleNamespace(
        postpone=AsyncMock(return_value={"postponed": True}),
        cleanup=AsyncMock(return_value={"count": 0}),
    )
    monkeypatch.setattr(app_module.runtime, "admin", admin)

    response = await app_module.dispatch(
        "admin/quarantine/items/q/postpone",
        request(
            "POST",
            "/admin/quarantine/items/q/postpone",
            headers={"authorization": "Bearer review"},
        ),
    )
    assert response.status_code == 200
    assert "Deprecation" not in response.headers
    admin.postpone.assert_awaited_once_with(
        "q",
        AdminActor(token_scope="review"),  # noqa: S106 - label, not a secret
        expected_sha256=None,
    )

    response = await app_module.dispatch(
        "admin/quarantine/cleanup",
        request(
            "POST",
            "/admin/quarantine/cleanup",
            headers={"authorization": "Bearer clean"},
        ),
    )
    assert response.status_code == 200
    admin.cleanup.assert_awaited_once_with({}, AdminActor(token_scope="cleanup"))  # noqa: S106 - label, not a secret


@pytest.mark.asyncio
async def test_authorized_admin_without_matching_token_slot_fails_loud(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_slot(authorization: str | None, scope: str, tokens: dict[str, str | None]) -> str | None:
        return None

    monkeypatch.setattr(app_module, "admin_token_scope", no_slot)
    monkeypatch.setattr(app_module.runtime, "admin", SimpleNamespace(postpone=AsyncMock()))

    request_value_14 = request(
        "POST",
        "/admin/quarantine/items/q/postpone",
        headers={"authorization": "Bearer admin"},
    )
    with pytest.raises(RuntimeError, match="authorized without a matching admin token slot"):
        await app_module.dispatch(
            "admin/quarantine/items/q/postpone",
            request_value_14,
        )
    app_module.runtime.admin.postpone.assert_not_awaited()


@pytest.mark.parametrize("action", ["reject", "postpone"])
async def test_admin_review_action_parses_optional_hash(
    action: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    mutation = AsyncMock(return_value={"ok": True})
    monkeypatch.setattr(app_module.runtime, "admin", SimpleNamespace(**{action: mutation}))
    path = f"/admin/quarantine/items/q/{action}"
    headers = {"authorization": "Bearer admin"}
    response = await app_module.dispatch(
        path.lstrip("/"), request("POST", path, headers=headers, body={"expected_sha256": "hash"})
    )
    assert response.status_code == 200
    assert mutation.await_args.kwargs == {"expected_sha256": "hash"}

    for body in ({"expected_sha256": None}, {"expected_sha256": ""}, {"expected_sha256": 1}, []):
        lstrip_value = path.lstrip("/")
        request_value = request("POST", path, headers=headers, body=body)
        with pytest.raises(HttpError) as invalid:
            await app_module.dispatch(lstrip_value, request_value)
        assert invalid.value.status == 400
    assert mutation.await_count == 1


@pytest.mark.asyncio
async def test_mis_scoped_valid_admin_token_is_logged_and_rate_limited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/admin/x",
            "headers": [(b"authorization", b"Bearer read")],
        }
    )
    monkeypatch.setattr(
        app_module.runtime,
        "admin_tokens",
        {"legacy": None, "read": "read", "review": "review", "cleanup": "cleanup"},
    )
    failure_rate = AsyncMock()
    auditor = SimpleNamespace(log_failure=Mock(), persist=AsyncMock())
    monkeypatch.setattr(app_module, "_auth_failure_rate", failure_rate)
    monkeypatch.setattr(app_module.runtime, "auditor", auditor)
    assert await app_module._admin_auth(request, "review") is False
    auditor.log_failure.assert_called_once_with("admin")
    failure_rate.assert_awaited_once_with("admin")
    auditor.persist.assert_not_awaited()


@pytest.mark.asyncio
async def test_dispatch_auth_precedes_malformed_path_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module.runtime, "allow_anonymous", False)
    router_token = "sec" + "ret"
    monkeypatch.setattr(app_module.runtime, "router_token", router_token)
    monkeypatch.setattr(
        app_module.runtime, "auditor", SimpleNamespace(log_failure=Mock(), persist=AsyncMock())
    )
    monkeypatch.setattr(
        app_module.runtime,
        "policy",
        SimpleNamespace(deny_endpoint=AsyncMock(return_value={"error": "endpoint_not_allowed"})),
    )
    response = await app_module.dispatch("unused", request("GET", "/bad%ZZ"))
    assert response.status_code == 401

    monkeypatch.setattr(app_module.runtime, "router_token", None)
    monkeypatch.setattr(app_module.runtime, "allow_anonymous", True)
    response = await app_module.dispatch("unused", request("GET", "/bad%ZZ"))
    assert response.status_code == 404
    app_module.runtime.policy.deny_endpoint.assert_awaited_with("GET", "/bad%ZZ")


@pytest.mark.asyncio
async def test_dot_segments_and_trace_reach_normalized_deny_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module.runtime, "allow_anonymous", True)
    policy = SimpleNamespace(
        limits=SimpleNamespace(assert_retain_bounds=Mock(), assert_recall_bounds=Mock()),
        deny_endpoint=AsyncMock(return_value={"error": "endpoint_not_allowed"}),
    )
    monkeypatch.setattr(app_module.runtime, "policy", policy)
    response = await app_module.dispatch("unused", request("TRACE", "/a/../blocked"))
    assert response.status_code == 404
    policy.deny_endpoint.assert_awaited_with("TRACE", "/blocked")


def test_matched_segment_decode_remains_strict() -> None:
    with pytest.raises(HttpError, match="malformed percent-encoding"):
        app_module._decode_path_segment("bad%ZZ")
    with pytest.raises(HttpError, match="malformed percent-encoding"):
        app_module._decode_path_segment("%FF")
    with pytest.raises(HttpError, match="dot path segments are not allowed"):
        app_module._decode_path_segment("%252e%252e")
    with pytest.raises(HttpError, match="dot path segments are not allowed"):
        app_module._decode_path_segment("%25252e%25252e")
    with pytest.raises(HttpError, match="dot path segments are not allowed"):
        app_module._decode_path_segment("%2525252e%2525252e")
    assert app_module._decode_path_segment("%25FF") == "%FF"
    assert app_module._decode_path_segment("item%252ename") == "item%2ename"
    over_encoded = "%2eitem"
    for _ in range(10):
        over_encoded = quote(over_encoded, safe="")
    with pytest.raises(HttpError, match="excessive nested encoding"):
        app_module._decode_path_segment(over_encoded)
    max_depth_dot = "%2e"
    for _ in range(8):
        max_depth_dot = quote(max_depth_dot, safe="")
    with pytest.raises(HttpError, match="dot path segments are not allowed"):
        app_module._decode_path_segment(max_depth_dot)
    assert _MAX_PATH_PROBE_DECODES == 8


def test_trailing_dot_segment_preserves_trailing_slash() -> None:
    assert _normalize_dot_segments("/a/.") == "/a/"
    assert _normalize_dot_segments("/a/%2e") == "/a/"
    assert _normalize_dot_segments("/a/./b") == "/a/b"
    assert _normalize_dot_segments("/a/b/..") == "/a/"
    assert _normalize_dot_segments("/..") == "/"
    assert _normalize_dot_segments("../a") == "a"


def _review_resolver() -> PrincipalResolver:
    registry = PrincipalRegistry.model_validate(
        {
            "principals": {
                "agent-reviewer": {
                    "keys": [
                        {
                            "id": "review-1",
                            "sha256": hashlib.sha256(b"ab" * 32).hexdigest(),
                            "created_at": "2026-09-01T00:00:00Z",
                        }
                    ],
                    "grants": [{"bank": "bank-a", "scopes": ["quarantine.review"]}],
                },
                "agent-plain": {
                    "keys": [
                        {
                            "id": "plain-1",
                            "sha256": hashlib.sha256(b"cd" * 32).hexdigest(),
                            "created_at": "2026-09-01T00:00:00Z",
                        }
                    ],
                    "grants": [{"bank": "bank-a", "scopes": ["bank.list"]}],
                },
            }
        }
    )
    return PrincipalResolver(registry)


@pytest.mark.asyncio
async def test_principal_review_scope_lists_grant_scoped_metadata_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module.runtime, "principal_resolver", _review_resolver())
    monkeypatch.setattr(
        app_module.runtime, "principal_limiter", SimpleNamespace(consume_many=AsyncMock())
    )
    admin = SimpleNamespace(
        list_queue=AsyncMock(return_value={"items": [], "total": 0}),
        bank_stats=AsyncMock(return_value={"banks": []}),
    )
    monkeypatch.setattr(app_module.runtime, "admin", admin)
    auth = {"authorization": "Bearer mr_review-1_" + "ab" * 32}

    response = await app_module.dispatch(
        "admin/quarantine/queue", request("GET", "/admin/quarantine/queue", headers=auth)
    )
    assert response.status_code == 200
    assert payload(response) == {"items": [], "total": 0}
    assert "encrypted" not in payload(response)
    filter_ = admin.list_queue.await_args.args[2]
    assert filter_.bank_ids == ("bank-a",)

    response = await app_module.dispatch(
        "admin/quarantine/queue",
        request("GET", "/admin/quarantine/queue", headers=auth, query="bank_id=bank-a"),
    )
    assert response.status_code == 200
    assert admin.list_queue.await_args.args[2].bank_ids == ("bank-a",)

    request_value_15 = request(
        "GET", "/admin/quarantine/queue", headers=auth, query="bank_id=bank-b"
    )
    with pytest.raises(HttpError) as denied:
        await app_module.dispatch(
            "admin/quarantine/queue",
            request_value_15,
        )
    assert denied.value.status == 403
    assert denied.value.code == "authorization_denied"

    response = await app_module.dispatch(
        "admin/quarantine/stats", request("GET", "/admin/quarantine/stats", headers=auth)
    )
    assert response.status_code == 200
    assert payload(response) == {"banks": []}
    admin.bank_stats.assert_awaited_once()
    assert admin.bank_stats.await_args.args[0] == ("bank-a",)


@pytest.mark.asyncio
async def test_principal_review_scope_never_reaches_ciphertext_or_review_actions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module.runtime, "principal_resolver", _review_resolver())
    monkeypatch.setattr(
        app_module.runtime, "principal_limiter", SimpleNamespace(consume_many=AsyncMock())
    )
    monkeypatch.setattr(
        app_module.runtime,
        "admin",
        SimpleNamespace(read_item=AsyncMock(), approve=AsyncMock(), cleanup=AsyncMock()),
    )
    auth = {"authorization": "Bearer mr_review-1_" + "ab" * 32}

    for method, path in (
        ("GET", "/admin/quarantine/items/q_abc"),
        ("POST", "/admin/quarantine/items/q_abc/approve"),
        ("POST", "/admin/quarantine/items/q_abc/reject"),
        ("POST", "/admin/quarantine/items/q_abc/postpone"),
        ("POST", "/admin/quarantine/items/q_abc/reconcile"),
        ("POST", "/admin/quarantine/cleanup"),
    ):
        response = await app_module.dispatch("x", request(method, path, headers=auth))
        assert response.status_code == 401, (method, path)
    app_module.runtime.admin.read_item.assert_not_awaited()
    app_module.runtime.admin.approve.assert_not_awaited()
    app_module.runtime.admin.cleanup.assert_not_awaited()

    no_grant = {"authorization": "Bearer mr_plain-1_" + "cd" * 32}
    request_value_16 = request("GET", "/admin/quarantine/queue", headers=no_grant)
    with pytest.raises(HttpError) as denied:
        await app_module.dispatch("admin/quarantine/queue", request_value_16)
    assert denied.value.status == 403
    assert denied.value.code == "authorization_denied"

    response = await app_module.dispatch(
        "admin/quarantine/queue",
        request(
            "GET",
            "/admin/quarantine/queue",
            headers={"authorization": "Bearer mr_review-1_" + "ef" * 32},
        ),
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_queue_filter_validation_and_passthrough(monkeypatch: pytest.MonkeyPatch) -> None:
    admin = SimpleNamespace(list_queue=AsyncMock(return_value={"items": [], "total": 0}))
    monkeypatch.setattr(app_module.runtime, "admin", admin)
    auth = {"authorization": "Bearer admin"}

    for query in ("kind=bogus", "status=bogus", "bank_id=a&bank_id=b"):
        request_value_18 = request("GET", "/admin/quarantine/queue", headers=auth, query=query)
        with pytest.raises(HttpError) as invalid:
            await app_module.dispatch(
                "admin/quarantine/queue",
                request_value_18,
            )
        assert invalid.value.code == "invalid_query", query

    response = await app_module.dispatch(
        "admin/quarantine/queue",
        request(
            "GET",
            "/admin/quarantine/queue",
            headers=auth,
            query="bank_id=bank-a&writer_id=w1&principal_id=p1&kind=retain_request&status=pending",
        ),
    )
    assert response.status_code == 200
    filter_ = admin.list_queue.await_args.args[2]
    assert filter_ is not None
    assert (
        filter_.bank_id,
        filter_.writer_id,
        filter_.principal_id,
        filter_.kind,
        filter_.status,
    ) == ("bank-a", "w1", "p1", "retain_request", "pending")
