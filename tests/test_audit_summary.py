from __future__ import annotations

from typing import Any

import pytest

from memory_router.audit_summary import security_audit_summary
from memory_router.request_client import RequestClient


@pytest.mark.parametrize(
    ("reason", "payload", "expected"),
    [
        ("auth_failed", {"route_group": "router"}, "Authentication failed: router"),
        ("auth_failed", {"route_group": "admin"}, "Authentication failed: admin"),
        ("auth_failed", {"route_group": "secret\nvalue"}, "Authentication failed: unmatched"),
        (
            "denied_endpoint",
            {
                "method": "delete",
                "path": "/v1/default/banks/private/documents/private-id?key=secret",
            },
            "Denied: DELETE /v1/default/banks/{bank_id}/documents/{document_id}",
        ),
        (
            "denied_endpoint",
            {"method": "GET\nsecret", "path": "/secret/" + "x" * 5000},
            "Denied: OTHER /unmatched",
        ),
        (
            "denied_endpoint",
            {"method": "get", "path": "/admin/private-token?secret=value"},
            "Denied: GET /admin/{unmatched}",
        ),
        (
            "denied_endpoint",
            {"method": "get", "path": "/v1/default/banks/private/private-token"},
            "Denied: GET /v1/default/banks/{bank_id}/{unmatched}",
        ),
        ("denied_endpoint", {"method": "get", "path": "/metrics"}, "Denied: GET /metrics"),
        (
            "unknown_api_writer",
            {"method": "post", "resource": "reflect", "body": "secret"},
            "Unknown writer: writer; POST reflect",
        ),
        (
            "unknown_api_writer",
            {"method": "get", "resource": "private-token"},
            "Unknown writer: writer; GET unmatched",
        ),
    ],
)
def test_audit_summaries_only_show_bounded_route_metadata(
    reason: str, payload: dict[str, Any], expected: str
) -> None:
    assert (
        security_audit_summary(
            {"kind": "security_event", "reason": reason, "writerId": "writer", "payload": payload}
        )
        == expected
    )


def test_unsafe_writer_labels_use_a_digest() -> None:
    summary = security_audit_summary(
        {
            "kind": "security_event",
            "reason": "unknown_api_writer",
            "writerId": "secret\n" * 1000,
            "payload": {"method": "GET", "resource": ""},
        }
    )
    assert summary is not None
    assert summary.startswith("Unknown writer: sha256:")
    assert "secret" not in summary
    assert len(summary) < 100


@pytest.mark.parametrize(
    "reason",
    [
        "recalled_memory_too_large",
        "recall_request_too_large",
        "recalled_suspicious_aggregate",
        "suspicious_provider_response",
    ],
)
def test_content_audit_reasons_do_not_expose_payload_summaries(reason: str) -> None:
    assert (
        security_audit_summary(
            {"kind": "security_event", "reason": reason, "payload": {"content": "secret"}}
        )
        is None
    )


def test_review_payload_cannot_supply_a_plaintext_summary() -> None:
    assert (
        security_audit_summary(
            {
                "kind": "blocked_content",
                "reason": "auth_failed",
                "payload": {"route_group": "router"},
            }
        )
        is None
    )
    assert (
        security_audit_summary(
            {"kind": "security_event", "reason": "auth_failed", "payload": "secret"}
        )
        is None
    )


CLIENT = RequestClient(
    method="GET",
    path="/v1/default/banks/{id}/{id}",
    user_agent="hindsight-coding-agents/0.8.28",
    network="tailnet",
)


def _event(reason: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "security_event", "reason": reason, "writerId": "writer", "payload": payload}


def test_summary_names_the_client_and_the_network() -> None:
    assert security_audit_summary(_event("auth_failed", {"route_group": "router"}), CLIENT) == (
        "Authentication failed: router; GET /v1/default/banks/{id}/{id}; "
        "client hindsight-coding-agents/0.8.28; network tailnet"
    )


def test_denied_unmatched_route_shows_the_masked_path() -> None:
    event = _event("denied_endpoint", {"method": "GET", "path": "/v1/default/banks/{bank_id}/x"})
    assert security_audit_summary(event, CLIENT) == (
        "Denied: GET /v1/default/banks/{id}/{id}; "
        "client hindsight-coding-agents/0.8.28; network tailnet"
    )
    matched = _event("denied_endpoint", {"method": "DELETE", "path": "/v1/default/banks/b/stats"})
    assert security_audit_summary(matched, CLIENT) == (
        "Denied: DELETE /v1/default/banks/{bank_id}/stats; "
        "client hindsight-coding-agents/0.8.28; network tailnet"
    )


@pytest.mark.parametrize(
    ("status", "text"),
    [
        ("revoked", "token key key1 of claude-code is revoked"),
        ("expired", "token key key1 of claude-code is expired"),
        ("wrong-secret", "token key key1 of claude-code has a wrong secret"),
    ],
)
def test_failed_token_names_its_registered_key(status: str, text: str) -> None:
    payload = {
        "route_group": "router",
        "token_key_id": "key1",
        "principal": "claude-code",
        "token_status": status,
    }
    assert security_audit_summary(_event("auth_failed", payload)) == (
        f"Authentication failed: router; {text}"
    )


@pytest.mark.parametrize(
    "token",
    [
        {"token_key_id": "key\n1", "principal": "claude-code", "token_status": "revoked"},
        {"token_key_id": "key1", "principal": "secret value", "token_status": "revoked"},
        {"token_key_id": "key1", "principal": "claude-code", "token_status": "unknown-key"},
        {"token_key_id": "key1", "token_status": "revoked"},
    ],
)
def test_unsafe_token_context_is_not_shown(token: dict[str, str]) -> None:
    event = _event("auth_failed", {"route_group": "router", **token})
    assert security_audit_summary(event) == "Authentication failed: router"


def test_summary_is_bounded() -> None:
    client = RequestClient("GET", "/" + "/".join(["{id}"] * 200), "curl/8.5.0", "other")
    summary = security_audit_summary(_event("auth_failed", {"route_group": "router"}), client)
    assert summary is not None
    assert len(summary) == 256


def test_legacy_unknown_writer_code_keeps_its_summary() -> None:
    event = _event("openclaw_unknown_writer", {"method": "post", "resource": "reflect"})
    assert security_audit_summary(event) == "Unknown writer: writer; POST reflect"


def test_failed_token_summary_accepts_the_longest_principal_and_key() -> None:
    payload = {
        "route_group": "router",
        "token_key_id": "k" * 64,
        "principal": "p" * 128,
        "token_status": "expired",
    }
    summary = security_audit_summary(_event("auth_failed", payload))
    assert (
        summary == f"Authentication failed: router; token key {'k' * 64} of {'p' * 128} is expired"
    )
    payload["principal"] = "p" * 129
    assert security_audit_summary(_event("auth_failed", payload)) == "Authentication failed: router"
