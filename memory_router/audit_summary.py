from __future__ import annotations

import re
from typing import Any

from .canonical import sha256_hex
from .dedupe import security_event_dedupe_key
from .envelope import UNKNOWN_API_WRITER_REASONS
from .facade_routes import FACADE_ROUTES
from .request_client import RequestClient

_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"}
)
_RESOURCES = frozenset(route.resource for route in FACADE_ROUTES)
_STATIC_ROUTES = frozenset(
    {
        "/health",
        "/health/live",
        "/health/ready",
        "/ready",
        "/version",
        "/metrics",
        "/v1/default/banks",
    }
)


def normalized_method(value: object) -> str:
    method = value.upper() if isinstance(value, str) else ""
    return method if method in _METHODS else "OTHER"


def normalized_route(value: object) -> str:
    if not isinstance(value, str) or len(value) > 4096:
        return "/unmatched"
    path = value.split("?", 1)[0].split("#", 1)[0]
    if path in _STATIC_ROUTES:
        return path
    for route in FACADE_ROUTES:
        if route.pattern.fullmatch(path):
            suffix = f"/{route.template}" if route.template else ""
            return f"/v1/default/banks/{{bank_id}}{suffix}"
    if path.startswith("/admin/"):
        return "/admin/{unmatched}"
    if path.startswith("/v1/default/banks/"):
        return "/v1/default/banks/{bank_id}/{unmatched}"
    return "/unmatched"


def denied_endpoint_group(method: str, path: str, client: RequestClient | None) -> str:
    """One record for each method, route template and, for a known writer, client family."""
    return security_event_dedupe_key(
        normalized_method(method),
        normalized_route(path),
        client.user_agent if client is not None else None,
    )


_TOKEN_STATES = {
    "wrong-secret": "has a wrong secret",
    "expired": "is expired",
    "revoked": "is revoked",
}
# The same shapes as KEY_ID_PATTERN and PRINCIPAL_ID_PATTERN in principals.py.
_KEY_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_PRINCIPAL_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
MAX_AUDIT_SUMMARY = 256


def _presented_token(payload: dict[str, Any]) -> str | None:
    """The registered key behind a failed token, so a stale client token is easy to find."""
    key_id, principal = payload.get("token_key_id"), payload.get("principal")
    state = _TOKEN_STATES.get(str(payload.get("token_status")))
    if not isinstance(key_id, str) or not isinstance(principal, str) or state is None:
        return None
    if not _KEY_ID.fullmatch(key_id) or not _PRINCIPAL_ID.fullmatch(principal):
        return None
    return f"token key {key_id} of {principal} {state}"


def _auth_failed_summary(payload: dict[str, Any], client: RequestClient | None) -> str:
    group = payload.get("route_group")
    parts = [
        f"Authentication failed: {group if group in ('router', 'admin') else 'unmatched'}",
        _presented_token(payload),
        f"{client.method} {client.path}" if client is not None else None,
    ]
    return "; ".join(part for part in parts if part)


def _denied_endpoint_summary(payload: dict[str, Any], client: RequestClient | None) -> str:
    route = normalized_route(payload.get("path"))
    # A route template names the endpoint. Without one, the masked path shows its shape.
    if client is not None and "unmatched" in route:
        route = client.path
    return f"Denied: {normalized_method(payload.get('method'))} {route}"


def _unknown_writer_summary(item: dict[str, Any]) -> str:
    payload = item["payload"]
    writer = item.get("writerId")
    if not isinstance(writer, str):
        label = "unknown"
    elif re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", writer):
        label = writer
    else:
        label = f"sha256:{sha256_hex(writer)[:16]}"
    resource = payload.get("resource")
    resource = resource if isinstance(resource, str) and resource in _RESOURCES else "unmatched"
    return (
        f"Unknown writer: {label}; {normalized_method(payload.get('method'))} {resource or 'bank'}"
    )


def _event_summary(item: dict[str, Any], client: RequestClient | None) -> str | None:
    reason = item.get("reason")
    if reason == "auth_failed":
        return _auth_failed_summary(item["payload"], client)
    if reason == "denied_endpoint":
        return _denied_endpoint_summary(item["payload"], client)
    if reason in UNKNOWN_API_WRITER_REASONS:
        return _unknown_writer_summary(item)
    return None


def security_audit_summary(item: dict[str, Any], client: RequestClient | None = None) -> str | None:
    """Bounded plaintext context for a security event. It holds no token, body, or identifier."""
    if item.get("kind") != "security_event" or not isinstance(item.get("payload"), dict):
        return None
    summary = _event_summary(item, client)
    if summary is None:
        return None
    if client is not None:
        summary = f"{summary}; client {client.user_agent}; network {client.network}"
    return summary[:MAX_AUDIT_SUMMARY]
