from __future__ import annotations

import hashlib
import hmac
import logging
from typing import Any

from . import metrics
from .logging import log_event
from .observability import current_request_id
from .principals import Authentication
from .timestamps import iso_now

logger = logging.getLogger(__name__)


def bearer_matches(authorization: str | None, token: str | None) -> bool:
    if not authorization or not token:
        return False
    presented = hashlib.sha256(authorization.encode()).digest()
    expected = hashlib.sha256(f"Bearer {token}".encode()).digest()
    return hmac.compare_digest(presented, expected)


def router_authorized(authorization: str | None, token: str | None, allow_anonymous: bool) -> bool:
    return bearer_matches(authorization, token) if token else allow_anonymous


# The token slots that each admin scope accepts, after the legacy token. A review token
# decides quarantine items: it cannot make or change an agent.
_SCOPE_SLOTS = {
    "read": ("read", "review"),
    "review": ("review",),
    "cleanup": ("cleanup",),
    "principals": ("principals",),
}


def _admin_slot_candidates(
    scope: str, tokens: dict[str, str | None]
) -> list[tuple[str, str | None]]:
    slots = ("legacy", *_SCOPE_SLOTS.get(scope, ()))
    return [(slot, tokens.get(slot)) for slot in slots]


def admin_authorized(authorization: str | None, scope: str, tokens: dict[str, str | None]) -> bool:
    return any(
        bearer_matches(authorization, token)
        for _, token in _admin_slot_candidates(scope, tokens)
        if token
    )


def admin_token_scope(
    authorization: str | None, scope: str, tokens: dict[str, str | None]
) -> str | None:
    return next(
        (
            slot
            for slot, token in _admin_slot_candidates(scope, tokens)
            if bearer_matches(authorization, token)
        ),
        None,
    )


def admin_token_recognized(authorization: str | None, tokens: dict[str, str | None]) -> bool:
    return any(bearer_matches(authorization, token) for token in tokens.values() if token)


class AuthFailureAuditor:
    def __init__(self, store: Any) -> None:
        self.store = store

    def log_failure(self, route_class: str | None = None, *, reason: str | None = None) -> None:
        metrics.record_auth_failure(route_class or "unmatched")
        log_event(
            logger,
            "warning",
            "authentication_failed",
            request_id=current_request_id(),
            operation="authenticate",
            error_kind="invalid-credentials",
            http_status=401,
            outcome="failed",
            route_class=route_class or "unmatched",
            reason=reason,
        )

    async def persist(
        self,
        route_group: str,
        route_class: str | None = None,
        *,
        presented: Authentication | None = None,
    ) -> None:
        # A token that names a registered key gets its own record, with the key and its state.
        key_id = presented.key_id if presented is not None else None
        token = (
            {
                "token_key_id": key_id,
                "principal": presented.principal_id,
                "token_status": presented.status,
            }
            if presented is not None and key_id is not None
            else {}
        )
        try:
            await self.store.put(
                {
                    "timestamp": iso_now(),
                    "kind": "security_event",
                    "reason": "auth_failed",
                    "source": "http",
                    "dedupeKey": f"auth_failed:{route_group}" + (f":{key_id}" if key_id else ""),
                    "payload": {"action": "auth_failed", "route_group": route_group, **token},
                }
            )
        except Exception as exc:
            log_event(
                logger,
                "error",
                "authentication_audit_failed",
                error=exc,
                request_id=current_request_id(),
                operation="security_audit",
                error_kind="unexpected",
                reason="auth-failed",
                outcome="failed",
                route_class=route_class or "unmatched",
            )
