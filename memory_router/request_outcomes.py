from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .logging import log_event
from .logging_contract import sanitize_output_field
from .observability import current_duration_ms, current_request_id

logger = logging.getLogger(__name__)
_STATUS_ERROR_CODES = {401: "unauthorized", 404: "not_found", 503: "service_unavailable"}


@dataclass(slots=True)
class RequestOutcome:
    principal: str | None = None
    bank: str | None = None
    body_bytes: int | None = None
    error_code: str | None = None
    response_started: bool = False

    def fields(self, request: Request, status: int) -> dict[str, str | int | float | None]:
        error_code = sanitize_output_field("error_code", self.error_code)
        if not isinstance(error_code, str):
            error_code = _STATUS_ERROR_CODES.get(status, f"http_{status}")
        return {
            "request_id": current_request_id(),
            "operation": "request",
            "request_method": request.method,
            "http_status": status,
            "outcome": "failed",
            "request_duration_ms": current_duration_ms(),
            "principal": self.principal,
            "bank": self.bank,
            "error_code": error_code,
            "body_bytes": self.body_bytes,
        }


def request_outcome(scope: Scope) -> RequestOutcome:
    state = scope.setdefault("state", {})
    outcome = state.get("request_outcome")
    if not isinstance(outcome, RequestOutcome):
        outcome = RequestOutcome()
        state["request_outcome"] = outcome
    return outcome


class RejectionResponse(JSONResponse):
    def __init__(
        self,
        content: object,
        *,
        status_code: int,
        error_code: str,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(content, status_code=status_code, headers=headers)
        self.error_code = error_code

    def render(self, content: object) -> bytes:
        # The probe cache replays already serialized JSON bytes.
        return content if isinstance(content, bytes) else super().render(content)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        request_outcome(scope).error_code = self.error_code
        await super().__call__(scope, receive, send)


class RequestOutcomeMiddleware:
    def __init__(self, app: ASGIApp, *, route_class: Callable[[Request], str]) -> None:
        self.app = app
        self.route_class = route_class

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        outcome = request_outcome(scope)
        received = 0

        async def measure_body() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if not message.get("more_body", False):
                    outcome.body_bytes = received
            return message

        async def observe_status(message: Message) -> None:
            if message["type"] == "http.response.start" and not outcome.response_started:
                outcome.response_started = True
                status = message["status"]
                if status >= 400:
                    request = Request(scope)
                    log_event(
                        logger,
                        "warning",
                        "request_rejected",
                        route_class=self.route_class(request),
                        **outcome.fields(request, status),
                    )
            await send(message)

        await self.app(scope, measure_body, observe_status)
