from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from memory_router.errors import HttpError
from memory_router.facade_routes import facade_route
from memory_router.limits import HindsightLimitConfig, HindsightLimits
from memory_router.openclaw import OpenClawFacade


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"query": "x" * 17, "max_tokens": 1}, "recall_query_too_large"),
        ({"query": "safe query", "max_tokens": 33}, "recall_max_tokens_exceeded"),
    ],
)
@pytest.mark.asyncio
async def test_reflect_enforces_recall_bounds_before_quota_or_hindsight(
    body: dict[str, object], code: str
) -> None:
    limiter = SimpleNamespace(consume_many=AsyncMock())
    limits = HindsightLimits(
        HindsightLimitConfig(max_recall_query_bytes=16, max_recall_max_tokens=32), limiter
    )
    hindsight = SimpleNamespace(openclaw_request=AsyncMock())
    policy = SimpleNamespace(
        registry=SimpleNamespace(
            writers={
                "openclaw": SimpleNamespace(
                    write_bank="physical-main", read_banks=["physical-main"]
                )
            }
        ),
        hindsight=hindsight,
        limits=limits,
        capture_blocked_content=AsyncMock(),
        blocked_content_allowed=AsyncMock(return_value=False),
        quarantine_security_event=AsyncMock(),
    )

    open_claw_facade = OpenClawFacade(policy)
    route = facade_route("POST", "reflect")
    with pytest.raises(HttpError) as blocked:
        await open_claw_facade.forward(
            route=route,
            writer_id="openclaw",
            params={},
            body=body,
        )

    assert blocked.value.status == 413
    assert blocked.value.code == code
    hindsight.openclaw_request.assert_not_awaited()
    limiter.consume_many.assert_not_awaited()
