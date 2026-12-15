"""Owner review of quarantine (#1249): a person reviews the items of their banks.

The routes are below `/v1/owner/quarantine`. Each route first reads the banks of the
person: each bank that they made, and each bank that the registry assigns to them with
`owner`. An item of a different bank gives the same 404 as an unknown item.
A decision uses the review service of the central admin with the person as the actor,
so the checks of the decision and its audit record are the same.

An owner cannot approve blocked content: that approval makes a finding exception for
each bank. In hardware-key mode a decision must have an assertion of an enrolled
security key. These routes cannot take one, so they give only metadata in that mode.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from starlette.datastructures import QueryParams

from .admin import AdminActor, QuarantineAdminService
from .errors import HttpError
from .hardware_key import HardwareKeyService
from .principals import PrincipalSession
from .repository import parse_queue_filter, parse_queue_page

PREFIX = "/v1/owner/quarantine"
QUEUE_PATH = PREFIX + "/queue"
STATS_PATH = PREFIX + "/stats"
ITEM_PATH = re.compile(
    r"/v1/owner/quarantine/items/(q_[0-9A-Za-z]{1,64}_[0-9a-f]{16})"
    r"(?:/(approve|reject|postpone))?"
)


def _item_not_found() -> HttpError:
    return HttpError(404, "quarantine_not_found", "quarantine item not found")


def _expected_sha256(body: dict[str, Any]) -> str | None:
    if "expected_sha256" not in body:
        return None
    value = body["expected_sha256"]
    if not isinstance(value, str) or not value:
        raise HttpError(400, "invalid_request", "expected_sha256 must be a non-empty string")
    return value


@dataclass(frozen=True, slots=True)
class OwnerReview:
    admin: QuarantineAdminService
    # False in hardware-key mode.
    decisions: bool

    async def queue(self, params: QueryParams, banks: tuple[str, ...]) -> dict[str, Any]:
        limit, offset = parse_queue_page(params)
        requested = params.get("bank_id")
        if requested is not None:
            # A bank of a different person gives an empty list, as an unknown bank does.
            banks = (requested,) if requested in banks else ()
        filter_ = parse_queue_filter(params).with_bank_scope(banks)
        return await self.admin.list_queue(limit, offset, filter_)

    async def stats(self, banks: tuple[str, ...]) -> dict[str, Any]:
        return await self.admin.bank_stats(banks)

    async def _owned(self, quarantine_id: str, banks: tuple[str, ...]) -> dict[str, Any]:
        item = await self.admin.repository.get(quarantine_id)
        if item is None or item.get("bank_id") not in banks:
            raise _item_not_found()
        # A reject of a recalled memory changes its source bank.
        if item.get("source_bank") not in (None, *banks):
            raise _item_not_found()
        return dict(item)

    async def item(self, quarantine_id: str, banks: tuple[str, ...]) -> dict[str, Any]:
        await self._owned(quarantine_id, banks)
        read = await self.admin.read_item(quarantine_id)
        # The ciphertext is of use only to a person who can make a decision here.
        return read if self.decisions else {"record": read["record"]}

    async def decide(
        self,
        action: str,
        quarantine_id: str,
        body: dict[str, Any],
        banks: tuple[str, ...],
        session: PrincipalSession,
    ) -> dict[str, Any]:
        if not self.decisions:
            raise HttpError(
                403,
                "security_key_required",
                "a decision must have a security key: use the review console",
            )
        item = await self._owned(quarantine_id, banks)
        actor = AdminActor(principal=session.principal_id, token_key_id=session.key_id)
        if action == "approve":
            if item["kind"] == "blocked_content":
                raise HttpError(
                    403,
                    "owner_review_not_allowed",
                    "only the central admin can approve blocked content",
                )
            return await self.admin.approve(quarantine_id, body, actor)
        expected = _expected_sha256(body)
        if action == "reject":
            return await self.admin.reject(quarantine_id, actor, expected_sha256=expected)
        return await self.admin.postpone(quarantine_id, actor, expected_sha256=expected)


def owner_review(
    admin: QuarantineAdminService | None, hardware_key: HardwareKeyService | None
) -> OwnerReview | None:
    if admin is None:
        return None
    return OwnerReview(admin, decisions=hardware_key is None or not hardware_key.mode)
