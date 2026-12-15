"""What a person does for their own agents and banks (#1247).

A person who signs in is an owner. The owner makes agents and banks in their namespace
and gives each agent its banks and scopes. An agent never gets more than its owner has.
Each function takes the ID of the owner from the session, never from the request.
"""

from __future__ import annotations

import re
from typing import Any

from .db import Tx
from .enrolled_principals import REVOKED, EnrolledPrincipals, IssuedCode, _now_ms
from .errors import HttpError
from .principals import OWNED_SEPARATOR, PRINCIPAL_ID_PATTERN, PrincipalGrant

NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{0,47}")


def owned_id(owner: str, name: object) -> str:
    """The ID of an agent or a bank in the namespace of a person."""
    if not isinstance(name, str) or not NAME_PATTERN.fullmatch(name):
        raise HttpError(400, "invalid_request", "name must match [a-z0-9][a-z0-9._-]{0,47}")
    value = f"{owner}{OWNED_SEPARATOR}{name}"
    if not PRINCIPAL_ID_PATTERN.fullmatch(value):
        raise HttpError(400, "invalid_request", "the name is too long for this owner")
    return value


def _requested_grants(value: object) -> list[tuple[str, list[str]]]:
    if not isinstance(value, list) or not value:
        raise HttpError(400, "invalid_request", "grants must be a list with one grant or more")
    grants = []
    for item in value:
        bank = item.get("bank") if isinstance(item, dict) else None
        scopes = item.get("scopes") if isinstance(item, dict) else None
        if (
            not isinstance(bank, str)
            or not isinstance(scopes, list)
            or not scopes
            or not all(isinstance(scope, str) for scope in scopes)
            or len(scopes) != len(set(scopes))
        ):
            raise HttpError(400, "invalid_request", "a grant needs a bank and unique scopes")
        grants.append((bank, scopes))
    if len({bank for bank, _ in grants}) != len(grants):
        raise HttpError(400, "invalid_request", "grant banks must be unique")
    return grants


class Owners:
    def __init__(self, enrolled: EnrolledPrincipals) -> None:
        self.enrolled = enrolled
        self.db = enrolled.db
        self.resolver = enrolled.resolver

    def enabled_for(self, principal_id: str) -> bool:
        return self.resolver.owner(principal_id) is not None

    async def _checked_grants(self, tx: Tx, owner: str, value: object) -> list[PrincipalGrant]:
        """The grants of a request, only for banks and scopes that the owner can give."""
        available = await self.enrolled.owner_scopes(tx, owner)
        grants = []
        for bank, scopes in _requested_grants(value):
            if bank not in available or set(scopes) - available[bank]:
                # One answer for a bank of a different person and for an unknown bank.
                raise HttpError(
                    403, "grant_not_allowed", "you cannot give this bank or one of these scopes"
                )
            grants.append(PrincipalGrant(bank=bank, scopes=scopes))
        return grants

    async def overview(self, owner: str) -> dict[str, Any]:
        policy = self.resolver.registry.owners
        async with self.db.transaction() as tx:
            available = await self.enrolled.owner_scopes(tx, owner)
            owned = await tx.fetchall(
                "SELECT bank_id,created_at_ms FROM owned_banks WHERE owner=? ORDER BY bank_id",
                (owner,),
            )
        made = {str(row["bank_id"]): int(row["created_at_ms"]) for row in owned}
        return {
            "owner": owner,
            "max_agents": policy.max_agents,
            "max_banks": policy.max_banks,
            "banks": [
                {
                    "bank": bank,
                    "scopes": sorted(scopes),
                    # False for a bank that the configuration grants to the person.
                    "owned": bank in made,
                    "created_at_ms": made.get(bank),
                }
                for bank, scopes in sorted(available.items())
            ],
        }

    async def owned_banks(self, owner: str) -> tuple[str, ...]:
        """The banks of the person: each one that they made or that the registry assigns to them."""
        async with self.db.transaction() as tx:
            rows = await tx.fetchall("SELECT bank_id FROM owned_banks WHERE owner=?", (owner,))
        made = {str(row["bank_id"]) for row in rows}
        assigned = {
            bank for bank, config in self.resolver.registry.banks.items() if config.owner == owner
        }
        return tuple(sorted(made | assigned))

    async def agents(self, owner: str) -> list[dict[str, Any]]:
        items = []
        async with self.db.transaction() as tx:
            for row in await self.enrolled.rows(tx, owner):
                grants = await self.enrolled.effective_grants(tx, row["principal_id"], owner)
                items.append({**row, "grants": [grant.model_dump() for grant in grants]})
        for item in items:
            item["name"] = item["principal_id"].removeprefix(owner + OWNED_SEPARATOR)
            del item["role"], item["role_known"], item["owner"]
        return items

    async def create_agent(
        self, owner: str, name: object, grants: object
    ) -> tuple[str, IssuedCode]:
        principal_id = owned_id(owner, name)
        if principal_id in self.resolver.registry.principals:
            raise HttpError(409, "principal_exists", "the configuration has this principal ID")
        async with self.db.transaction(capacity_lock=True) as tx:
            checked = await self._checked_grants(tx, owner, grants)
            count = await tx.fetchone(
                "SELECT COUNT(*) AS count FROM enrolled_principals WHERE owner=? AND state<>?",
                (owner, REVOKED),
            )
            if (
                count is not None
                and int(count["count"]) >= self.resolver.registry.owners.max_agents
            ):
                raise HttpError(429, "owner_quota", "you have the maximum number of agents")
            issued = await self.enrolled._insert(tx, principal_id, "", owner, owner)
            await self.enrolled.store_grants(tx, principal_id, checked)
        return principal_id, issued

    async def set_grants(
        self, owner: str, principal_id: str, grants: object
    ) -> list[dict[str, Any]]:
        """Replace the banks and the scopes of an agent. The next request of the agent has them.

        This is how a person links a bank to a second agent as read-only (#1248): the
        grant has only read scopes, so the agent can recall from the bank and cannot retain.
        """
        async with self.db.transaction(capacity_lock=True) as tx:
            row = await self.enrolled._locked_row(tx, principal_id, owner)
            if row["state"] == REVOKED:
                raise HttpError(409, "principal_not_active", "the agent is revoked")
            checked = await self._checked_grants(tx, owner, grants)
            await self.enrolled.store_grants(tx, principal_id, checked)
            await self.enrolled._record(tx, principal_id, "grants", owner, await _now_ms(tx))
        return [grant.model_dump() for grant in checked]

    async def create_bank(self, owner: str, name: object) -> str:
        bank_id = owned_id(owner, name)
        registry = self.resolver.registry
        grants = [grant for principal in registry.principals.values() for grant in principal.grants]
        grants += [grant for role in registry.roles.values() for grant in role.grants]
        granted = any(grant.bank == bank_id for grant in grants)
        if granted or bank_id in registry.banks:
            raise HttpError(409, "bank_exists", "the configuration has this bank")
        async with self.db.transaction(capacity_lock=True) as tx:
            if await tx.fetchone("SELECT 1 AS one FROM owned_banks WHERE bank_id=?", (bank_id,)):
                raise HttpError(409, "bank_exists", "you have a bank with this name")
            count = await tx.fetchone(
                "SELECT COUNT(*) AS count FROM owned_banks WHERE owner=?", (owner,)
            )
            if count is not None and int(count["count"]) >= registry.owners.max_banks:
                raise HttpError(429, "owner_quota", "you have the maximum number of banks")
            now = await _now_ms(tx)
            await tx.execute(
                "INSERT INTO owned_banks(bank_id,owner,created_at_ms) VALUES(?,?,?)",
                (bank_id, owner, now),
            )
            # The same audit table as the agents: `principal_id` has the ID of the bank.
            await self.enrolled._record(tx, bank_id, "bank_create", owner, now)
        return bank_id
