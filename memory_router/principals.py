from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

from .errors import HttpError
from .facade_routes import FacadeRoute

# Authorization scope vocabulary. Every authenticated surface maps to exactly
# one scope; grants are per (principal, bank) and evaluation is default deny.
# The authorizer supports every scope generically; quarantine.review is
# wired to metadata-only queue/stats listing, while quarantine.decide stays
# grantable but unwired (review actions keep their separate admin tokens).
SCOPE_BANK_LIST = "bank.list"
SCOPE_MEMORY_RECALL = "memory.recall"
SCOPE_MEMORY_RETAIN = "memory.retain"
SCOPE_MEMORY_DELETE = "memory.delete"
SCOPE_MEMORY_REFLECT = "memory.reflect"
SCOPE_BANK_CONFIG_READ = "bank.config.read"
SCOPE_BANK_CONFIG_WRITE = "bank.config.write"
SCOPE_QUARANTINE_REVIEW = "quarantine.review"
SCOPE_QUARANTINE_DECIDE = "quarantine.decide"
SCOPE_BANK_ADMIN = "bank.admin"
SCOPE_VOCABULARY = frozenset(
    {
        SCOPE_BANK_LIST,
        SCOPE_MEMORY_RECALL,
        SCOPE_MEMORY_RETAIN,
        SCOPE_MEMORY_DELETE,
        SCOPE_MEMORY_REFLECT,
        SCOPE_BANK_CONFIG_READ,
        SCOPE_BANK_CONFIG_WRITE,
        SCOPE_QUARANTINE_REVIEW,
        SCOPE_QUARANTINE_DECIDE,
        SCOPE_BANK_ADMIN,
    }
)

# Optional anti-impersonation header: when present it must name the
# authenticated principal. Identity never comes from this header alone.
CLAIMED_AGENT_HEADER = "x-memory-router-agent"

TOKEN_PREFIX = "mr_"  # noqa: S105  # nosec B105 - token format prefix, not a credential
PRINCIPAL_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SECRET_PATTERN = re.compile(r"^[0-9a-f]{64}$")
DIGEST_PATTERN = SECRET_PATTERN
_BEARER_PREFIX = "Bearer "
# Sources whose principals have no keys: people who sign in, and public edge connectors.
HUMAN_SOURCE = "human"
CONNECTOR_SOURCE = "connector"
# Principals of the router database: an admin creates them, and a one-time code enrols them (#1246).
ENROLLED_SOURCE = "enrolled"
ROLE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
# The scopes that a person has. An owner can give an agent only scopes of this list (#1247).
HUMAN_SCOPES = frozenset(
    {
        "bank.list",
        "memory.recall",
        "memory.retain",
        "memory.reflect",
        "bank.config.read",
    }
)
# Between the ID of an owner and the name that the owner gave: `human-alice:researcher`.
OWNED_SEPARATOR = ":"

# Compared against tokens with an unknown key ID so the verification path does
# not short-circuit before the digest comparison.
_DUMMY_DIGEST = hashlib.sha256(b"memory-router:unknown-key").digest()

_BANK_LEVEL_READ_RESOURCES = frozenset(
    {
        "stats",
        "stats/memories-timeseries",
        "tags",
        "audit-logs/stats",
        "llm-requests/stats",
    }
)
# Routes whose scope does not follow from the method: both read, but one reflects and the
# other runs the extraction of a write.
_TEMPLATE_SCOPES = {
    "reflect": SCOPE_MEMORY_REFLECT,
    "memories/dry-run-extract": SCOPE_MEMORY_RETAIN,
}
_BANK_MANAGE_RESOURCES = frozenset({"consolidate", "consolidation/recover"})
# One request on these routes removes an unbounded number of memories: all memories or
# observations of the bank, each memory of a document, or a folder with all its pages.
# A principal that can only retain must not have them.
_BULK_DELETE_ROUTES = frozenset(
    {
        ("DELETE", "memories"),
        ("DELETE", "observations"),
        ("DELETE", "documents/{document_id}"),
        ("DELETE", "pages/nodes/{node_id}"),
    }
)
_PAYLOAD_QUERY = TypeAdapter(list[bool])


class PrincipalKey(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str = Field(min_length=1)
    sha256: str
    created_at: datetime
    expires_at: datetime | None = None
    revoked_at: datetime | None = None

    @field_validator("created_at", "expires_at", "revoked_at", mode="before")
    @classmethod
    def parse_timestamp(cls, value: object) -> object:
        if isinstance(value, str):
            try:
                return datetime.fromisoformat(value)
            except ValueError as exc:
                raise ValueError("key timestamps must be ISO 8601") from exc
        return value

    @field_validator("created_at", "expires_at", "revoked_at")
    @classmethod
    def timezone_aware(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("key timestamps must include a timezone")
        return value

    @model_validator(mode="after")
    def expiry_after_creation(self) -> PrincipalKey:
        if self.expires_at is not None and self.expires_at <= self.created_at:
            raise ValueError("expires_at must be after created_at")
        return self


class PrincipalGrant(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    bank: str = Field(min_length=1)
    scopes: list[str] = Field(min_length=1)


LIMIT_OPERATIONS = ("recall", "retain", "reflect", "config", "admin")
LimitOperation = Literal["recall", "retain", "reflect", "config", "admin"]


class PrincipalOperationLimit(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    rate_limit_max: int | None = Field(None, ge=1)
    rate_limit_window_ms: int | None = Field(None, ge=1)
    concurrency_max: int | None = Field(None, ge=1)
    max_body_bytes: int | None = Field(None, ge=1)


class PrincipalLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    recall: PrincipalOperationLimit | None = None
    retain: PrincipalOperationLimit | None = None
    reflect: PrincipalOperationLimit | None = None
    config: PrincipalOperationLimit | None = None
    admin: PrincipalOperationLimit | None = None


class PrincipalRegistryDefaults(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    limits: PrincipalLimits = Field(default_factory=PrincipalLimits)


class Principal(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    keys: list[PrincipalKey] = Field(default_factory=list)
    grants: list[PrincipalGrant] = Field(default_factory=list)
    limits: PrincipalLimits = Field(default_factory=PrincipalLimits)
    source: str = Field(default="application", min_length=1)

    @model_validator(mode="after")
    def validate_credential_kind(self) -> Principal:
        if self.source in (HUMAN_SOURCE, CONNECTOR_SOURCE):
            if self.keys or any(set(grant.scopes) - HUMAN_SCOPES for grant in self.grants):
                raise ValueError(f"{self.source} principals require no keys and only human scopes")
        elif not self.keys:
            raise ValueError("application principals require at least one key")
        return self


class Role(BaseModel):
    """The grants and the limits that each enrolled principal of the role gets."""

    model_config = ConfigDict(extra="forbid", strict=True)

    grants: list[PrincipalGrant] = Field(min_length=1)
    limits: PrincipalLimits = Field(default_factory=PrincipalLimits)


class OwnerPolicy(BaseModel):
    """What a person can do for their own agents and banks. Off without `enabled` (#1247)."""

    model_config = ConfigDict(extra="forbid", strict=True)

    enabled: bool = False
    agent_scopes: list[str] = Field(
        default_factory=lambda: sorted(HUMAN_SCOPES), alias="agentScopes", min_length=1
    )
    max_agents: int = Field(10, alias="maxAgents", ge=1, le=1000)
    max_banks: int = Field(10, alias="maxBanks", ge=0, le=1000)
    limits: PrincipalLimits = Field(default_factory=PrincipalLimits)

    @field_validator("agent_scopes")
    @classmethod
    def only_human_scopes(cls, value: list[str]) -> list[str]:
        if set(value) - HUMAN_SCOPES or len(value) != len(set(value)):
            raise ValueError("agentScopes must be unique scopes that a person can have")
        return value


class BankAccessPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    allowed_principals: list[str] = Field(alias="allowedPrincipals")
    # Enrolled principals have no entry in a configuration list: the policy names their role.
    allowed_roles: list[str] = Field(default_factory=list, alias="allowedRoles")


class BankConfiguration(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    access_policy: BankAccessPolicy | None = Field(None, alias="accessPolicy")
    # The person who reviews the quarantine of the bank, as for a bank that they made (#1249).
    owner: str | None = Field(None, min_length=1)


class PrincipalRegistry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    principals: dict[str, Principal] = Field(min_length=1)
    defaults: PrincipalRegistryDefaults = Field(default_factory=PrincipalRegistryDefaults)
    banks: dict[str, BankConfiguration] = Field(default_factory=dict)
    roles: dict[str, Role] = Field(default_factory=dict)
    owners: OwnerPolicy = Field(default_factory=lambda: OwnerPolicy.model_validate({}))


@dataclass(frozen=True, slots=True)
class ResolvedPrincipalLimit:
    rate_limit_max: int
    rate_limit_window_ms: int
    concurrency_max: int
    max_body_bytes: int


_BUILTIN_LIMITS: dict[LimitOperation, ResolvedPrincipalLimit] = {
    "recall": ResolvedPrincipalLimit(120, 60_000, 4, 32_768),
    "retain": ResolvedPrincipalLimit(30, 60_000, 2, 524_288),
    "reflect": ResolvedPrincipalLimit(30, 60_000, 2, 32_768),
    "config": ResolvedPrincipalLimit(60, 60_000, 2, 131_072),
    "admin": ResolvedPrincipalLimit(10, 60_000, 1, 131_072),
}


@dataclass(frozen=True, slots=True)
class PrincipalSession:
    principal_id: str
    key_id: str
    grants: tuple[PrincipalGrant, ...]
    limits: dict[LimitOperation, ResolvedPrincipalLimit]
    source: str
    # The role of an enrolled principal. Other principals have none.
    role: str | None = None
    # The person who made an enrolled principal through the owner API, or None.
    owner: str | None = None


@dataclass(frozen=True, slots=True)
class Authentication:
    status: Literal["ok", "invalid-format", "unknown-key", "wrong-secret", "expired", "revoked"]
    session: PrincipalSession | None = None
    # The registered key a failed token named: its secret is wrong, or the key is expired or revoked.
    principal_id: str | None = None
    key_id: str | None = None


def _validate_principal_id(principal_id: str) -> None:
    if principal_id in {".", ".."} or not PRINCIPAL_ID_PATTERN.fullmatch(principal_id):
        raise RuntimeError("principal id must match [A-Za-z0-9._:-]{1,128} and cannot be . or ..")


def _validate_key(key: PrincipalKey, seen_key_ids: set[str]) -> None:
    if not KEY_ID_PATTERN.fullmatch(key.id):
        raise RuntimeError("key id must match [A-Za-z0-9._-]{1,64}")
    if key.id in seen_key_ids:
        raise RuntimeError("key ids must be unique across principals")
    seen_key_ids.add(key.id)
    if not DIGEST_PATTERN.fullmatch(key.sha256):
        raise RuntimeError("key sha256 must be 64 lowercase hex characters")


def _validate_grant(grant: PrincipalGrant) -> None:
    if grant.bank in {".", ".."} or not PRINCIPAL_ID_PATTERN.fullmatch(grant.bank):
        raise RuntimeError("grant bank must match [A-Za-z0-9._:-]{1,128} and cannot be . or ..")
    unknown = sorted(set(grant.scopes) - SCOPE_VOCABULARY)
    if unknown:
        raise RuntimeError(f"unknown grant scope: {unknown[0]}")
    if len(grant.scopes) != len(set(grant.scopes)):
        raise RuntimeError("grant scopes must be unique")


def _validate_principal(principal: Principal, seen_key_ids: set[str]) -> None:
    for key in principal.keys:
        _validate_key(key, seen_key_ids)
    for grant in principal.grants:
        _validate_grant(grant)
    grant_banks = [grant.bank for grant in principal.grants]
    if len(grant_banks) != len(set(grant_banks)):
        raise RuntimeError("grant banks must be unique per principal")


def _is_control_plane(principal_id: str, source: str) -> bool:
    return principal_id == "control-plane" and source == "control-plane"


def _validate_role(name: str, role: Role) -> None:
    if not ROLE_PATTERN.fullmatch(name):
        raise RuntimeError("role name must match [a-z0-9][a-z0-9._-]{0,63}")
    for grant in role.grants:
        _validate_grant(grant)
    banks = [grant.bank for grant in role.grants]
    if len(banks) != len(set(banks)):
        raise RuntimeError("grant banks must be unique per role")


def _validate_bank_roles(bank: str, policy: BankAccessPolicy, roles: dict[str, Role]) -> None:
    if len(policy.allowed_roles) != len(set(policy.allowed_roles)):
        raise RuntimeError("allowedRoles must be unique")
    if set(policy.allowed_roles) - set(roles):
        raise RuntimeError("allowedRoles names an unknown role")
    granted = {
        name for name, role in roles.items() if any(grant.bank == bank for grant in role.grants)
    }
    if granted - set(policy.allowed_roles):
        raise RuntimeError("role grant conflicts with bank access policy")


def _validate_roles(registry: PrincipalRegistry) -> None:
    for name, role in registry.roles.items():
        _validate_role(name, role)
    for bank, config in registry.banks.items():
        if config.access_policy is not None:
            _validate_bank_roles(bank, config.access_policy, registry.roles)


def _validate_bank_configuration(
    bank: str, config: BankConfiguration, principals: dict[str, Principal]
) -> None:
    _validate_principal_id(bank)
    if config.owner is not None:
        person = principals.get(config.owner)
        if person is None or person.source != HUMAN_SOURCE:
            raise RuntimeError("bank owner must be a human principal of the registry")
    policy = config.access_policy
    if policy is None:
        return
    for principal_id in policy.allowed_principals:
        _validate_principal_id(principal_id)
    if len(policy.allowed_principals) != len(set(policy.allowed_principals)):
        raise RuntimeError("allowedPrincipals must be unique")
    for principal_id, principal in principals.items():
        if _is_control_plane(principal_id, principal.source):
            continue
        if (
            any(grant.bank == bank for grant in principal.grants)
            and principal_id not in policy.allowed_principals
        ):
            raise RuntimeError("principal grant conflicts with bank access policy")


def load_principal_registry(path: str) -> PrincipalRegistry:
    try:
        document = Path(path).read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise RuntimeError("principal registry is not readable JSON") from exc
    return parse_principal_registry(document)


def parse_principal_registry(document: str) -> PrincipalRegistry:
    try:
        value = json.loads(document)
    except ValueError as exc:
        raise RuntimeError("principal registry is not readable JSON") from exc
    try:
        registry = PrincipalRegistry.model_validate(value)
    except ValidationError:
        # Pydantic errors echo input values; registry content must stay out of logs.
        raise RuntimeError("invalid principal registry") from None
    seen_key_ids: set[str] = set()
    for principal_id, principal in registry.principals.items():
        _validate_principal_id(principal_id)
        _validate_principal(principal, seen_key_ids)
    for bank, config in registry.banks.items():
        _validate_bank_configuration(bank, config, registry.principals)
    _validate_roles(registry)
    return registry


def _bearer_token(authorization: str | None) -> str | None:
    if authorization is None or not authorization.startswith(_BEARER_PREFIX):
        return None
    token = authorization[len(_BEARER_PREFIX) :]
    return token or None


def _parse_token(token: str) -> tuple[str, str] | None:
    if not token.startswith(TOKEN_PREFIX):
        return None
    key_id, separator, secret = token[len(TOKEN_PREFIX) :].rpartition("_")
    if not separator:
        return None
    if not KEY_ID_PATTERN.fullmatch(key_id) or not SECRET_PATTERN.fullmatch(secret):
        return None
    return key_id, secret


def token_digest(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("ascii")).digest()


class PrincipalResolver:
    def __init__(self, registry: PrincipalRegistry) -> None:
        self.registry = registry
        self.human_authenticate: Callable[[str], Awaitable[Authentication]] | None = None
        # The principals of the router database (#1246): a key ID and a secret give a session.
        self.enrolled_authenticate: Callable[[str, str], Awaitable[Authentication]] | None = None
        # The session that an active enrolled principal gets now, or None.
        self.enrolled_current: Callable[[str], Awaitable[PrincipalSession | None]] | None = None
        # The store of the enrolled principals while the router runs: `EnrolledPrincipals`.
        self.enrolled: object | None = None
        # The grants of a person on the banks that they made through the owner API (#1247).
        self.person_grants: Callable[[str], Awaitable[list[PrincipalGrant]]] | None = None
        self._index: dict[str, tuple[str, PrincipalKey]] = {
            key.id: (principal_id, key)
            for principal_id, principal in registry.principals.items()
            for key in principal.keys
        }

    async def authenticate_request(self, authorization: str | None) -> Authentication:
        if authorization is not None and authorization.startswith("Bearer mrh_"):
            if self.human_authenticate is None:
                return Authentication("invalid-format")
            return await self.human_authenticate(authorization)
        parsed = _parse_token(_bearer_token(authorization) or "")
        if parsed is not None and parsed[0] not in self._index and self.enrolled_authenticate:
            # A key of the configuration has priority: the database cannot replace it.
            return await self.enrolled_authenticate(*parsed)
        return self.authenticate(authorization)

    def enrolled_session(
        self, principal_id: str, key_id: str, role: str
    ) -> PrincipalSession | None:
        """The session of an enrolled principal: its role gives the grants and the limits.

        None when the configuration has no such role, or has a principal with the same ID.
        """
        definition = self.registry.roles.get(role)
        if definition is None or principal_id in self.registry.principals:
            return None
        limits = self._limits_for(Principal.model_construct(limits=definition.limits))
        return PrincipalSession(
            principal_id, key_id, tuple(definition.grants), limits, ENROLLED_SOURCE, role
        )

    @staticmethod
    def _merge_limit(
        base: ResolvedPrincipalLimit, override: PrincipalOperationLimit | None
    ) -> ResolvedPrincipalLimit:
        if override is None:
            return base
        return ResolvedPrincipalLimit(
            rate_limit_max=override.rate_limit_max or base.rate_limit_max,
            rate_limit_window_ms=override.rate_limit_window_ms or base.rate_limit_window_ms,
            concurrency_max=override.concurrency_max or base.concurrency_max,
            max_body_bytes=override.max_body_bytes or base.max_body_bytes,
        )

    def _limits_for(self, principal: Principal) -> dict[LimitOperation, ResolvedPrincipalLimit]:
        resolved: dict[LimitOperation, ResolvedPrincipalLimit] = {}
        defaults = self.registry.defaults.limits
        for operation in LIMIT_OPERATIONS:
            typed_operation = cast(LimitOperation, operation)
            value = self._merge_limit(
                _BUILTIN_LIMITS[typed_operation], getattr(defaults, operation)
            )
            resolved[typed_operation] = self._merge_limit(
                value, getattr(principal.limits, operation)
            )
        return resolved

    def authenticate(
        self, authorization: str | None, *, now: datetime | None = None
    ) -> Authentication:
        parsed = _parse_token(_bearer_token(authorization) or "")
        if parsed is None:
            return Authentication("invalid-format")
        key_id, secret = parsed
        entry = self._index.get(key_id)
        # Unknown key IDs must still take the constant-time comparison path.
        stored = bytes.fromhex(entry[1].sha256) if entry is not None else _DUMMY_DIGEST
        matched = hmac.compare_digest(token_digest(secret), stored)
        if entry is None:
            return Authentication("unknown-key")
        principal_id, key = entry
        if not matched:
            return Authentication("wrong-secret", principal_id=principal_id, key_id=key_id)
        if key.revoked_at is not None:
            return Authentication("revoked", principal_id=principal_id, key_id=key_id)
        moment = now if now is not None else datetime.now(UTC)
        if key.expires_at is not None and moment >= key.expires_at:
            return Authentication("expired", principal_id=principal_id, key_id=key_id)
        principal = self.registry.principals[principal_id]
        return Authentication(
            "ok",
            PrincipalSession(
                principal_id,
                key_id,
                tuple(principal.grants),
                self._limits_for(principal),
                principal.source,
            ),
        )

    def connector_session(self, principal_id: str, key_id: str) -> PrincipalSession | None:
        """The session of a public edge connector; the edge has checked its OAuth token."""
        principal = self.registry.principals.get(principal_id)
        if principal is None or principal.source != CONNECTOR_SOURCE:
            return None
        return PrincipalSession(
            principal_id,
            key_id,
            tuple(principal.grants),
            self._limits_for(principal),
            principal.source,
        )

    def authorize(self, session: PrincipalSession, scope: str, bank: str) -> bool:
        granted = any(grant.bank == bank and scope in grant.scopes for grant in session.grants)
        return granted and self._session_policy_allows(session, bank)

    def _session_policy_allows(self, session: PrincipalSession, bank: str) -> bool:
        if session.owner is not None:
            # The agent of a person passes a bank policy only where the person passes it.
            return self._policy_allows(session.owner, HUMAN_SOURCE, bank)
        return self._policy_allows(session.principal_id, session.source, bank, session.role)

    def _policy_allows(
        self, principal_id: str, source: str, bank: str, role: str | None = None
    ) -> bool:
        config = self.registry.banks.get(bank)
        policy = config.access_policy if config is not None else None
        if policy is None or _is_control_plane(principal_id, source):
            return True
        if source == ENROLLED_SOURCE:
            # A principal ID of the database gets no access from a list of static IDs.
            return role in policy.allowed_roles
        return principal_id in policy.allowed_principals

    async def _owns_now(self, principal_id: str, scope: str, bank: str) -> bool:
        """True when a person has the scope on a bank that they made (#1247)."""
        if self.person_grants is None or not self._policy_allows(principal_id, HUMAN_SOURCE, bank):
            return False
        grants = await self.person_grants(principal_id)
        return any(grant.bank == bank and scope in grant.scopes for grant in grants)

    def owner(self, principal_id: str) -> Principal | None:
        """The person with this ID when the owner functions are on for them, else None."""
        principal = self.registry.principals.get(principal_id)
        if not self.registry.owners.enabled or principal is None:
            return None
        return principal if principal.source == HUMAN_SOURCE else None

    def owned_session(
        self, principal_id: str, key_id: str, owner: str, grants: Sequence[PrincipalGrant]
    ) -> PrincipalSession | None:
        """The session of an agent that a person made. None when the person is gone."""
        if self.owner(owner) is None or principal_id in self.registry.principals:
            return None
        limits = self._limits_for(Principal.model_construct(limits=self.registry.owners.limits))
        return PrincipalSession(
            principal_id, key_id, tuple(grants), limits, ENROLLED_SOURCE, None, owner
        )

    def authorize_current(self, principal_id: str, scope: str, bank: str) -> bool:
        """Recheck a queued operation against the current registry and bank policy."""
        principal = self.registry.principals.get(principal_id)
        if principal is None:
            return False
        granted = any(grant.bank == bank and scope in grant.scopes for grant in principal.grants)
        return granted and self._policy_allows(principal_id, principal.source, bank)

    async def authorize_now(self, principal_id: str, scope: str, bank: str) -> bool:
        """`authorize_current`, also for a principal of the router database."""
        if principal_id in self.registry.principals or self.enrolled_current is None:
            return self.authorize_current(principal_id, scope, bank) or (
                await self._owns_now(principal_id, scope, bank)
            )
        session = await self.enrolled_current(principal_id)
        return session is not None and self.authorize(session, scope, bank)

    def _banks_with_scope(self, session: PrincipalSession, scope: str) -> list[str]:
        return sorted(
            {
                grant.bank
                for grant in session.grants
                if scope in grant.scopes and self._session_policy_allows(session, grant.bank)
            }
        )

    def list_banks(self, session: PrincipalSession) -> list[str]:
        return self._banks_with_scope(session, SCOPE_BANK_LIST)

    def inherited_banks(
        self, parent: PrincipalSession, banks: Sequence[str], scope: str
    ) -> list[str]:
        """Bound future task access to the parent's effective bank permissions."""
        return sorted({bank for bank in banks if self.authorize(parent, scope, bank)})

    def quarantine_review_banks(self, session: PrincipalSession) -> list[str]:
        return self._banks_with_scope(session, SCOPE_QUARANTINE_REVIEW)


def scope_limit_operation(scope: str) -> LimitOperation:
    if scope == SCOPE_MEMORY_RECALL:
        return "recall"
    if scope in {SCOPE_MEMORY_RETAIN, SCOPE_MEMORY_DELETE}:
        return "retain"
    if scope == SCOPE_MEMORY_REFLECT:
        return "reflect"
    if scope in {SCOPE_BANK_ADMIN, SCOPE_QUARANTINE_REVIEW}:
        return "admin"
    return "config"


def _operation_read_scope(query: Sequence[tuple[str, str]]) -> str:
    try:
        include_payload = _PAYLOAD_QUERY.validate_python(
            [value for key, value in query if key == "include_payload"]
        )
    except ValidationError as exc:
        raise HttpError(400, "invalid_query", "include_payload must be a boolean") from exc
    return SCOPE_MEMORY_RECALL if any(include_payload) else SCOPE_BANK_CONFIG_READ


def facade_scope(route: FacadeRoute, *, query: Sequence[tuple[str, str]] = ()) -> str:
    resource = route.resource
    fixed_scope = _TEMPLATE_SCOPES.get(route.template)
    if fixed_scope is not None:
        return fixed_scope
    if (route.method, route.template) in _BULK_DELETE_ROUTES:
        return SCOPE_MEMORY_DELETE
    if not resource or resource in _BANK_MANAGE_RESOURCES:
        return SCOPE_BANK_ADMIN
    if resource == "config":
        return SCOPE_BANK_CONFIG_READ if route.read else SCOPE_BANK_CONFIG_WRITE
    if resource in _BANK_LEVEL_READ_RESOURCES:
        return SCOPE_BANK_CONFIG_READ
    if route.read and route.template == "operations/{operation_id}":
        return _operation_read_scope(query)
    if resource == "operations" or resource.startswith("operations/"):
        return SCOPE_BANK_CONFIG_READ if route.read else SCOPE_BANK_ADMIN
    return SCOPE_MEMORY_RECALL if route.read else SCOPE_MEMORY_RETAIN
