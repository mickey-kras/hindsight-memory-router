"""Knowledge intake sources (#1026): one YAML file per install.

A source names the bank its documents go to. Only the internal `librarian`
principal writes to such a bank, so every other principal and writer keeps
read-only grants on it.
"""

from __future__ import annotations

import base64
import binascii
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import yaml  # type: ignore[import-untyped]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .models import WriterRegistry
from .principals import (
    SCOPE_BANK_CONFIG_READ,
    SCOPE_BANK_LIST,
    SCOPE_MEMORY_RECALL,
    SCOPE_QUARANTINE_REVIEW,
    PrincipalRegistry,
)

LIBRARIAN = "librarian"
MAX_UPLOAD_BYTES = 256 * 1024 * 1024
# Scopes another principal may hold on an intake bank: none of them writes.
READ_ONLY_SCOPES = frozenset(
    {SCOPE_BANK_LIST, SCOPE_MEMORY_RECALL, SCOPE_BANK_CONFIG_READ, SCOPE_QUARANTINE_REVIEW}
)


class IntakeSource(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    kind: Literal["upload"]
    review: Literal["manual", "auto"]
    bank: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,128}$")
    formats: list[Literal["txt", "md", "epub", "pdf"]] = Field(min_length=1)
    max_bytes: int = Field(16 * 1024 * 1024, ge=1, le=MAX_UPLOAD_BYTES)
    uploads_per_hour: int = Field(20, ge=1, le=10_000)


class Contributor(BaseModel):
    """One Ed25519 signing key. Rotation drops a key and enrolls a new one."""

    model_config = ConfigDict(extra="forbid", strict=True)

    key_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    public_key: str = Field(description="Raw Ed25519 public key, base64")
    sources: list[str] = Field(min_length=1)
    expires_at: datetime | None = Field(None, strict=False)

    @field_validator("public_key")
    @classmethod
    def ed25519_key(cls, value: str) -> str:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(value, validate=True))
        except (ValueError, binascii.Error) as exc:
            raise ValueError("public_key must be a base64 raw Ed25519 key") from exc
        return value

    def verifier(self) -> Ed25519PublicKey:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(self.public_key))

    def active(self, at: datetime) -> bool:
        expires = self.expires_at
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        return expires is None or at < expires


class IntakeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    sources: list[IntakeSource] = Field(min_length=1)
    contributors: list[Contributor] = Field(default_factory=list)

    @model_validator(mode="after")
    def unique_ids(self) -> IntakeConfig:
        ids = [source.id for source in self.sources]
        keys = [contributor.key_id for contributor in self.contributors]
        if len(ids) != len(set(ids)) or len(keys) != len(set(keys)):
            raise ValueError("source ids and contributor key ids must be unique")
        if any(set(c.sources) - set(ids) for c in self.contributors):
            raise ValueError("a contributor names an unknown source")
        return self

    def source(self, source_id: str) -> IntakeSource | None:
        return next((source for source in self.sources if source.id == source_id), None)

    def contributor(self, key_id: str, source_id: str, at: datetime) -> Contributor | None:
        """The enrolled, unexpired key of a contributor to this source, if any."""
        return next(
            (
                c
                for c in self.contributors
                if c.key_id == key_id and source_id in c.sources and c.active(at)
            ),
            None,
        )

    @property
    def banks(self) -> frozenset[str]:
        """The banks the librarian may write to, and no other principal."""
        return frozenset(source.bank for source in self.sources)


def load_intake_config(path: str) -> IntakeConfig:
    try:
        document = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return IntakeConfig.model_validate(document)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        # The message names the field only; values can hold a credential reference.
        detail = (
            "; ".join(".".join(map(str, error["loc"])) for error in exc.errors())
            if isinstance(exc, ValidationError)
            else type(exc).__name__
        )
        raise RuntimeError(f"intake source config is invalid: {detail}") from exc


def assert_read_only_banks(
    config: IntakeConfig,
    principals: PrincipalRegistry | None,
    writers: WriterRegistry | None,
) -> None:
    """Refuse a registry that lets anyone but the librarian write to an intake bank."""
    if principals is not None:
        _check_principal_grants(config, principals)
    if writers is not None:
        for writer_id, writer in writers.writers.items():
            if writer.write_bank in config.banks:
                raise RuntimeError(f"writer {writer_id} writes to intake bank {writer.write_bank}")


def _check_principal_grants(config: IntakeConfig, principals: PrincipalRegistry) -> None:
    if LIBRARIAN in principals.principals:
        raise RuntimeError("the librarian principal is internal; remove it from the registry")
    for principal_id, principal in principals.principals.items():
        for grant in principal.grants:
            if grant.bank in config.banks and set(grant.scopes) - READ_ONLY_SCOPES:
                raise RuntimeError(
                    f"principal {principal_id} has a write scope on intake bank {grant.bank}"
                )
