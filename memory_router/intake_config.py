"""Knowledge intake sources (#1026): one YAML file per install.

A source names the bank its documents go to. Only the internal `librarian`
principal writes to such a bank, so every other principal and writer keeps
read-only grants on it.
"""

from __future__ import annotations

import base64
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import yaml  # type: ignore[import-untyped]
from croniter import croniter
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .intake_shelf import SHELF_PATTERN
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
MAX_KEY_DAYS = 3650
# Scopes another principal may hold on an intake bank: none of them writes.
READ_ONLY_SCOPES = frozenset(
    {SCOPE_BANK_LIST, SCOPE_MEMORY_RECALL, SCOPE_BANK_CONFIG_READ, SCOPE_QUARANTINE_REVIEW}
)


_SOURCE_ID = r"^[a-z0-9][a-z0-9-]{0,63}$"
_BANK = r"^[A-Za-z0-9._:-]{1,128}$"
# An origin is (scheme, host, port): the fetcher contacts no other.
Origin = tuple[str, str, int]


# `chunks`: one memory for each chunk, without an LLM call. `verbatim`: the same text, and
# the LLM adds entities and dates. Without a value, the bank keeps its own mode.
Extraction = Literal["chunks", "verbatim"]
# `both`: the original and the English text. `only`: the English text. `off`: the original.
Translation = Literal["both", "only", "off"]


class UploadSource(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str = Field(pattern=_SOURCE_ID)
    kind: Literal["upload"]
    review: Literal["manual", "auto"]
    bank: str = Field(pattern=_BANK)
    formats: list[Literal["txt", "md", "epub", "pdf"]] = Field(min_length=1)
    max_bytes: int = Field(16 * 1024 * 1024, ge=1, le=MAX_UPLOAD_BYTES)
    # An `auto` source holds a document for review at this text similarity, in percent (#1182).
    duplicate_hold: int = Field(90, ge=50, le=100)
    # The Hindsight extraction mode that the librarian sets on the bank (#1178).
    extraction: Extraction | None = None
    # Whether Hindsight consolidates the bank into observations, with LLM calls.
    # Absent: the bank keeps its own setting.
    observations: bool | None = None
    # What the bank gets of a document in another language, when the translator is on (#1184).
    translation: Translation = "both"
    # The shelves of the bank, each with a hint for the model that selects one.
    shelves: dict[Annotated[str, Field(pattern=SHELF_PATTERN)], str] = Field(
        default_factory=dict, max_length=50
    )
    uploads_per_hour: int = Field(20, ge=1, le=10_000)
    # The lifetime of a key that the admin API enrolls for this source (#1175).
    # Absent: MEMORY_ROUTER_INTAKE_KEY_DAYS.
    key_days: int | None = Field(None, ge=1, le=MAX_KEY_DAYS)


def origin(url: str) -> Origin:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise ValueError("links must be https URLs without credentials")
    return ("https", parts.hostname.lower(), parts.port or 443)


PullFormat = Literal["txt", "md", "epub", "pdf", "html"]
_PULL_FORMATS: tuple[PullFormat, ...] = ("txt", "md", "html", "pdf")


class PullSource(BaseModel):
    """A source the router fetches on a schedule (#1028)."""

    model_config = ConfigDict(extra="forbid", strict=True)

    id: str = Field(pattern=_SOURCE_ID)
    kind: Literal["pull"]
    adapter: Literal["web", "git"]
    review: Literal["manual", "auto"] = "auto"
    bank: str = Field(pattern=_BANK)
    # The Hindsight extraction mode that the librarian sets on the bank (#1178).
    extraction: Extraction | None = None
    # Whether Hindsight consolidates the bank into observations, with LLM calls.
    # Absent: the bank keeps its own setting.
    observations: bool | None = None
    # What the bank gets of a document in another language, when the translator is on (#1184).
    translation: Translation = "both"
    # The shelves of the bank, each with a hint for the model that selects one.
    shelves: dict[Annotated[str, Field(pattern=SHELF_PATTERN)], str] = Field(
        default_factory=dict, max_length=50
    )
    # web: the pages; git: one repository URL.
    links: list[str] = Field(min_length=1, max_length=500)
    sitemaps: list[str] = Field(default_factory=list, max_length=20)
    ref: str | None = Field(None, pattern=r"^[A-Za-z0-9._/-]{1,200}$")
    paths: list[str] = Field(default_factory=lambda: ["*.md"], min_length=1, max_length=50)
    formats: list[PullFormat] = Field(default_factory=lambda: list(_PULL_FORMATS), min_length=1)
    schedule: str = Field(min_length=9, max_length=100)
    jitter_seconds: int = Field(300, ge=0, le=3600)
    max_bytes: int = Field(16 * 1024 * 1024, ge=1, le=MAX_UPLOAD_BYTES)
    max_items: int = Field(2000, ge=1, le=20_000)
    # A file whose content is the Authorization header value, such as "Bearer <token>".
    credential_file: str | None = Field(None, min_length=1)
    delete_after_runs: int = Field(2, ge=1, le=100)
    # A listing smaller by more than this percent removes nothing.
    max_shrink_percent: int = Field(50, ge=1, le=100)

    @field_validator("schedule")
    @classmethod
    def cron(cls, value: str) -> str:
        if not croniter.is_valid(value):
            raise ValueError("schedule must be a five-field cron expression")
        return value

    @model_validator(mode="after")
    def adapter_fields(self) -> PullSource:
        for url in [*self.links, *self.sitemaps]:
            origin(url)
        if self.adapter == "git" and (len(self.links) != 1 or self.sitemaps):
            raise ValueError("a git source has one repository link and no sitemaps")
        if self.adapter == "web" and self.ref is not None:
            raise ValueError("ref applies to a git source only")
        return self

    @property
    def origins(self) -> frozenset[Origin]:
        return frozenset(origin(url) for url in [*self.links, *self.sitemaps])


IntakeSource = Annotated[UploadSource | PullSource, Field(discriminator="kind")]


class Contributor(BaseModel):
    """One Ed25519 signing key of the read-only seed. See `intake_contributors` for its use."""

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
        except ValueError as exc:
            raise ValueError("public_key must be a base64 raw Ed25519 key") from exc
        return value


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
        settings: dict[str, IntakeSource] = {}
        for source in self.sources:
            # These are settings of the bank, so the sources of one bank must agree.
            first = settings.setdefault(source.bank, source)
            if first.extraction != source.extraction:
                raise ValueError("the sources of one bank must have the same extraction")
            if first.observations != source.observations:
                raise ValueError("the sources of one bank must have the same observations")
        return self

    def source(self, source_id: str) -> IntakeSource | None:
        return next((source for source in self.sources if source.id == source_id), None)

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
