"""Knowledge intake sources (#1026): one YAML file per install.

A source names the bank its documents go to. Only the internal `librarian`
principal writes to such a bank, so every other principal and writer keeps
read-only grants on it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .models import WriterRegistry
from .principals import (
    SCOPE_BANK_CONFIG_READ,
    SCOPE_BANK_LIST,
    SCOPE_MEMORY_RECALL,
    SCOPE_QUARANTINE_REVIEW,
    PrincipalRegistry,
)

LIBRARIAN = "librarian"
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


class IntakeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    sources: list[IntakeSource] = Field(min_length=1)

    @model_validator(mode="after")
    def unique_ids(self) -> IntakeConfig:
        ids = [source.id for source in self.sources]
        if len(ids) != len(set(ids)):
            raise ValueError("source ids must be unique")
        return self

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
        if LIBRARIAN in principals.principals:
            raise RuntimeError("the librarian principal is internal; remove it from the registry")
        for principal_id, principal in principals.principals.items():
            for grant in principal.grants:
                if grant.bank in config.banks and set(grant.scopes) - READ_ONLY_SCOPES:
                    raise RuntimeError(
                        f"principal {principal_id} has a write scope on intake bank {grant.bank}"
                    )
    if writers is not None:
        for writer_id, writer in writers.writers.items():
            if writer.write_bank in config.banks:
                raise RuntimeError(f"writer {writer_id} writes to intake bank {writer.write_bank}")


def configured_intake(
    path: str | None, principals: PrincipalRegistry | None, writers: WriterRegistry | None
) -> IntakeConfig | None:
    if not path:
        return None
    config = load_intake_config(path)
    assert_read_only_banks(config, principals, writers)
    return config
