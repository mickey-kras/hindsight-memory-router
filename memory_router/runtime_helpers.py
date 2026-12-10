"""Startup helpers that build runtime components from validated settings."""

from __future__ import annotations

from .config import RouterSettings, additional_public_keys, secret_value
from .key_wrap import RsaOaepWrapProvider, SidecarWrapProvider, WrapProvider
from .models import WriterRegistry
from .principals import (
    SCOPE_MEMORY_RECALL,
    SCOPE_MEMORY_REFLECT,
    SCOPE_MEMORY_RETAIN,
    PrincipalRegistry,
)
from .request_client import parse_network_labels, set_network_labels
from .scan_executor import set_extended_response_shapes


def build_wrap_provider(settings: RouterSettings) -> WrapProvider | None:
    if settings.quarantine_wrap_provider == "https-sidecar":
        return SidecarWrapProvider(
            settings.quarantine_wrap_sidecar_url,
            secret_value(settings.quarantine_wrap_sidecar_token),
            settings.quarantine_wrap_sidecar_timeout_ms,
            settings.quarantine_wrap_sidecar_name,
            settings.quarantine_wrap_sidecar_version,
            settings.quarantine_wrap_sidecar_wrapped_key_bytes,
        )
    additional = additional_public_keys(settings)
    if additional:
        return RsaOaepWrapProvider(settings.quarantine_public_key, additional)
    # Without additional recipients the store builds today's single-key provider.
    return None


_READ_SCOPES = frozenset({SCOPE_MEMORY_RECALL, SCOPE_MEMORY_REFLECT})


def capacity_principals(
    principals: PrincipalRegistry | None, writers: WriterRegistry
) -> tuple[int, int]:
    """Principals that can retain and that can read, for the automatic capacity split."""
    if principals is None:
        return len(writers.writers), len(writers.writers)
    scopes = {
        principal_id: {scope for grant in principal.grants for scope in grant.scopes}
        for principal_id, principal in principals.principals.items()
    }
    retain = sum(SCOPE_MEMORY_RETAIN in granted for granted in scopes.values())
    read = sum(bool(granted & _READ_SCOPES) for granted in scopes.values())
    return retain, read


def apply_network_labels(settings: RouterSettings) -> None:
    set_network_labels(parse_network_labels(settings.memory_router_network_labels))


def apply_process_settings(settings: RouterSettings) -> None:
    """Apply the settings that modules of this process keep as their own state."""

    apply_network_labels(settings)
    set_extended_response_shapes(settings.memory_router_extended_response_shapes)
