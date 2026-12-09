"""Validated WebAuthn relying-party settings for the hardware-key console mode."""

from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import urlsplit

from .pq_wrap import PqWrapMode

DEFAULT_SESSION_TTL_SECONDS = 900
MIN_SESSION_TTL_SECONDS = 60
MAX_SESSION_TTL_SECONDS = 3_600
MAX_WEBAUTHN_ORIGINS = 16
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_RP_ID_RE = re.compile(rf"(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})*")
_DEFAULT_PORTS = {"https": 443, "http": 80}


@dataclass(frozen=True, slots=True)
class RecipientAttestation:
    """One rsa-oaep decrypt recipient and the result of its PIV attestation check."""

    key_id: str
    attested: bool


@dataclass(frozen=True, slots=True)
class WebAuthnSettings:
    rp_id: str
    origins: tuple[str, ...]
    mode: bool
    session_ttl_seconds: int
    postpone_step_up: bool
    # Checked rsa-oaep recipients; empty with the mode off or with https-sidecar.
    recipients: tuple[RecipientAttestation, ...] = ()
    # Not "off": new decrypt keys are ML-KEM-768 keys and open version 3 envelopes.
    pq_wrap: PqWrapMode = "off"


def validate_rp_id(value: str) -> str:
    """A WebAuthn RP ID is a lowercase DNS name: no scheme, port, path, or IP literal."""
    if not _RP_ID_RE.fullmatch(value):
        raise ValueError("WEBAUTHN_RP_ID must be a lowercase DNS name without scheme or port")
    try:
        ip_address(value)
    except ValueError:
        return value
    raise ValueError("WEBAUTHN_RP_ID must be a DNS name, not an IP address")


def parse_webauthn_origins(rp_id: str, value: str) -> tuple[str, ...]:
    """Exact browser origins, normalized the way browsers serialize them in clientDataJSON."""
    entries = [entry.strip() for entry in value.split(",") if entry.strip()]
    if not entries:
        raise ValueError("WEBAUTHN_ORIGINS must list at least one origin")
    if len(entries) > MAX_WEBAUTHN_ORIGINS:
        raise ValueError(f"WEBAUTHN_ORIGINS accepts at most {MAX_WEBAUTHN_ORIGINS} origins")
    origins: list[str] = []
    for entry in entries:
        origin = _origin(rp_id, entry)
        if origin not in origins:
            origins.append(origin)
    return tuple(origins)


def _origin(rp_id: str, entry: str) -> str:
    error = ValueError(
        f"WEBAUTHN_ORIGINS entry {entry!r} must be an exact https origin on WEBAUTHN_RP_ID"
    )
    try:
        parsed = urlsplit(entry)
        port = parsed.port
    except ValueError:
        raise error from None
    host = parsed.hostname
    if (
        parsed.scheme not in _DEFAULT_PORTS
        or host is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or port == 0
        or not (host == rp_id or host.endswith(f".{rp_id}"))
        # Browsers treat plain http as a secure context only on localhost.
        or (parsed.scheme == "http" and host != "localhost")
    ):
        raise error
    if port is None or port == _DEFAULT_PORTS[parsed.scheme]:
        return f"{parsed.scheme}://{host}"
    return f"{parsed.scheme}://{host}:{port}"
