"""The invite string of knowledge intake (#1176).

The router writes it and the contributor tool reads it, so this module imports
nothing of the router.
"""

from __future__ import annotations

import base64
import ipaddress
import json
from typing import Any
from urllib.parse import urlsplit

INVITE_PREFIX = "mri1."
_FIELDS = {"url": str, "intake_public_key": str, "sources": list, "token": str, "expires": str}


_SCHEME = "the intake URL must use https; plain http is only for localhost or a private address"


def _local(host: str) -> bool:
    """True for localhost, and for a loopback, private or tailnet IP address."""
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_private or _shared(address)


def _shared(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for the shared address space of RFC 6598, which a tailnet uses.

    The standard library gives this range no name of its own: it is the one range that is
    not global and not private. A test compares the result with the range.
    """
    return not (
        address.is_global
        or address.is_private
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def check_scheme(value: str) -> None:
    """HTTPS, or HTTP for a local address. Plain HTTP shows the invite token to the network."""
    parts = urlsplit(value)
    secure = parts.scheme == "https"
    if not secure and not (parts.scheme == "http" and _local(parts.hostname or "")):
        raise ValueError(_SCHEME)


def intake_url(value: str) -> str:
    """The base URL of the upload route: HTTPS, or HTTP for a local or private address."""
    parts = urlsplit(value)
    check_scheme(value)
    if not parts.hostname or parts.username:
        raise ValueError("the intake URL must have a host and no credentials")
    if parts.query or parts.fragment:
        raise ValueError("the intake URL must have no query and no fragment")
    return value.rstrip("/")


def encode_invite(fields: dict[str, Any]) -> str:
    raw = json.dumps(fields, separators=(",", ":")).encode()
    return INVITE_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


_DAMAGED = "the invite is damaged"


def decode_invite(invite: str) -> dict[str, Any]:
    """The fields of an invite string, with a checked URL."""
    text = invite.strip()
    if not text.startswith(INVITE_PREFIX):
        raise ValueError("this is not an intake invite")
    body = text.removeprefix(INVITE_PREFIX)
    try:
        fields = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except ValueError as exc:
        raise ValueError(_DAMAGED) from exc
    if not isinstance(fields, dict) or any(
        not isinstance(fields.get(name), kind) for name, kind in _FIELDS.items()
    ):
        raise ValueError(_DAMAGED)
    if not fields["sources"] or not all(isinstance(s, str) for s in fields["sources"]):
        raise ValueError(_DAMAGED)
    fields["url"] = intake_url(fields["url"])
    return fields
