"""The invite string of knowledge intake (#1176).

The router writes it and the contributor tool reads it, so this module imports
nothing of the router.
"""

from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import urlsplit

INVITE_PREFIX = "mri1."
_FIELDS = {"url": str, "intake_public_key": str, "sources": list, "token": str, "expires": str}


def intake_url(value: str) -> str:
    """The base URL of the upload route: HTTPS, or HTTP for a local or private network."""
    parts = urlsplit(value)
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username:
        raise ValueError("the intake URL must be an http or https URL without credentials")
    if parts.query or parts.fragment:
        raise ValueError("the intake URL must have no query and no fragment")
    return value.rstrip("/")


def encode_invite(fields: dict[str, Any]) -> str:
    raw = json.dumps(fields, separators=(",", ":")).encode()
    return INVITE_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_invite(invite: str) -> dict[str, Any]:
    """The fields of an invite string, with a checked URL."""
    text = invite.strip()
    if not text.startswith(INVITE_PREFIX):
        raise ValueError("this is not an intake invite")
    body = text.removeprefix(INVITE_PREFIX)
    try:
        fields = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except ValueError as exc:
        raise ValueError("the invite is damaged") from exc
    if not isinstance(fields, dict) or any(
        not isinstance(fields.get(name), kind) for name, kind in _FIELDS.items()
    ):
        raise ValueError("the invite is damaged")
    if not fields["sources"] or not all(isinstance(s, str) for s in fields["sources"]):
        raise ValueError("the invite is damaged")
    fields["url"] = intake_url(fields["url"])
    return fields
