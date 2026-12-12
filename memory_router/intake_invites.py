"""Invites of knowledge intake (#1176): one string enrolls one contributor key.

The operator makes an invite for a display name and some sources. The invite
string holds the intake URL, the intake public key, the source IDs and a
one-time token. The contributor tool makes the signing key on the contributor
machine and sends only the public key with the token. The router stores the
hash of the token, so the database cannot enroll a key.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .db import Tx
from .errors import HttpError
from .intake_config import MAX_KEY_DAYS, UploadSource
from .intake_contributors import (
    INTAKE_AUDIT_ID,
    ContributorDirectory,
    audit_event,
    canonical_key,
    exists,
)
from .intake_invite_code import encode_invite, intake_url
from .rate_limit import Bucket, RateLimiter
from .repository import insert_event
from .timestamps import iso_format

INVITES_PATH = "/admin/intake/invites"
ENROLMENTS_PATH = "/v1/intake/enrolments"
DEFAULT_INVITE_HOURS = 24
MAX_INVITE_HOURS = 168
# Requests with a token that is not valid, for the whole install. A valid token is never limited.
_FAILED_PER_HOUR = 60
_HOUR_MS = 3_600_000
_SLUG = re.compile(r"[^a-z0-9]+")


class InviteRequest(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True)

    display_name: str = Field(min_length=1, max_length=100)
    sources: list[str] = Field(min_length=1, max_length=50)
    key_days: int | None = Field(None, ge=1, le=MAX_KEY_DAYS)
    expires_in_hours: int = Field(DEFAULT_INVITE_HOURS, ge=1, le=MAX_INVITE_HOURS)


class Enrolment(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    token: str = Field(min_length=20, max_length=100)
    public_key: str = Field(min_length=40, max_length=64)


def rejected() -> HttpError:
    # One answer for an unknown, used and expired token, so tokens cannot be probed.
    return HttpError(403, "intake_invite_rejected", "the invite is not valid")


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def key_id_for(display_name: str) -> str:
    """A readable key ID with a random suffix: the name is a label, not an identity."""
    slug = _SLUG.sub("-", display_name.casefold()).strip("-")[:40] or "contributor"
    return f"{slug}-{secrets.token_hex(3)}"


class IntakeInvites:
    def __init__(
        self,
        directory: ContributorDirectory,
        intake_public_key: X25519PublicKey,
        limiter: RateLimiter,
        url: str | None,
    ) -> None:
        self.directory = directory
        self.db = directory.db
        self.limiter = limiter
        self.url = intake_url(url) if url else None
        raw = intake_public_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.intake_public_key = base64.b64encode(raw).decode("ascii")

    def request(self, body: Any) -> InviteRequest:
        """A validated invite request. The error names the field only."""
        try:
            request = InviteRequest.model_validate(body)
        except ValidationError as exc:
            fields = ", ".join(sorted({str(error["loc"][0]) for error in exc.errors()}))
            raise HttpError(400, "invalid_request", f"not valid: {fields}") from exc
        uploads = {s.id for s in self.directory.config.sources if isinstance(s, UploadSource)}
        if set(request.sources) - uploads or not request.display_name.strip():
            raise HttpError(400, "invalid_request", "not valid: sources or display_name")
        return request

    async def create(self, body: Any, actor: str, now: datetime | None = None) -> dict[str, Any]:
        at = now or datetime.now(UTC)
        request = self.request(body)
        if self.url is None:
            raise HttpError(
                409, "intake_url_not_configured", "set MEMORY_ROUTER_INTAKE_URL to make invites"
            )
        sources = list(dict.fromkeys(request.sources))
        token = secrets.token_urlsafe(32)
        invite_id = secrets.token_hex(8)
        expires = at + timedelta(hours=request.expires_in_hours)
        name = request.display_name.strip()
        async with self.db.transaction() as tx:
            await tx.execute(
                "INSERT INTO intake_invites(token_hash, invite_id, display_name, sources, "
                "key_days, created_at, created_by, expires_at) VALUES(?,?,?,?,?,?,?,?)",
                (
                    _token_hash(token),
                    invite_id,
                    name,
                    json.dumps(sources),
                    request.key_days,
                    iso_format(at),
                    actor,
                    iso_format(expires),
                ),
            )
            details = {
                "invite_id": invite_id,
                "sources": sources,
                "expires_at": iso_format(expires),
            }
            await insert_event(
                tx, INTAKE_AUDIT_ID, "intake_invite_created", iso_format(at), details, actor=actor
            )
        invite = encode_invite(
            {
                "url": self.url,
                "intake_public_key": self.intake_public_key,
                "sources": sources,
                "token": token,
                "expires": iso_format(expires),
            }
        )
        # The only time the router shows the token: it keeps the hash.
        return {"invite_id": invite_id, "invite": invite, "expires_at": iso_format(expires)}

    async def redeem(self, body: Any, now: datetime | None = None) -> dict[str, Any]:
        """Enroll the public key of a valid, unused invite. The invite then stops."""
        at = now or datetime.now(UTC)
        try:
            enrolment = Enrolment.model_validate(body)
        except ValidationError as exc:
            raise await self._refuse(at) from exc
        token_hash = _token_hash(enrolment.token)
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "UPDATE intake_invites SET used_at=? WHERE token_hash=? AND used_at IS NULL "
                "AND expires_at>? RETURNING invite_id, display_name, sources, key_days",
                (iso_format(at), token_hash, iso_format(at)),
            )
            if row is not None:
                result = await self._enroll(tx, row, enrolment.public_key, at)
                await tx.execute(
                    "UPDATE intake_invites SET key_id=? WHERE token_hash=?",
                    (result["key_id"], token_hash),
                )
                return result
            again = await self._enrolled(tx, token_hash, enrolment.public_key)
        if again is not None:
            return again
        raise await self._refuse(at)

    async def _enrolled(self, tx: Tx, token_hash: str, public_key: str) -> dict[str, Any] | None:
        """The answer of an enrolment that this token and this key already made.

        A contributor whose first answer was lost sends the same request again. The request
        gives nothing new: it needs the token and the key that the router already enrolled.
        """
        row = await tx.fetchone(
            "SELECT c.key_id, c.public_key, c.sources, c.expires_at FROM intake_invites i "
            "JOIN intake_contributors c ON c.key_id=i.key_id "
            "WHERE i.token_hash=? AND i.used_at IS NOT NULL AND c.revoked_at IS NULL",
            (token_hash,),
        )
        if row is None:
            return None
        try:
            same = hmac.compare_digest(canonical_key(public_key), str(row["public_key"]))
        except ValueError:
            return None
        if not same:
            return None
        return {
            "key_id": row["key_id"],
            "sources": json.loads(row["sources"]),
            "expires_at": row["expires_at"],
        }

    async def _enroll(
        self, tx: Tx, row: dict[str, Any], public_key: str, at: datetime
    ) -> dict[str, Any]:
        sources = [str(source) for source in json.loads(row["sources"])]
        key_id = key_id_for(str(row["display_name"]))
        body = {"key_id": key_id, "public_key": public_key, "sources": sources}
        try:
            key, _ = self.directory.candidate(body)
        except HttpError as exc:
            if exc.status == 409:
                raise exists() from exc
            # A key that is not valid does not use the invite: the transaction rolls back.
            raise HttpError(400, "invalid_request", "not valid: public_key") from exc
        days = row["key_days"]
        lifetime = timedelta(days=int(days)) if days else self.directory.lifetime(sources)
        expires = at + lifetime
        actor = f"invite:{row['invite_id']}"
        await self.directory.insert(tx, key, str(row["display_name"]), at, expires, actor)
        await audit_event(tx, "enrolled", at, key_id, actor, expires, sources)
        return {"key_id": key_id, "sources": sources, "expires_at": iso_format(expires)}

    async def _refuse(self, at: datetime) -> HttpError:
        bucket = Bucket("intake:enrolment-failed", _FAILED_PER_HOUR, _HOUR_MS)
        try:
            await self.limiter.consume_many([bucket], int(at.timestamp() * 1000))
        except HttpError as exc:
            if exc.status != 429:
                raise
            return HttpError(429, "intake_rate_limited", "too many enrolment attempts")
        return rejected()


_MAX_ENROLMENT_BYTES = 1024


async def enrolment_response(request: Request, invites: IntakeInvites) -> Response:
    """The enrolment route: no token of the router, because the invite token authenticates it."""
    if request.method != "POST":
        raise HttpError(405, "method_not_allowed", "use POST")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > _MAX_ENROLMENT_BYTES:
            raise HttpError(413, "payload_too_large", "payload too large")
    try:
        document = json.loads(bytes(body))
    except ValueError:
        document = None
    result = await invites.redeem(document)
    return JSONResponse(result, status_code=201, headers={"Cache-Control": "no-store"})
