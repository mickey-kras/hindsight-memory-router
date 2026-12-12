"""Contributor keys of knowledge intake (#1175).

The router database holds the contributors, so an enrolment, a renewal or a
revocation needs no file edit and no restart, and each replica reads the same
state. The `contributors` list of the source file stays valid as a read-only
seed. A database key always has an expiry: the router sets it at enrolment.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import unquote

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .admin import AdminActor
from .db import Database, Tx
from .errors import HttpError
from .intake_config import Contributor, IntakeConfig, UploadSource
from .repository import insert_event
from .timestamps import iso_format

INTAKE_AUDIT_ID = "knowledge_intake"
# The console and the CLI warn about a key that expires within this time.
WARNING_DAYS = 14
CONTRIBUTORS_PATH = "/admin/intake/contributors"
CONTRIBUTOR_ACTIONS = ("renew", "revoke")
CONTRIBUTOR_ACTION_PATH = re.compile(r"/admin/intake/contributors/([^/]+)/(renew|revoke)")
_DISPLAY_NAME_CHARS = 100
_NO_STORE = {"Cache-Control": "no-store"}

Origin = Literal["database", "file"]


@dataclass(frozen=True, slots=True)
class ContributorKey:
    key_id: str
    public_key: str
    sources: tuple[str, ...]
    expires_at: datetime | None
    origin: Origin
    revoked: bool = False

    def verifier(self) -> Ed25519PublicKey:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(self.public_key))

    def expired(self, at: datetime) -> bool:
        return self.expires_at is not None and at >= self.expires_at

    def accepts(self, source_id: str) -> bool:
        """An enrolled key of this source. The expiry is a separate check, after the signature."""
        return not self.revoked and source_id in self.sources


def canonical_key(public_key: str) -> str:
    """One text form for each key: Base64 has more than one text for the same bytes."""
    return base64.b64encode(base64.b64decode(public_key)).decode("ascii")


def _aware(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


def _parse(value: str | None) -> datetime | None:
    return _aware(datetime.fromisoformat(value)) if value else None


def _state(key: ContributorKey, at: datetime) -> str:
    if key.revoked:
        return "revoked"
    if key.expired(at):
        return "expired"
    if key.expires_at is not None and key.expires_at - at <= timedelta(days=WARNING_DAYS):
        return "expiring"
    return "active"


def exists() -> HttpError:
    return HttpError(409, "intake_contributor_exists", "a contributor has this key ID or key")


def not_found() -> HttpError:
    return HttpError(404, "intake_contributor_not_found", "no database contributor with this ID")


class ContributorDirectory:
    def __init__(self, config: IntakeConfig, db: Database, key_days: int) -> None:
        self.config = config
        self.db = db
        self.key_days = key_days
        self._seed = {
            c.key_id: ContributorKey(
                c.key_id,
                canonical_key(c.public_key),
                tuple(c.sources),
                _aware(c.expires_at),
                "file",
            )
            for c in config.contributors
        }

    async def find(self, key_id: str) -> ContributorKey | None:
        """The key with this ID, also when it is expired or revoked. The file wins."""
        seeded = self._seed.get(key_id)
        if seeded is not None:
            return seeded
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT key_id, public_key, sources, expires_at, revoked_at "
                "FROM intake_contributors WHERE key_id=?",
                (key_id,),
            )
        return _key(row) if row else None

    def upload_sources(self) -> list[str]:
        return [source.id for source in self.config.sources if isinstance(source, UploadSource)]

    def lifetime(self, sources: list[str]) -> timedelta:
        """The shortest lifetime of the sources: an override, or the default of the install."""
        days = [
            source.key_days or self.key_days
            for source in self.config.sources
            if isinstance(source, UploadSource) and source.id in sources
        ]
        return timedelta(days=min(days, default=self.key_days))

    async def list(self, now: datetime | None = None) -> list[dict[str, Any]]:
        at = now or datetime.now(UTC)
        async with self.db.transaction() as tx:
            rows = await tx.fetchall(
                "SELECT key_id, display_name, public_key, sources, created_at, expires_at, "
                "revoked_at FROM intake_contributors ORDER BY created_at DESC, key_id"
            )
            uploads = {
                row["contributor"]: row
                for row in await tx.fetchall(
                    "SELECT contributor, COUNT(*) AS uploads, MAX(received_at) AS last_upload_at "
                    "FROM intake_documents WHERE substr(document_id, 1, 7) = 'upload:' "
                    "GROUP BY contributor"
                )
            }
        seeded = [
            {"key": key, "display_name": None, "created_at": None, "revoked_at": None}
            for key in self._seed.values()
        ]
        stored = [
            {
                "key": _key(row),
                "display_name": row["display_name"],
                "created_at": row["created_at"],
                "revoked_at": row["revoked_at"],
            }
            for row in rows
            if row["key_id"] not in self._seed
        ]
        return [_view(entry, uploads.get(entry["key"].key_id), at) for entry in stored + seeded]

    async def enroll(self, body: Any, actor: str, now: datetime | None = None) -> dict[str, Any]:
        at = now or datetime.now(UTC)
        key, display_name = self.candidate(body)
        expires = at + self.lifetime(list(key.sources))
        async with self.db.transaction() as tx:
            await self.insert(tx, key, display_name, at, expires, actor)
            await audit_event(tx, "enrolled", at, key.key_id, actor, expires, list(key.sources))
        return {"key_id": key.key_id, "expires_at": iso_format(expires)}

    def candidate(self, body: Any) -> tuple[ContributorKey, str | None]:
        """A validated enrolment. The error names the field only, as for the source file."""
        if not isinstance(body, dict):
            raise HttpError(400, "invalid_request", "the body must be an object")
        display_name = body.get("display_name")
        if display_name is not None and (
            not isinstance(display_name, str)
            or not display_name.strip()
            or len(display_name) > _DISPLAY_NAME_CHARS
        ):
            raise HttpError(400, "invalid_request", "display_name is not valid")
        try:
            parsed = Contributor.model_validate(
                {key: body.get(key) for key in ("key_id", "public_key", "sources")}
            )
        except ValidationError as exc:
            fields = ", ".join(sorted({str(error["loc"][0]) for error in exc.errors()}))
            raise HttpError(400, "invalid_request", f"not valid: {fields}") from exc
        uploads = {s.id for s in self.config.sources if isinstance(s, UploadSource)}
        sources = tuple(dict.fromkeys(parsed.sources))
        if set(sources) - uploads:
            raise HttpError(400, "invalid_request", "sources must name upload sources")
        if not parsed.key_id.strip("."):
            # The router removes dot segments from a path, so the action routes cannot name this ID.
            raise HttpError(400, "invalid_request", "not valid: key_id")
        if parsed.key_id in self._seed:
            raise exists()
        public_key = canonical_key(parsed.public_key)
        key = ContributorKey(parsed.key_id, public_key, sources, None, "database")
        return key, display_name.strip() if display_name else None

    async def insert(
        self,
        tx: Tx,
        key: ContributorKey,
        display_name: str | None,
        at: datetime,
        expires: datetime,
        actor: str,
    ) -> None:
        # A revoked row keeps its key ID and its key, so neither comes back with a new enrolment.
        reused = await tx.fetchone(
            "SELECT key_id FROM intake_contributors WHERE public_key=?", (key.public_key,)
        )
        seeded = any(c.public_key == key.public_key for c in self._seed.values())
        if reused or seeded:
            raise exists()
        if not await tx.fetchone(
            "INSERT INTO intake_contributors(key_id, display_name, public_key, sources, "
            "created_at, created_by, expires_at) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT DO NOTHING RETURNING key_id",
            (
                key.key_id,
                display_name,
                key.public_key,
                json.dumps(list(key.sources)),
                iso_format(at),
                actor,
                iso_format(expires),
            ),
        ):
            raise exists()

    async def renew(self, key_id: str, actor: str, now: datetime | None = None) -> dict[str, Any]:
        """Extend the same key by the lifetime, from now. A revoked key does not come back."""
        at = now or datetime.now(UTC)
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT sources FROM intake_contributors WHERE key_id=? AND revoked_at IS NULL",
                (key_id,),
            )
            if row is None:
                raise not_found()
            expires = at + self.lifetime(json.loads(row["sources"]))
            await tx.execute(
                "UPDATE intake_contributors SET expires_at=? WHERE key_id=? AND revoked_at IS NULL",
                (iso_format(expires), key_id),
            )
            await audit_event(tx, "renewed", at, key_id, actor, expires)
        return {"key_id": key_id, "expires_at": iso_format(expires)}

    async def revoke(self, key_id: str, actor: str, now: datetime | None = None) -> dict[str, Any]:
        """The key stops at once. Its documents stay in the Intake list for the reviewer."""
        at = now or datetime.now(UTC)
        async with self.db.transaction() as tx:
            if not await tx.fetchone(
                "UPDATE intake_contributors SET revoked_at=?, revoked_by=? "
                "WHERE key_id=? AND revoked_at IS NULL RETURNING key_id",
                (iso_format(at), actor, key_id),
            ):
                raise not_found()
            await audit_event(tx, "revoked", at, key_id, actor)
        return {"key_id": key_id, "revoked_at": iso_format(at)}


def _key(row: dict[str, Any]) -> ContributorKey:
    return ContributorKey(
        str(row["key_id"]),
        str(row["public_key"]),
        tuple(json.loads(row["sources"])),
        _parse(row["expires_at"]),
        "database",
        row["revoked_at"] is not None,
    )


def _view(entry: dict[str, Any], uploads: dict[str, Any] | None, at: datetime) -> dict[str, Any]:
    key: ContributorKey = entry["key"]
    return {
        "key_id": key.key_id,
        "display_name": entry["display_name"],
        "sources": list(key.sources),
        "origin": key.origin,
        "state": _state(key, at),
        "created_at": entry["created_at"],
        "expires_at": iso_format(key.expires_at) if key.expires_at else None,
        "revoked_at": entry["revoked_at"],
        "last_upload_at": uploads["last_upload_at"] if uploads else None,
        "uploads": int(uploads["uploads"]) if uploads else 0,
    }


async def audit_event(
    tx: Tx,
    outcome: str,
    at: datetime,
    key_id: str,
    actor: str,
    expires: datetime | None = None,
    sources: list[str] | None = None,
) -> None:
    details: dict[str, Any] = {"key_id": key_id}
    if expires is not None:
        details["expires_at"] = iso_format(expires)
    if sources is not None:
        details["sources"] = sources
    await insert_event(
        tx, INTAKE_AUDIT_ID, f"intake_contributor_{outcome}", iso_format(at), details, actor=actor
    )


def key_id_segment(segment: str) -> str:
    try:
        return unquote(segment, errors="strict")
    except UnicodeDecodeError as exc:
        raise HttpError(400, "invalid_path_encoding", "the key ID is not valid UTF-8") from exc


async def contributors_response(
    request: Request,
    pathname: str,
    actor: AdminActor,
    directory: ContributorDirectory,
    body: Any,
) -> Response | None:
    """The contributor routes of the admin API, or None for another intake route."""
    method = request.method
    if pathname == CONTRIBUTORS_PATH and method == "GET":
        listed = {"items": await directory.list(), "upload_sources": directory.upload_sources()}
        return JSONResponse(listed, headers=_NO_STORE)
    if pathname == CONTRIBUTORS_PATH and method == "POST":
        result = await directory.enroll(body, actor.label)
        return JSONResponse(result, status_code=201, headers=_NO_STORE)
    match = CONTRIBUTOR_ACTION_PATH.fullmatch(pathname)
    if match is None or method != "POST":
        return None
    key_id = key_id_segment(match.group(1))
    act = directory.renew if match.group(2) == "renew" else directory.revoke
    return JSONResponse(await act(key_id, actor.label), headers=_NO_STORE)
