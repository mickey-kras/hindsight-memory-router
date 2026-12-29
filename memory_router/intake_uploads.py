"""The `upload` intake source (#1026): receive, check and register one envelope.

The intake keeps the ciphertext and the signature at rest. It decrypts an
envelope only to check the file type and its digest; review, conversion and
publishing read the stored envelope again later.
"""

from __future__ import annotations

import base64
import json
import re
import unicodedata
import zipfile
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from .db import Database, Tx
from .errors import HttpError
from .intake_config import IntakeConfig, UploadSource
from .intake_contributors import ContributorDirectory
from .intake_envelope import (
    MAX_HEADER_BYTES,
    EnvelopeError,
    UploadHeader,
    open_envelope,
    parse,
    seal,
    verify,
)
from .intake_operator import (
    OPERATOR_KEY_ID,
    OperatorUpload,
    digest_matches,
    operator_signing_key,
)
from .rate_limit import ADVISORY_LOCK_SQL, Bucket, RateLimiter
from .repository import insert_event
from .timestamps import iso_format

INTAKE_AUDIT_ID = "knowledge_intake"
_HOUR_MS = 3_600_000
DEFAULT_KEY_DAYS = 90
_EPUB_MIMETYPE = b"application/epub+zip"


def too_large() -> HttpError:
    return HttpError(413, "intake_upload_too_large", "the upload exceeds the source limit")


def envelope_limit(source: UploadSource) -> int:
    """The file limit plus the framing, the header and the AEAD tag of the envelope."""
    return source.max_bytes + MAX_HEADER_BYTES + 1024


def rejected() -> HttpError:
    # One answer for an unknown, revoked or wrongly signed key, so keys cannot be probed.
    return HttpError(
        403, "contributor_key_rejected", "the envelope is not signed by an enrolled key"
    )


def expired() -> HttpError:
    # Only the holder of the key gets this answer: the router checks the signature first.
    return HttpError(403, "contributor_key_expired", "the contributor key is expired")


def _normalized(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def file_type_matches(format_: str, file: bytes) -> bool:
    """Check the declared format against the bytes; extensions are not trusted."""
    if format_ == "pdf":
        return file.startswith(b"%PDF-")
    if format_ == "epub":
        # The OCF container stores an uncompressed `mimetype` entry first.
        if not file.startswith(b"PK\x03\x04"):
            return False
        try:
            with zipfile.ZipFile(BytesIO(file)) as archive:
                first = archive.infolist()[0]
                # Bit 0 marks an encrypted entry, which zipfile cannot read without a password.
                return (
                    first.filename == "mimetype"
                    and first.compress_type == zipfile.ZIP_STORED
                    and not first.flag_bits & 0x1
                    and archive.read(first) == _EPUB_MIMETYPE
                )
        except (zipfile.BadZipFile, IndexError, OSError, ValueError):
            return False
    try:
        text = file.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return "\0" not in text


def identity_keys(header: UploadHeader) -> tuple[str, str]:
    """The work key links editions; the edition key finds a new version of one."""
    metadata = {key.casefold(): value for key, value in header.metadata.items()}
    # JSON arrays keep the components apart, so a "|" in a title cannot join two books.
    parts = [_normalized(header.title), _normalized(metadata.get("author", ""))]
    isbn = re.sub(r"[^0-9X]", "", metadata.get("isbn", "").upper())
    edition = ["isbn", isbn] if isbn else [*parts, _normalized(metadata.get("edition", ""))]
    return json.dumps(parts), json.dumps(edition)


class IntakeUploads:
    def __init__(
        self,
        config: IntakeConfig,
        db: Database,
        limiter: RateLimiter,
        private_key: X25519PrivateKey,
        contributors: ContributorDirectory | None = None,
    ) -> None:
        self.contributors = contributors or ContributorDirectory(config, db, DEFAULT_KEY_DAYS)
        self.config = config
        self.db = db
        self.limiter = limiter
        self.private_key = private_key

    def upload_source(self, source_id: str) -> UploadSource:
        source = self.config.source(source_id)
        if not isinstance(source, UploadSource):
            raise HttpError(404, "intake_source_not_found", "no upload source with this id")
        return source

    async def receive(
        self, source_id: str, data: bytes, now: datetime | None = None
    ) -> dict[str, Any]:
        source = self.upload_source(source_id)
        at = now or datetime.now(UTC)
        if len(data) > envelope_limit(source):
            raise too_large()
        try:
            envelope = parse(data)
        except EnvelopeError as exc:
            raise HttpError(400, "invalid_envelope", str(exc)) from exc
        contributor = await self.contributors.find(envelope.key_id)
        if contributor is None or not contributor.accepts(source_id):
            raise rejected()
        try:
            verify(envelope, source_id, contributor.verifier())
        except EnvelopeError as exc:
            raise rejected() from exc
        if contributor.expired(at):
            raise expired()
        bucket = Bucket(f"intake:{contributor.key_id}", source.uploads_per_hour, _HOUR_MS)
        try:
            await self.limiter.consume_many([bucket], int(at.timestamp() * 1000))
        except HttpError as exc:
            if exc.status != 429:
                raise
            raise HttpError(429, "intake_rate_limited", "too many uploads for this key") from exc
        try:
            header, file = open_envelope(envelope, source_id, self.private_key)
        except EnvelopeError as exc:
            raise HttpError(400, "invalid_envelope", str(exc)) from exc
        if header.size > source.max_bytes:
            raise too_large()
        if header.format not in source.formats or not file_type_matches(header.format, file):
            raise HttpError(415, "intake_format_rejected", "the file type is not accepted")
        result = await self._register(source, contributor.key_id, header, data, iso_format(at))
        if contributor.expires_at is not None:
            # Only the holder of the key gets this answer, so the tool can show a renewal.
            result["key_expires_at"] = iso_format(contributor.expires_at)
        return result

    async def operator_upload(
        self,
        source_id: str,
        file: bytes,
        fields: OperatorUpload,
        actor: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Seal a file of the operator and register it as a contributor upload.

        The limits of the source apply: the size, the formats and the type of the bytes.
        """
        source = self.upload_source(source_id)
        at = now or datetime.now(UTC)
        if not 0 < len(file) <= source.max_bytes:
            raise too_large() if file else HttpError(400, "invalid_request", "the file is empty")
        if not digest_matches(file, fields.sha256):
            raise HttpError(400, "invalid_request", "the file does not match sha256")
        format_ = fields.format
        if format_ not in source.formats or not file_type_matches(format_, file):
            raise HttpError(415, "intake_format_rejected", "the file type is not accepted")
        # The fields passed the checks of the upload header, and the format is one of the source.
        header = UploadHeader(
            filename=fields.filename,
            format=format_,
            title=fields.final_title,
            metadata=fields.metadata,
            file_sha256=fields.sha256,
            size=len(file),
        )
        data = seal(
            file,
            header,
            source_id=source.id,
            key_id=OPERATOR_KEY_ID,
            signing_key=operator_signing_key(self.private_key),
            intake_key=self.private_key.public_key(),
        )
        return await self._register(source, OPERATOR_KEY_ID, header, data, iso_format(at), actor)

    async def _register(
        self,
        source: UploadSource,
        key_id: str,
        header: UploadHeader,
        data: bytes,
        at: str,
        actor: str | None = None,
    ) -> dict[str, Any]:
        work, edition = identity_keys(header)
        document_id = f"upload:{source.id}:{header.file_sha256}"
        async with self.db.transaction() as tx:
            if tx.dialect == "postgres":
                # SQLite transactions are already serialized by BEGIN IMMEDIATE.
                await tx.execute(ADVISORY_LOCK_SQL, (f"intake:{source.id}:{key_id}:{edition}",))
            # The head of the version chain, so a timestamp tie cannot pick an older version.
            supersedes = await tx.fetchone(
                "SELECT document_id FROM intake_documents d WHERE source_id=? AND edition_key=? "
                "AND contributor=? AND status<>'removed' AND NOT EXISTS (SELECT 1 FROM "
                "intake_documents n WHERE n.supersedes=d.document_id AND n.status<>'removed') "
                "ORDER BY received_at DESC, document_id LIMIT 1",
                (source.id, edition, key_id),
            )
            edition_of = await tx.fetchone(
                "SELECT document_id FROM intake_documents WHERE source_id=? AND work_key=? "
                "AND edition_key<>? ORDER BY received_at, document_id LIMIT 1",
                (source.id, work, edition),
            )
            row = {
                "document_id": document_id,
                "source_id": source.id,
                "contributor": key_id,
                "file_sha256": header.file_sha256,
                "format": header.format,
                "title": header.title,
                "author": (header.metadata.get("author") or "")[:200] or None,
                "size": header.size,
                "work_key": work,
                "edition_key": edition,
                "edition_of": edition_of["document_id"] if edition_of else None,
                "supersedes": supersedes["document_id"] if supersedes else None,
                "status": "received",
                "received_at": at,
                "updated_at": at,
            }
            # The unique index decides a duplicate, so two concurrent uploads cannot both register.
            if not await tx.fetchone(
                f"INSERT INTO intake_documents({','.join(row)}) "  # nosec B608  # noqa: S608
                f"VALUES({','.join('?' * len(row))}) "
                "ON CONFLICT DO NOTHING RETURNING document_id",
                tuple(row.values()),
            ):
                raise await _duplicate(tx, document_id)
            await tx.execute(
                "INSERT INTO intake_envelopes(document_id, envelope) VALUES(?,?)",
                (document_id, base64.b64encode(data).decode("ascii")),
            )
            details = {key: row[key] for key in ("document_id", "source_id", "format", "size")}
            if actor is not None:
                # An operator upload names the person and the digest: no signature of a person exists.
                details["file_sha256"] = header.file_sha256
            await insert_event(
                tx, INTAKE_AUDIT_ID, "intake_received", at, details, actor=actor or key_id
            )
        return {
            key: row[key]
            for key in ("document_id", "status", "edition_of", "supersedes")
            if row[key] is not None
        }


def load_intake_key(path: str | None) -> X25519PrivateKey:
    """The intake's X25519 private key from a PKCS#8 PEM file; never from the environment."""
    if not path:
        raise RuntimeError("an intake source needs MEMORY_ROUTER_INTAKE_KEY_FILE")
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise RuntimeError("the intake key file is not a readable PEM private key") from exc
    if not isinstance(key, X25519PrivateKey):
        raise RuntimeError("the intake key must be an X25519 private key")
    return key


def configured_uploads(
    config: IntakeConfig,
    key: X25519PrivateKey,
    db: Database,
    limiter: RateLimiter,
    contributors: ContributorDirectory,
) -> IntakeUploads | None:
    if not any(source.kind == "upload" for source in config.sources):
        return None
    return IntakeUploads(config, db, limiter, key, contributors)


async def _duplicate(tx: Tx, document_id: str) -> HttpError:
    removal = await tx.fetchone(
        "SELECT document_id FROM intake_removals WHERE document_id=?", (document_id,)
    )
    if removal:
        return HttpError(
            409,
            "intake_removal_in_progress",
            "the router still removes this content. Try again in 20 minutes.",
        )
    return HttpError(409, "intake_duplicate", "this content was already uploaded")
