"""Operator upload of knowledge intake (#1177): the console sends a file to an admin route.

The router seals the file to the intake key at once, with the operator as the
contributor, and then uses the registry, the conversion, the scan, the review
and the publication of a contributor upload. The body is the file. A header
holds the file name, the title, the metadata, the SHA-256 and, in hardware-key
mode, the security key assertion, so the gate confirms the action before the
router reads the body.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import PurePosixPath
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.requests import Request

from .errors import HttpError

# "@" is not valid in the key ID of a contributor, so no enrolment can take this ID.
OPERATOR_KEY_ID = "operator@console"
OPERATOR_UPLOAD_PATH = re.compile(r"/admin/intake/sources/([a-z0-9][a-z0-9-]{0,63})/uploads")
UPLOAD_ACTION = "intake_upload"
UPLOAD_HEADER = "x-intake-upload"
_MAX_HEADER_CHARS = 16_384
_SIGNING_INFO = b"memory-router knowledge intake operator signing key v1"


class OperatorUpload(BaseModel):
    """The fields of the upload header. `step_up` is for the hardware-key gate."""

    model_config = ConfigDict(extra="ignore", strict=True)

    filename: str = Field(min_length=1, max_length=255)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    title: str | None = Field(None, min_length=1, max_length=500)
    metadata: dict[str, str] = Field(default_factory=dict, max_length=20)

    @property
    def format(self) -> str:
        return PurePosixPath(self.filename).suffix.removeprefix(".").lower()

    @property
    def final_title(self) -> str:
        return self.title or PurePosixPath(self.filename).stem or self.filename


def operator_signing_key(intake_key: X25519PrivateKey) -> Ed25519PrivateKey:
    """The signing key of operator envelopes. Each replica derives it from the intake key.

    Thus an operator envelope has the format of a contributor envelope, and a change
    of the stored envelope without the intake key file does not pass the signature check.
    """
    raw = intake_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    seed = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_SIGNING_INFO).derive(raw)
    return Ed25519PrivateKey.from_private_bytes(seed)


def upload_header(request: Request) -> dict[str, Any]:
    """The JSON object of the upload header (base64url)."""
    value = request.headers.get(UPLOAD_HEADER, "")
    if not value or len(value) > _MAX_HEADER_CHARS:
        raise HttpError(400, "invalid_request", f"the {UPLOAD_HEADER} header is necessary")
    try:
        fields = json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
    except ValueError as exc:
        raise HttpError(400, "invalid_request", f"the {UPLOAD_HEADER} header is not valid") from exc
    if not isinstance(fields, dict):
        raise HttpError(400, "invalid_request", f"the {UPLOAD_HEADER} header is not valid")
    return fields


def upload_fields(fields: dict[str, Any]) -> OperatorUpload:
    try:
        return OperatorUpload.model_validate(fields)
    except ValidationError as exc:
        names = ", ".join(sorted({str(error["loc"][0]) for error in exc.errors()}))
        raise HttpError(400, "invalid_request", f"not valid: {names}") from exc


def digest_matches(file: bytes, sha256: str) -> bool:
    return hashlib.sha256(file).hexdigest() == sha256
