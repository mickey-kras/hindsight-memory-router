"""The upload route of knowledge intake (#1026).

The envelope signature authenticates the contributor, so this route takes no
bearer token. Deployments expose it only to contributors, for example on a
private network node.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .errors import HttpError
from .intake_envelope import MAGIC, EnvelopeError, prefix_key_id
from .intake_uploads import IntakeUploads, envelope_limit, rejected, too_large

PREFIX = "/v1/intake/"
_UPLOAD = re.compile(r"/v1/intake/sources/([a-z0-9][a-z0-9-]{0,63})/uploads")


async def upload_response(request: Request, pathname: str, uploads: IntakeUploads) -> Response:
    match = _UPLOAD.fullmatch(pathname)
    if match is None:
        raise HttpError(404, "not_found", "not found")
    if request.method != "POST":
        raise HttpError(405, "method_not_allowed", "use POST")
    source = uploads.upload_source(match.group(1))
    limit = envelope_limit(source)
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > limit:
        raise too_large()
    body = bytearray()
    key_checked = False
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > limit:
            raise too_large()
        if not key_checked:
            key_checked = _check_prefix(body, uploads, source.id)
    result = await uploads.receive(source.id, bytes(body))
    return JSONResponse(result, status_code=202, headers={"Cache-Control": "no-store"})


def _check_prefix(body: bytearray, uploads: IntakeUploads, source_id: str) -> bool:
    if len(body) >= len(MAGIC) and not body.startswith(MAGIC):
        raise HttpError(400, "invalid_envelope", "not an intake envelope")
    try:
        key_id = prefix_key_id(bytes(body[:1024]))
    except EnvelopeError as exc:
        raise rejected() from exc
    if key_id is None:
        return False
    # Reject unknown contributors before buffering the rest of the body.
    if uploads.config.contributor(key_id, source_id, datetime.now(UTC)) is None:
        raise rejected()
    return True
