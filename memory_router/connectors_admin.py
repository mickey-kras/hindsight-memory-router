"""The console's connector list (#1027): the approved connections, revoke one, or revoke all.

In hardware-key mode, each revocation needs a fresh assertion bound to the action and,
for one connection, to its family ID.
"""

from __future__ import annotations

import re

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .admin import AdminActor
from .errors import HttpError
from .oauth_server import OAuthServer

PREFIX = "/admin/connectors"
REVOKE_ALL_PATH = "/admin/connectors/revoke-all"
# A family ID is secrets.token_urlsafe(16): 22 base64url characters.
REVOKE_PATH = re.compile(r"/admin/connectors/families/([A-Za-z0-9_-]{22})/revoke")
_NO_STORE = {"Cache-Control": "no-store"}


def _item(row: dict[str, object]) -> dict[str, object]:
    return {
        "family_id": row["family_id"],
        "client_id": row["client_id"],
        "client_name": row["client_name"] or row["client_id"],
        "principal": row["principal_id"],
        "scopes": str(row["scope"]).split(),
        "created_at_ms": row["created_at_ms"],
        "expires_at_ms": row["expires_at_ms"],
        "first_used_at_ms": row["first_used_at_ms"],
    }


async def connectors_admin(
    request: Request, pathname: str, actor: AdminActor, oauth: OAuthServer | None
) -> Response | None:
    if pathname != PREFIX and not pathname.startswith(PREFIX + "/"):
        return None
    if oauth is None:
        raise HttpError(404, "admin_endpoint_not_found", "the public edge is off")
    method = request.method
    if method == "GET" and pathname == PREFIX:
        items = [_item(row) for row in await oauth.store.families()]
        return JSONResponse({"items": items}, headers=_NO_STORE)
    if method == "POST" and (match := REVOKE_PATH.fullmatch(pathname)):
        family_id = match.group(1)
        if not await oauth.store.revoke_family(family_id, actor.label):
            raise HttpError(404, "connector_not_found", "no live connection has this family ID")
        return JSONResponse({"family_id": family_id, "status": "revoked"}, headers=_NO_STORE)
    if method == "POST" and pathname == REVOKE_ALL_PATH:
        revoked = await oauth.store.revoke_live(actor.label)
        return JSONResponse({"revoked": revoked}, headers=_NO_STORE)
    raise HttpError(404, "admin_endpoint_not_found", "admin endpoint not found")
