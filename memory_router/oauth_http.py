"""HTTP routes of the OAuth server: public edge endpoints and the tailnet consent page."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qsl

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from .config import RouterSettings, public_edge_settings
from .db import Database
from .edge_webhook import edge_webhook
from .errors import HttpError
from .hardware_key import HardwareKeyService, parse_step_up
from .oauth_server import CONSENT_PATH, OAuthError, OAuthServer, RedirectError
from .oauth_store import AUDIT_ID, OAuthStore
from .principals import PrincipalResolver
from .rate_limit import Bucket, InMemoryRateLimiter
from .repository import insert_event
from .timestamps import iso_now

MAX_FORM_BYTES = 8_192
MAX_JSON_BYTES = 16_384
_LIMITS = {
    "authorize": Bucket("edge:authorize", 30, 60_000),
    "token": Bucket("edge:token", 120, 60_000),
    "register": Bucket("edge:register", 20, 3_600_000),
    "revoke": Bucket("edge:revoke", 60, 60_000),
}
_NO_STORE = {"Cache-Control": "no-store"}
_PAGE_HEADERS = {
    **_NO_STORE,
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve a connection</title>
<script src="/oauth/consent/consent.js" defer></script>
</head>
<body>
<main>
<h1>Approve a connection to your memory router</h1>
<dl>
<dt>Client</dt><dd id="client">Loading</dd>
<dt>Client ID</dt><dd id="client-id"></dd>
<dt>Returns to</dt><dd id="redirect"></dd>
<dt>Acts as</dt><dd id="principal"></dd>
<dt>Access</dt><dd id="scopes"></dd>
</dl>
<p>Approve only a connection that you started yourself. Approval needs your security key.</p>
<div id="actions" hidden>
<button id="approve" type="button">Approve with security key</button>
<button id="deny" type="button">Deny</button>
</div>
<p id="status" role="status"></p>
</main>
</body>
</html>
"""
_SCRIPT = """"use strict";
const b64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
  .replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
const bin = (text) => Uint8Array.from(
  atob(text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "=")),
  (c) => c.charCodeAt(0));
const request = new URLSearchParams(location.search).get("request") || "";
const show = (id, text) => { document.getElementById(id).textContent = text; };
let stepUp = null;
async function post(path, body) {
  const response = await fetch(path, {
    method: "POST", credentials: "omit",
    headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  const data = await response.json();
  if (!response.ok) throw new Error(data.error_description || data.message || data.error);
  return data;
}
async function load() {
  try {
    const details = await post("/oauth/consent/details", {request});
    show("client", details.client_name);
    show("client-id", details.client_id);
    show("redirect", details.redirect_host);
    show("principal", details.principal);
    show("scopes", details.scopes.join(", "));
    stepUp = details.step_up;
    document.getElementById("actions").hidden = false;
  } catch (error) {
    document.getElementById("actions").hidden = true;
    show("status", error.message);
  }
}
async function approve() {
  try {
    const options = stepUp.public_key;
    const assertion = await navigator.credentials.get({publicKey: {
      ...options,
      challenge: bin(options.challenge),
      allowCredentials: (options.allowCredentials || []).map((c) => ({...c, id: bin(c.id)}))}});
    const reply = assertion.response;
    const credential = {
      id: assertion.id, rawId: b64(assertion.rawId), type: assertion.type,
      clientExtensionResults: assertion.getClientExtensionResults(),
      response: {
        authenticatorData: b64(reply.authenticatorData),
        clientDataJSON: b64(reply.clientDataJSON),
        signature: b64(reply.signature),
        userHandle: reply.userHandle ? b64(reply.userHandle) : null}};
    const result = await post("/oauth/consent/approve", {
      request, step_up: {challenge_id: stepUp.challenge_id, credential}});
    location.assign(result.redirect);
  } catch (error) {
    show("status", error.message);
    await load();
  }
}
async function deny() {
  try {
    location.assign((await post("/oauth/consent/deny", {request})).redirect);
  } catch (error) {
    show("status", error.message);
  }
}
document.getElementById("approve").addEventListener("click", approve);
document.getElementById("deny").addEventListener("click", deny);
load();
"""


async def start_oauth(
    db: Database,
    settings: RouterSettings,
    keys: HardwareKeyService | None,
    resolver: PrincipalResolver | None,
) -> OAuthServer | None:
    """The OAuth server of an enabled edge. With the edge off, every token is revoked."""
    store = OAuthStore(db)
    edge = public_edge_settings(settings)
    if edge is None or keys is None:
        if revoked := await store.revoke_all():
            async with db.transaction() as tx:
                details = {"families": revoked, "reason": "public_edge_disabled"}
                await insert_event(tx, AUDIT_ID, "oauth_tokens_revoked", iso_now(), details)
        return None
    missing = [
        principal
        for _, principal in edge.principals
        if resolver is None or resolver.connector_session(principal, "-") is None
    ]
    if missing:
        raise RuntimeError(
            "MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS names principals that are not connector "
            f"principals of the principal registry: {', '.join(missing)}"
        )
    await store.initialize()
    return OAuthServer(edge, store, keys, webhook=edge_webhook(edge.webhook_url))


async def _body(request: Request, limit: int) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > limit:
            raise OAuthError("invalid_request", "the request body is too large", status=413)
    return bytes(body)


async def _form(request: Request) -> dict[str, str]:
    """A form body; RFC 6749 parameters must not repeat."""
    if request.headers.get("content-type", "").split(";")[0].strip() != (
        "application/x-www-form-urlencoded"
    ):
        raise OAuthError("invalid_request", "the body must be a form")
    pairs = parse_qsl((await _body(request, MAX_FORM_BYTES)).decode(errors="replace"))
    form = dict(pairs)
    if len(form) != len(pairs):
        raise OAuthError("invalid_request", "a parameter is repeated")
    return form


async def _json(request: Request) -> Any:
    try:
        return json.loads(await _body(request, MAX_JSON_BYTES))
    except ValueError:
        raise OAuthError("invalid_request", "the body must be JSON") from None


def _error(error: OAuthError | HttpError) -> JSONResponse:
    if isinstance(error, OAuthError):
        headers = {"WWW-Authenticate": "Bearer"} if error.status == 401 else {}
        return JSONResponse(error.body(), status_code=error.status, headers=headers)
    if error.status == 429:
        body = {"error": "temporarily_unavailable", "error_description": error.message}
        retry = error.headers.get("retry-after", "60")
        return JSONResponse(body, status_code=429, headers={"Retry-After": retry})
    return JSONResponse(error.body(), status_code=error.status, headers=error.headers)


def edge_routes(server: Callable[[], OAuthServer | None]) -> list[Route]:
    """The OAuth endpoints of the public edge; each one has a global rate limit."""
    limiter = InMemoryRateLimiter()

    async def ready(name: str) -> OAuthServer:
        await limiter.consume_many([_LIMITS[name]])
        current = server()
        if current is None:
            raise OAuthError("temporarily_unavailable", "the server is starting", status=503)
        return current

    async def authorize(request: Request) -> Response:
        query = dict(request.query_params)
        if len(query) != len(request.query_params.multi_items()):
            return _error(OAuthError("invalid_request", "a parameter is repeated"))
        try:
            location = await (await ready("authorize")).authorize(query)
        except RedirectError as error:
            location = error.redirect
        except (OAuthError, HttpError) as error:
            return _error(error)
        return RedirectResponse(location, status_code=302)

    async def token(request: Request) -> Response:
        try:
            current = await ready("token")
            return JSONResponse(await current.token(await _form(request)))
        except (OAuthError, HttpError) as error:
            return _error(error)

    async def register(request: Request) -> Response:
        try:
            current = await ready("register")
            return JSONResponse(await current.register(await _json(request)), status_code=201)
        except (OAuthError, HttpError) as error:
            return _error(error)

    async def revoke(request: Request) -> Response:
        try:
            current = await ready("revoke")
            await current.revoke(await _form(request))
        except (OAuthError, HttpError) as error:
            return _error(error)
        return Response(status_code=200)

    return [
        Route("/oauth/authorize", authorize, methods=["GET"]),
        Route("/oauth/token", token, methods=["POST"]),
        Route("/oauth/register", register, methods=["POST"]),
        Route("/oauth/revoke", revoke, methods=["POST"]),
    ]


async def consent_response(request: Request, pathname: str, server: OAuthServer) -> Response:
    """The tailnet consent page. Its POST routes accept only the consent origin."""
    action = pathname[len(CONSENT_PATH) :]
    if request.method == "GET" and action == "":
        return Response(_PAGE, media_type="text/html; charset=utf-8", headers=_PAGE_HEADERS)
    if request.method == "GET" and action == "/consent.js":
        return Response(_SCRIPT, media_type="text/javascript", headers=_PAGE_HEADERS)
    if request.method != "POST" or action not in ("/details", "/approve", "/deny"):
        return JSONResponse({"error": "not_found"}, status_code=404, headers=_NO_STORE)
    if request.headers.get("origin") != server.settings.consent_origin:
        return JSONResponse({"error": "forbidden_origin"}, status_code=403, headers=_NO_STORE)
    try:
        body = await _json(request)
        request_id = body.get("request") if isinstance(body, dict) else None
        if not isinstance(request_id, str) or not 0 < len(request_id) <= 64:
            raise OAuthError("invalid_request", "request is required")
        if action == "/details":
            result: dict[str, Any] = await server.consent(request_id)
        elif action == "/approve":
            proof = parse_step_up(body.get("step_up"))
            result = {"redirect": await server.approve(request_id, proof)}
        else:
            result = {"redirect": await server.deny(request_id)}
    except (OAuthError, HttpError) as error:
        response = _error(error)
        response.headers.update(_NO_STORE)
        return response
    return JSONResponse(result, headers=_NO_STORE)
