"""The single-owner OAuth authorization server of the public edge.

Every authorization needs the owner's security key on the tailnet consent page. The
public edge only starts requests and exchanges codes and refresh tokens for tokens.
"""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, TypedDict
from urllib.parse import urlencode, urlsplit

import httpx

from .canonical import canonical_json
from .edge_webhook import EdgeWebhook
from .hardware_key import HardwareKeyService, StepUpProof
from .oauth_store import (
    ACCESS_TTL_MS,
    Access,
    Client,
    Grant,
    OAuthStore,
    PendingRequest,
)
from .public_edge import PUBLIC_CLIENT_AUTH_METHOD, SCOPES, PublicEdgeSettings

CONSENT_PATH = "/oauth/consent"
MAX_REDIRECT_URIS = 8
MAX_URI_LENGTH = 2048
MAX_STATE_LENGTH = 512
MAX_CLIENT_NAME_LENGTH = 100
MAX_METADATA_BYTES = 16_384
METADATA_TIMEOUT = httpx.Timeout(5.0)
_CHALLENGE_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_VERIFIER_RE = re.compile(r"[A-Za-z0-9._~-]{43,128}")
_LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
_GRANT_TYPES = ("authorization_code", "refresh_token")
_AUTHORIZATION_REQUEST_EXPIRED = "the authorization request expired"


class _PublicClientMetadata(TypedDict):
    token_endpoint_auth_method: str


# Public clients only: the server issues no client secrets.
_PUBLIC_CLIENT = _PublicClientMetadata(token_endpoint_auth_method=PUBLIC_CLIENT_AUTH_METHOD)


class OAuthError(Exception):
    """An RFC 6749 error that the server returns as a JSON body, never as a redirect."""

    def __init__(self, error: str, description: str, *, status: int = 400) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.status = status

    def body(self) -> dict[str, str]:
        return {"error": self.error, "error_description": self.description}


@dataclass(slots=True)
class RedirectError(Exception):
    """An authorization error that goes back to a verified redirect URI."""

    redirect: str

    def __post_init__(self) -> None:
        Exception.__init__(self, "authorization error")


def redirect_uri_valid(value: object) -> bool:
    """HTTPS without a fragment or credentials, or plain HTTP on a loopback host."""
    if not isinstance(value, str) or not 0 < len(value) <= MAX_URI_LENGTH:
        return False
    try:
        parsed = urlsplit(value)
        parsed.port  # noqa: B018 - raises on an invalid port
    except ValueError:
        return False
    host = parsed.hostname
    return bool(
        host
        and not parsed.fragment
        and parsed.username is None
        and parsed.password is None
        and (parsed.scheme == "https" or (parsed.scheme == "http" and host in _LOOPBACK_HOSTS))
    )


def _redirect(uri: str, params: Mapping[str, str | None]) -> str:
    query = urlencode({key: value for key, value in params.items() if value is not None})
    return f"{uri}{'&' if urlsplit(uri).query else '?'}{query}"


def _scope(value: str | None) -> str:
    requested = (value or "").split()
    if not requested:
        return " ".join(SCOPES)
    if any(scope not in SCOPES for scope in requested):
        raise OAuthError("invalid_scope", "the scope is not supported")
    return " ".join(scope for scope in SCOPES if scope in requested)


def _s256(verifier: str) -> str:
    return (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )


def _client_name(value: object, fallback: str) -> str:
    if value is None:
        return fallback
    if (
        not isinstance(value, str)
        or not 0 < len(value) <= MAX_CLIENT_NAME_LENGTH
        or not value.isprintable()
    ):
        raise OAuthError("invalid_client_metadata", "client_name must be short printable text")
    return value


def _redirect_uris(value: object) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or not 0 < len(value) <= MAX_REDIRECT_URIS
        or not all(redirect_uri_valid(uri) for uri in value)
    ):
        raise OAuthError(
            "invalid_redirect_uri",
            f"redirect_uris must list 1 to {MAX_REDIRECT_URIS} HTTPS or loopback HTTP URIs",
        )
    return tuple(dict.fromkeys(value))


def _public_client(metadata: Mapping[str, Any]) -> None:
    for name, value in _PUBLIC_CLIENT.items():
        if metadata.get(name, value) != value:
            raise OAuthError("invalid_client_metadata", "only public clients are supported")
    grants = metadata.get("grant_types", ["authorization_code"])
    if not isinstance(grants, list) or any(grant not in _GRANT_TYPES for grant in grants):
        raise OAuthError("invalid_client_metadata", "grant_types is not supported")
    if metadata.get("response_types", ["code"]) != ["code"]:
        raise OAuthError("invalid_client_metadata", "response_types must be code")


class OAuthServer:
    def __init__(
        self,
        settings: PublicEdgeSettings,
        store: OAuthStore,
        keys: HardwareKeyService,
        transport: httpx.AsyncBaseTransport | None = None,
        webhook: EdgeWebhook | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.keys = keys
        self.webhook = webhook
        # Tests replace the transport; production uses the default one.
        self.transport = transport

    async def register(self, metadata: object) -> dict[str, Any]:
        """RFC 7591 registration. A new client can do nothing until the owner approves it."""
        if not isinstance(metadata, dict):
            raise OAuthError("invalid_client_metadata", "the body must be a JSON object")
        _public_client(metadata)
        uris = _redirect_uris(metadata.get("redirect_uris"))
        name = _client_name(metadata.get("client_name"), urlsplit(uris[0]).hostname or "client")
        client_id = await self.store.register_client(name, uris)
        return {
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": list(uris),
            "grant_types": list(_GRANT_TYPES),
            "response_types": ["code"],
            **_PUBLIC_CLIENT,
        }

    async def _client(self, client_id: str) -> Client:
        if client_id.startswith("https://"):
            return await self._metadata_client(client_id)
        client = await self.store.client(client_id)
        if client is None:
            raise OAuthError("invalid_client", "the client is not registered", status=401)
        return client

    async def _metadata_client(self, client_id: str) -> Client:
        """A client ID metadata document, fetched only from an allowed host."""
        parsed = urlsplit(client_id)
        if (
            len(client_id) > MAX_URI_LENGTH
            or parsed.hostname not in self.settings.cimd_hosts
            or parsed.port is not None
            or parsed.path in ("", "/")
            or parsed.fragment
            or parsed.username is not None
        ):
            raise OAuthError(
                "invalid_client", "the client metadata host is not allowed", status=401
            )
        try:
            async with (
                httpx.AsyncClient(transport=self.transport) as http,
                http.stream(
                    "GET",
                    client_id,
                    headers={"Accept": "application/json"},
                    timeout=METADATA_TIMEOUT,
                    follow_redirects=False,
                ) as response,
            ):
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_METADATA_BYTES:
                        raise OAuthError(
                            "invalid_client", "the client metadata is too large", status=401
                        )
                status = response.status_code
            metadata = httpx.Response(status, content=bytes(body)).json()
        except (httpx.HTTPError, ValueError):
            raise OAuthError(
                "invalid_client", "the client metadata cannot be read", status=401
            ) from None
        if (
            status != 200
            or not isinstance(metadata, dict)
            or metadata.get("client_id") != client_id
        ):
            raise OAuthError("invalid_client", "the client metadata does not match", status=401)
        try:
            _public_client(metadata)
            client = Client(
                client_id,
                _client_name(metadata.get("client_name"), parsed.hostname or "client"),
                _redirect_uris(metadata.get("redirect_uris")),
            )
        except OAuthError as error:
            raise OAuthError("invalid_client", error.description, status=401) from None
        await self.store.save_metadata_client(client)
        return client

    async def authorize(self, query: Mapping[str, str]) -> str:
        """Check the request and return the consent page URL.

        Raises OAuthError when the client or the redirect URI cannot be trusted, and
        RedirectError for the other errors, which go back to the client.
        """
        client = await self._client(query.get("client_id", ""))
        redirect_uri = query.get("redirect_uri", "")
        if redirect_uri not in client.redirect_uris:
            raise OAuthError("invalid_request", "redirect_uri is not registered for the client")
        state = query.get("state")

        def back(error: str, description: str) -> RedirectError:
            params = {"error": error, "error_description": description, "state": state}
            return RedirectError(_redirect(redirect_uri, {**params, "iss": self.settings.issuer}))

        if state is not None and len(state) > MAX_STATE_LENGTH:
            raise back("invalid_request", "state is too long")
        if self._principal(redirect_uri) is None:
            raise back("unauthorized_client", "no connector principal serves this redirect host")
        if query.get("response_type") != "code":
            raise back("unsupported_response_type", "response_type must be code")
        challenge = query.get("code_challenge", "")
        if query.get("code_challenge_method") != "S256" or not _CHALLENGE_RE.fullmatch(challenge):
            raise back("invalid_request", "PKCE with code_challenge_method S256 is required")
        if query.get("resource") != self.settings.resource:
            raise back("invalid_target", "resource must be the MCP endpoint of this server")
        try:
            scope = _scope(query.get("scope"))
        except OAuthError as error:
            raise back(error.error, error.description) from None
        pending = PendingRequest(client.client_id, redirect_uri, challenge, scope, state)
        request_id = await self.store.create_request(pending)
        return _redirect(self.settings.consent_origin + CONSENT_PATH, {"request": request_id})

    async def token(self, form: Mapping[str, str]) -> dict[str, Any]:
        resource = form.get("resource")
        if resource is not None and resource != self.settings.resource:
            raise OAuthError("invalid_target", "resource must be the MCP endpoint of this server")
        client_id = form.get("client_id", "")
        grant_type = form.get("grant_type")
        grant: Grant | None
        if grant_type == "authorization_code":
            grant = await self._code_grant(form, client_id)
        elif grant_type == "refresh_token":
            grant = await self.store.rotate(form.get("refresh_token", ""), client_id)
        else:
            raise OAuthError("unsupported_grant_type", "the grant type is not supported")
        if grant is None:
            raise OAuthError("invalid_grant", "the grant is invalid, expired, or revoked")
        tokens = await self.store.issue(grant)
        return {
            "access_token": tokens.access_token,
            "token_type": "Bearer",  # nosec B105 - OAuth token type, not a credential
            "expires_in": ACCESS_TTL_MS // 1000,
            "refresh_token": tokens.refresh_token,
            "scope": tokens.scope,
        }

    async def _code_grant(self, form: Mapping[str, str], client_id: str) -> Grant | None:
        verifier = form.get("code_verifier", "")
        if not _VERIFIER_RE.fullmatch(verifier):
            raise OAuthError("invalid_request", "code_verifier is required")
        return await self.store.redeem_code(
            form.get("code", ""), client_id, form.get("redirect_uri", ""), _s256(verifier)
        )

    async def revoke(self, form: Mapping[str, str]) -> None:
        if not form.get("client_id"):
            raise OAuthError("invalid_request", "client_id is required")
        await self.store.revoke(form.get("token", ""), form["client_id"])

    def _principal(self, redirect_uri: str) -> str | None:
        return self.settings.principal_for(urlsplit(redirect_uri).hostname)

    def _binding(self, request_id: str, pending: PendingRequest) -> str:
        return canonical_json(
            {
                "request": request_id,
                "client_id": pending.client_id,
                "redirect_uri": pending.redirect_uri,
                "scope": pending.scope,
                "code_challenge": pending.code_challenge,
                "principal": self._principal(pending.redirect_uri),
            }
        )

    async def _pending(self, request_id: str) -> tuple[PendingRequest, str]:
        pending = await self.store.request(request_id)
        if pending is None:
            raise OAuthError("invalid_request", _AUTHORIZATION_REQUEST_EXPIRED, status=404)
        principal = self._principal(pending.redirect_uri)
        if principal is None:
            raise OAuthError("unauthorized_client", "no connector principal serves this client")
        return pending, principal

    async def consent(self, request_id: str) -> dict[str, Any]:
        """What the consent page shows, and the security key options bound to the request."""
        pending, principal = await self._pending(request_id)
        client = await self.store.client(pending.client_id)
        redirect = urlsplit(pending.redirect_uri)
        return {
            "client_name": client.client_name if client else pending.client_id,
            "client_id": pending.client_id,
            "redirect_host": redirect.netloc,
            "redirect_uri": pending.redirect_uri,
            "principal": principal,
            "scopes": pending.scope.split(),
            "step_up": await self.keys.consent_options(self._binding(request_id, pending)),
        }

    async def approve(self, request_id: str, proof: StepUpProof) -> str:
        pending, principal = await self._pending(request_id)
        reference = await self.keys.verify_consent(proof, self._binding(request_id, pending))
        if await self.store.take_request(request_id) != pending:
            raise OAuthError("invalid_request", _AUTHORIZATION_REQUEST_EXPIRED, status=404)
        code = await self.store.approve(pending, reference, principal)
        await self._notify("oauth_client_approved", pending.client_id, principal, pending.scope)
        params = {"code": code, "state": pending.state, "iss": self.settings.issuer}
        return _redirect(pending.redirect_uri, params)

    async def access(self, token: str) -> Access | None:
        """What a live access token allows. The first use of a family notifies the owner."""
        access = await self.store.access(token)
        if access is not None and access.first_use:
            await self._notify(
                "oauth_token_first_use", access.client_id, access.principal_id, access.scope
            )
        return access

    async def _notify(self, event: str, client_id: str, principal: str, scope: str) -> None:
        if self.webhook is None:
            return
        client = await self.store.client(client_id)
        details = {"client_id": client_id, "principal": principal, "scope": scope}
        self.webhook.send(event, {**details, "client_name": client.client_name if client else ""})

    async def deny(self, request_id: str) -> str:
        pending = await self.store.take_request(request_id)
        if pending is None:
            raise OAuthError("invalid_request", _AUTHORIZATION_REQUEST_EXPIRED, status=404)
        params = {"error": "access_denied", "state": pending.state, "iss": self.settings.issuer}
        return _redirect(pending.redirect_uri, params)
