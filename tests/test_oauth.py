from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from memory_router import oauth_http
from memory_router.config import RouterSettings
from memory_router.db import Database, create_database
from memory_router.edge_webhook import EdgeWebhook
from memory_router.errors import HttpError
from memory_router.hardware_key import HardwareKeyService, StepUpProof
from memory_router.hardware_key_settings import WebAuthnSettings
from memory_router.hardware_key_store import CREDENTIAL_AUDIT_ID, AuditRecord, HardwareKeyStore
from memory_router.oauth_http import consent_response, edge_routes, start_oauth
from memory_router.oauth_server import OAuthServer, redirect_uri_valid
from memory_router.oauth_store import Client, OAuthStore, digest
from memory_router.principals import PrincipalResolver, parse_principal_registry
from memory_router.public_edge import PublicEdgeSettings, edge_app
from tests.webauthn_soft_key import SoftKey

RP_ID = "router.example.ts.net"
CONSENT = "https://router.example.ts.net"
ISSUER = "https://router.example.ts.net:8443"
RESOURCE = f"{ISSUER}/mcp"
CLIENT_REDIRECT = "https://claude.example/api/callback"
METADATA_URL = "https://clients.example/oauth/client.json"
PRINCIPALS = (("claude.example", "claude-ai"),)
EDGE = PublicEdgeSettings(ISSUER, "127.0.0.1", 8891, CONSENT, PRINCIPALS, ("clients.example",))
VERIFIER = "v" * 64


def s256(verifier: str) -> str:
    return (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )


@dataclass
class Harness:
    server: OAuthServer
    store: OAuthStore
    key: SoftKey
    edge: httpx.AsyncClient
    tailnet: httpx.AsyncClient
    database: Database

    async def register(self, uris: list[str] | None = None) -> str:
        response = await self.edge.post(
            "/oauth/register",
            json={"client_name": "Claude", "redirect_uris": uris or [CLIENT_REDIRECT]},
        )
        assert response.status_code == 201, response.text
        return str(response.json()["client_id"])

    async def authorize(self, client_id: str, **overrides: str) -> httpx.Response:
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": CLIENT_REDIRECT,
            "code_challenge": s256(VERIFIER),
            "code_challenge_method": "S256",
            "resource": RESOURCE,
            "state": "xyz",
            **overrides,
        }
        return await self.edge.get("/oauth/authorize?" + urlencode(params))

    async def consent(self, action: str, body: dict[str, Any]) -> httpx.Response:
        return await self.tailnet.post(
            f"/oauth/consent/{action}", json=body, headers={"Origin": CONSENT}
        )

    async def approve(self, client_id: str) -> dict[str, list[str]]:
        location = (await self.authorize(client_id)).headers["location"]
        request_id = parse_qs(urlsplit(location).query)["request"][0]
        details = (await self.consent("details", {"request": request_id})).json()
        step_up = details["step_up"]
        proof = {
            "challenge_id": step_up["challenge_id"],
            "credential": self.key.assertion(step_up, origin=CONSENT),
        }
        response = await self.consent("approve", {"request": request_id, "step_up": proof})
        assert response.status_code == 200, response.text
        redirect = response.json()["redirect"]
        assert redirect.startswith(CLIENT_REDIRECT + "?")
        return parse_qs(urlsplit(redirect).query)

    async def token(self, **form: str) -> httpx.Response:
        return await self.edge.post("/oauth/token", data=form)

    async def code_tokens(self, client_id: str) -> dict[str, Any]:
        code = (await self.approve(client_id))["code"][0]
        response = await self.token(
            grant_type="authorization_code",
            code=code,
            client_id=client_id,
            redirect_uri=CLIENT_REDIRECT,
            code_verifier=VERIFIER,
            resource=RESOURCE,
        )
        assert response.status_code == 200, response.text
        return dict(response.json())


def _metadata_transport(document: dict[str, Any], status: int = 200) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == METADATA_URL
        return httpx.Response(status, json=document)

    return httpx.MockTransport(handler)


@pytest.fixture
async def harness(tmp_path: Path) -> AsyncIterator[Harness]:
    database = await create_database(f"sqlite:{tmp_path / 'oauth.db'}")
    keys = HardwareKeyStore(database)
    await keys.initialize()
    service = HardwareKeyService(WebAuthnSettings(RP_ID, (CONSENT,), False, 900, False), keys)
    key = SoftKey()
    options = await service.registration_options("key", "owner")
    await service.register(
        StepUpProof(options["challenge_id"], key.register(options, origin=CONSENT)),
        "key",
        "owner",
        AuditRecord(CREDENTIAL_AUDIT_ID, "credential_enrolled", {}, "owner"),
    )
    store = OAuthStore(database)
    await store.initialize()
    server = OAuthServer(EDGE, store, service)

    async def consent(request: Request) -> Response:
        return await consent_response(request, request.url.path, server)

    tailnet_app = Starlette(
        routes=[Route("/oauth/consent{rest:path}", consent, methods=["GET", "POST"])]
    )
    edge = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=edge_app(EDGE, edge_routes(lambda: server))),
        base_url=ISSUER,
    )
    tailnet = httpx.AsyncClient(transport=httpx.ASGITransport(app=tailnet_app), base_url=CONSENT)
    async with edge, tailnet:
        yield Harness(server, store, key, edge, tailnet, database)
    await database.close()


async def test_full_flow_issues_audience_bound_tokens(harness: Harness) -> None:
    client_id = await harness.register()
    query = await harness.approve(client_id)
    assert query["state"] == ["xyz"]
    assert query["iss"] == [ISSUER]
    tokens = await harness.token(
        grant_type="authorization_code",
        code=query["code"][0],
        client_id=client_id,
        redirect_uri=CLIENT_REDIRECT,
        code_verifier=VERIFIER,
        resource=RESOURCE,
    )
    body = tokens.json()
    assert body["token_type"] == "Bearer"  # noqa: S105
    assert body["expires_in"] == 900
    assert body["scope"] == "memory.read memory.write"
    assert tokens.headers["cache-control"] == "no-store"
    grant = await harness.store.access(body["access_token"])
    assert grant is not None
    assert grant.client_id == client_id
    assert grant.principal_id == "claude-ai"
    assert await harness.store.access(body["refresh_token"]) is None
    async with harness.database.transaction() as tx:
        stored = await tx.fetchall("SELECT token_digest FROM oauth_tokens")
    assert body["access_token"] not in json.dumps(stored)


async def test_a_reused_code_revokes_its_tokens(harness: Harness) -> None:
    client_id = await harness.register()
    code = (await harness.approve(client_id))["code"][0]
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": client_id,
        "redirect_uri": CLIENT_REDIRECT,
        "code_verifier": VERIFIER,
    }
    access = (await harness.token(**form)).json()["access_token"]
    unproven = await harness.token(**{**form, "code_verifier": "w" * 64})
    assert unproven.json()["error"] == "invalid_grant"
    assert await harness.store.access(access) is not None
    replay = await harness.token(**form)
    assert (replay.status_code, replay.json()["error"]) == (400, "invalid_grant")
    assert await harness.store.access(access) is None


async def test_refresh_tokens_rotate_and_a_reuse_revokes_the_family(harness: Harness) -> None:
    client_id = await harness.register()
    first = await harness.code_tokens(client_id)
    rotated = await harness.token(
        grant_type="refresh_token", refresh_token=first["refresh_token"], client_id=client_id
    )
    second = rotated.json()
    assert rotated.status_code == 200
    assert second["refresh_token"] != first["refresh_token"]
    assert await harness.store.access(second["access_token"]) is not None
    reuse = await harness.token(
        grant_type="refresh_token", refresh_token=first["refresh_token"], client_id=client_id
    )
    assert reuse.json()["error"] == "invalid_grant"
    assert await harness.store.access(second["access_token"]) is None
    after = await harness.token(
        grant_type="refresh_token", refresh_token=second["refresh_token"], client_id=client_id
    )
    assert after.json()["error"] == "invalid_grant"


@pytest.mark.parametrize(
    "change",
    [
        {"code_verifier": "w" * 64},
        {"redirect_uri": "https://claude.example/other"},
        {"client_id": "mrc_other"},
        {"code": "unknown"},
    ],
)
async def test_a_code_needs_the_verifier_redirect_and_client(
    harness: Harness, change: dict[str, str]
) -> None:
    client_id = await harness.register()
    code = (await harness.approve(client_id))["code"][0]
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": client_id,
        "redirect_uri": CLIENT_REDIRECT,
        "code_verifier": VERIFIER,
        **change,
    }
    response = await harness.token(**form)
    assert (response.status_code, response.json()["error"]) == (400, "invalid_grant")
    genuine = await harness.token(
        grant_type="authorization_code",
        code=code,
        client_id=client_id,
        redirect_uri=CLIENT_REDIRECT,
        code_verifier=VERIFIER,
    )
    assert genuine.status_code == 200


async def test_an_expired_code_is_refused(harness: Harness) -> None:
    client_id = await harness.register()
    code = (await harness.approve(client_id))["code"][0]
    async with harness.database.transaction() as tx:
        await tx.execute("UPDATE oauth_codes SET expires_at_ms=0")
    response = await harness.token(
        grant_type="authorization_code",
        code=code,
        client_id=client_id,
        redirect_uri=CLIENT_REDIRECT,
        code_verifier=VERIFIER,
    )
    assert response.json()["error"] == "invalid_grant"


@pytest.mark.parametrize(
    ("form", "error"),
    [
        ({"grant_type": "password"}, "unsupported_grant_type"),
        ({"grant_type": "authorization_code", "code": "x"}, "invalid_request"),
        ({"grant_type": "refresh_token", "resource": "https://other/mcp"}, "invalid_target"),
    ],
)
async def test_token_request_errors(harness: Harness, form: dict[str, str], error: str) -> None:
    response = await harness.token(**form)
    assert (response.status_code, response.json()["error"]) == (400, error)


async def test_token_requests_need_a_single_valued_form(harness: Harness) -> None:
    json_body = await harness.edge.post("/oauth/token", json={"grant_type": "refresh_token"})
    assert json_body.json()["error"] == "invalid_request"
    repeated = await harness.edge.post(
        "/oauth/token",
        content="grant_type=refresh_token&grant_type=password",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert repeated.json()["error_description"] == "a parameter is repeated"
    large = await harness.edge.post("/oauth/token", data={"code": "x" * 9000})
    assert large.status_code == 413


async def test_untrusted_clients_and_redirects_get_no_redirect(harness: Harness) -> None:
    unknown = await harness.authorize("mrc_unknown")
    assert (unknown.status_code, unknown.json()["error"]) == (401, "invalid_client")
    client_id = await harness.register()
    other = await harness.authorize(client_id, redirect_uri="https://evil.example/callback")
    assert (other.status_code, other.json()["error"]) == (400, "invalid_request")
    assert "location" not in other.headers
    repeated = await harness.edge.get(
        f"/oauth/authorize?client_id={client_id}&client_id={client_id}"
    )
    assert repeated.json()["error_description"] == "a parameter is repeated"


@pytest.mark.parametrize(
    ("override", "error"),
    [
        ({"response_type": "token"}, "unsupported_response_type"),
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"code_challenge": "short"}, "invalid_request"),
        ({"resource": "https://other.example/mcp"}, "invalid_target"),
        ({"scope": "memory.read admin"}, "invalid_scope"),
        ({"state": "s" * 513}, "invalid_request"),
    ],
)
async def test_authorization_errors_return_to_the_client(
    harness: Harness, override: dict[str, str], error: str
) -> None:
    client_id = await harness.register()
    response = await harness.authorize(client_id, **override)
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith(CLIENT_REDIRECT + "?")
    query = parse_qs(urlsplit(location).query)
    assert query["error"] == [error]
    assert query["iss"] == [ISSUER]


async def test_a_narrower_scope_is_kept(harness: Harness) -> None:
    client_id = await harness.register()
    location = (await harness.authorize(client_id, scope="memory.read")).headers["location"]
    request_id = parse_qs(urlsplit(location).query)["request"][0]
    details = (await harness.consent("details", {"request": request_id})).json()
    assert details["scopes"] == ["memory.read"]
    assert details["client_name"] == "Claude"
    assert details["redirect_host"] == "claude.example"
    assert details["principal"] == "claude-ai"


async def test_consent_needs_the_consent_origin_and_a_live_request(harness: Harness) -> None:
    forbidden = await harness.tailnet.post(
        "/oauth/consent/details", json={"request": "x"}, headers={"Origin": ISSUER}
    )
    assert forbidden.status_code == 403
    expired = await harness.consent("details", {"request": "unknown"})
    assert expired.status_code == 404
    bad = await harness.consent("details", {"request": 5})
    assert bad.status_code == 400
    missing = await harness.tailnet.get("/oauth/consent/other")
    assert missing.status_code == 404


async def test_a_key_touch_for_one_request_cannot_approve_another(harness: Harness) -> None:
    client_id = await harness.register()
    first, second = [
        parse_qs(urlsplit(location).query)["request"][0]
        for location in [(await harness.authorize(client_id)).headers["location"] for _ in "ab"]
    ]
    step_up = (await harness.consent("details", {"request": first})).json()["step_up"]
    proof = {
        "challenge_id": step_up["challenge_id"],
        "credential": harness.key.assertion(step_up, origin=CONSENT),
    }
    response = await harness.consent("approve", {"request": second, "step_up": proof})
    assert (response.status_code, response.json()["error"]) == (
        409,
        "hardware_key_binding_mismatch",
    )


async def test_deny_returns_access_denied_once(harness: Harness) -> None:
    client_id = await harness.register()
    location = (await harness.authorize(client_id)).headers["location"]
    request_id = parse_qs(urlsplit(location).query)["request"][0]
    denied = await harness.consent("deny", {"request": request_id})
    query = parse_qs(urlsplit(denied.json()["redirect"]).query)
    assert query["error"] == ["access_denied"]
    assert query["state"] == ["xyz"]
    assert (await harness.consent("deny", {"request": request_id})).status_code == 404


async def test_the_consent_page_is_locked_down(harness: Harness) -> None:
    page = await harness.tailnet.get("/oauth/consent?request=abc")
    script = await harness.tailnet.get("/oauth/consent/consent.js")
    assert page.headers["content-type"].startswith("text/html")
    assert script.headers["content-type"].startswith("text/javascript")
    for response in (page, script):
        policy = response.headers["content-security-policy"]
        assert "script-src 'self'" in policy
        assert "frame-ancestors 'none'" in policy
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["cache-control"] == "no-store"
    assert "<script src=" in page.text
    assert "<script>" not in page.text


@pytest.mark.parametrize(
    "metadata",
    [
        {"redirect_uris": ["http://evil.example/callback"]},
        {"redirect_uris": []},
        {"redirect_uris": [CLIENT_REDIRECT], "token_endpoint_auth_method": "client_secret_basic"},
        {"redirect_uris": [CLIENT_REDIRECT], "grant_types": ["client_credentials"]},
        {"redirect_uris": [CLIENT_REDIRECT], "response_types": ["token"]},
        {"redirect_uris": [CLIENT_REDIRECT], "client_name": "x" * 101},
        ["not an object"],
    ],
)
async def test_registration_accepts_only_public_clients(harness: Harness, metadata: Any) -> None:
    response = await harness.edge.post("/oauth/register", json=metadata)
    assert response.status_code == 400
    assert response.json()["error"] in ("invalid_redirect_uri", "invalid_client_metadata")


async def test_registration_is_rate_limited_and_capped(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("memory_router.oauth_store.MAX_UNUSED_CLIENTS", 1)
    await harness.register()
    capped = await harness.edge.post("/oauth/register", json={"redirect_uris": [CLIENT_REDIRECT]})
    assert (capped.status_code, capped.json()["error"]) == (429, "temporarily_unavailable")
    assert capped.headers["retry-after"] == "3600"
    monkeypatch.setitem(
        oauth_http._LIMITS, "register", oauth_http._LIMITS["register"]._replace(maximum=1)
    )
    limited = await harness.edge.post("/oauth/register", json={"redirect_uris": [CLIENT_REDIRECT]})
    assert limited.status_code == 429
    assert limited.headers["retry-after"] == "60"


async def test_revocation_ends_the_family(harness: Harness) -> None:
    client_id = await harness.register()
    tokens = await harness.code_tokens(client_id)
    other = await harness.edge.post(
        "/oauth/revoke", data={"token": tokens["refresh_token"], "client_id": "mrc_other"}
    )
    assert other.status_code == 200
    assert await harness.store.access(tokens["access_token"]) is not None
    revoked = await harness.edge.post(
        "/oauth/revoke", data={"token": tokens["refresh_token"], "client_id": client_id}
    )
    assert revoked.status_code == 200
    assert await harness.store.access(tokens["access_token"]) is None
    missing = await harness.edge.post("/oauth/revoke", data={"token": "x"})
    assert missing.json()["error"] == "invalid_request"


async def test_client_metadata_documents(harness: Harness) -> None:
    document = {
        "client_id": METADATA_URL,
        "client_name": "Hosted client",
        "redirect_uris": [CLIENT_REDIRECT],
    }
    harness.server.transport = _metadata_transport(document)
    tokens = await harness.code_tokens(METADATA_URL)
    assert (await harness.store.access(tokens["access_token"])) is not None
    assert (await harness.store.client(METADATA_URL)) is not None


@pytest.mark.parametrize(
    ("client_id", "document", "status"),
    [
        ("https://other.example/client.json", {}, 200),
        ("https://clients.example/", {}, 200),
        (METADATA_URL, {"client_id": "https://clients.example/else"}, 200),
        (METADATA_URL, {"client_id": METADATA_URL, "redirect_uris": [CLIENT_REDIRECT]}, 302),
        (METADATA_URL, {"client_id": METADATA_URL, "redirect_uris": ["ftp://x"]}, 200),
        (METADATA_URL, {"client_id": METADATA_URL, "pad": "x" * 20_000}, 200),
    ],
)
async def test_client_metadata_is_checked(
    harness: Harness, client_id: str, document: dict[str, Any], status: int
) -> None:
    harness.server.transport = _metadata_transport(document, status)
    response = await harness.authorize(client_id)
    assert (response.status_code, response.json()["error"]) == (401, "invalid_client")


async def test_metadata_documents_are_off_without_allowed_hosts(harness: Harness) -> None:
    harness.server.settings = replace(EDGE, cimd_hosts=())
    response = await harness.authorize(METADATA_URL)
    assert response.json()["error"] == "invalid_client"
    server = (await harness.edge.get("/.well-known/oauth-authorization-server")).json()
    assert server["client_id_metadata_document_supported"] is True


async def test_turning_the_edge_off_revokes_every_token(harness: Harness) -> None:
    client_id = await harness.register()
    tokens = await harness.code_tokens(client_id)
    settings = RouterSettings.model_construct(public_edge_enabled=False)
    assert await start_oauth(harness.database, settings, None, None) is None
    assert await harness.store.access(tokens["access_token"]) is None
    async with harness.database.transaction() as tx:
        row = await tx.fetchone(
            "SELECT details FROM quarantine_events WHERE event_type='oauth_tokens_revoked'"
        )
    assert row is not None
    assert json.loads(str(row["details"]))["families"] == 1
    assert await start_oauth(harness.database, settings, None, None) is None


async def test_the_edge_waits_for_the_server(tmp_path: Path) -> None:
    app = edge_app(EDGE, edge_routes(lambda: None))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER) as edge:
        response = await edge.post("/oauth/register", json={})
    assert response.status_code == 503


@pytest.mark.parametrize(
    ("uri", "valid"),
    [
        ("https://claude.ai/api/mcp/auth_callback", True),
        ("http://localhost:6274/callback", True),
        ("http://127.0.0.1/callback", True),
        ("http://example.com/callback", False),
        ("https://example.com/callback#frag", False),
        ("https://user@example.com/callback", False),
        ("https://example.com:99999/callback", False),
        ("javascript:alert(1)", False),
        ("", False),
        (None, False),
    ],
)
def test_redirect_uri_rules(uri: object, valid: bool) -> None:
    assert redirect_uri_valid(uri) is valid


async def test_consent_challenges_cannot_use_up_console_challenges(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("memory_router.hardware_key_store.MAX_OPEN_LOGIN_CHALLENGES", 2)
    monkeypatch.setattr("memory_router.hardware_key_store.MAX_OPEN_CHALLENGES", 2)
    keys = harness.server.keys
    for _ in range(2):
        await keys.consent_options("binding")
    with pytest.raises(HttpError) as full:
        await keys.consent_options("binding")
    assert full.value.code == "hardware_key_challenge_capacity"
    assert await keys.login_options()
    assert await keys.registration_options("second", "owner")


async def test_metadata_clients_have_their_own_pool(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("memory_router.oauth_store.MAX_UNUSED_CLIENTS", 1)
    await harness.store.save_metadata_client(Client(METADATA_URL, "one", (CLIENT_REDIRECT,)))
    await harness.store.save_metadata_client(Client(METADATA_URL, "renamed", (CLIENT_REDIRECT,)))
    assert (await harness.store.client(METADATA_URL)) == Client(
        METADATA_URL, "renamed", (CLIENT_REDIRECT,)
    )
    await harness.register()
    with pytest.raises(HttpError) as full:
        await harness.store.save_metadata_client(
            Client("https://clients.example/two.json", "two", (CLIENT_REDIRECT,))
        )
    assert full.value.status == 429
    async with harness.database.transaction() as tx:
        await tx.execute("UPDATE oauth_clients SET created_at_ms=0")
    await harness.store.save_metadata_client(
        Client("https://clients.example/two.json", "two", (CLIENT_REDIRECT,))
    )
    assert await harness.store.client(METADATA_URL) is None


async def test_token_rows_stay_bounded(harness: Harness) -> None:
    client_id = await harness.register()
    tokens = await harness.code_tokens(client_id)
    used: list[str] = []
    for _ in range(12):
        used.append(tokens["refresh_token"])
        response = await harness.token(
            grant_type="refresh_token", refresh_token=tokens["refresh_token"], client_id=client_id
        )
        previous, tokens = tokens, response.json()
        assert await harness.store.access(previous["access_token"]) is None
    async with harness.database.transaction() as tx:
        rows = await tx.fetchall("SELECT kind, used_at_ms FROM oauth_tokens")
    assert sum(row["kind"] == "access" for row in rows) == 1
    assert sum(row["used_at_ms"] is not None for row in rows) == 8
    replay = await harness.token(
        grant_type="refresh_token", refresh_token=used[-1], client_id=client_id
    )
    assert replay.json()["error"] == "invalid_grant"
    assert await harness.store.access(tokens["access_token"]) is None


async def test_ended_families_are_pruned(harness: Harness) -> None:
    client_id = await harness.register()
    await harness.code_tokens(client_id)
    async with harness.database.transaction() as tx:
        await tx.execute("UPDATE oauth_families SET expires_at_ms=0")
    await harness.code_tokens(client_id)
    async with harness.database.transaction() as tx:
        families = await tx.fetchall("SELECT family_id FROM oauth_families")
        codes = await tx.fetchall("SELECT family_id FROM oauth_codes")
        tokens = await tx.fetchall("SELECT family_id FROM oauth_tokens")
    assert len(families) == 1
    assert {row["family_id"] for row in codes + tokens} == {families[0]["family_id"]}


async def test_a_redirect_host_needs_a_connector_principal(harness: Harness) -> None:
    other = "https://other.example/callback"
    client_id = await harness.register([CLIENT_REDIRECT, other])
    refused = await harness.authorize(client_id, redirect_uri=other)
    assert refused.headers["location"].startswith(other + "?")
    assert parse_qs(urlsplit(refused.headers["location"]).query)["error"] == ["unauthorized_client"]
    location = (await harness.authorize(client_id)).headers["location"]
    request_id = parse_qs(urlsplit(location).query)["request"][0]
    harness.server.settings = replace(EDGE, principals=(("other.example", "chatgpt"),))
    details = await harness.consent("details", {"request": request_id})
    assert (details.status_code, details.json()["error"]) == (400, "unauthorized_client")


async def test_families_without_a_principal_get_no_access(tmp_path: Path) -> None:
    database = await create_database(f"sqlite:{tmp_path / 'old.db'}")
    try:
        async with database.transaction() as tx:
            await tx.execute(
                "CREATE TABLE oauth_families (family_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, "
                "scope TEXT NOT NULL, credential_ref TEXT NOT NULL, created_at_ms BIGINT NOT NULL, "
                "expires_at_ms BIGINT NOT NULL, revoked_at_ms BIGINT)"
            )
            await tx.execute(
                "INSERT INTO oauth_families VALUES('f','c','memory.read','r',0,9999999999999,NULL)"
            )
        store = OAuthStore(database)
        await store.initialize()
        await store.initialize()
        async with database.transaction() as tx:
            assert await tx.column_exists("oauth_families", "principal_id")
            assert await tx.column_exists("oauth_families", "first_used_at_ms")
            await tx.execute(
                "INSERT INTO oauth_tokens (token_digest,family_id,kind,expires_at_ms) "
                "VALUES(?,?,?,?)",
                (digest("mra_old"), "f", "access", 9999999999999),
            )
        assert await store.access("mra_old") is None
    finally:
        await database.close()


async def test_start_needs_connector_principals_in_the_registry(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(oauth_http, "public_edge_settings", lambda _: EDGE)
    settings = RouterSettings.model_construct(public_edge_enabled=True)
    keys = harness.server.keys
    registry = {"principals": {"claude-ai": {"source": "connector", "grants": []}}}
    resolver = PrincipalResolver(parse_principal_registry(json.dumps(registry)))
    server = await start_oauth(harness.database, settings, keys, resolver)
    assert server is not None
    assert server.settings == EDGE
    registry["principals"]["claude-ai"]["source"] = "human"
    for missing in (None, PrincipalResolver(parse_principal_registry(json.dumps(registry)))):
        with pytest.raises(RuntimeError, match="claude-ai"):
            await start_oauth(harness.database, settings, keys, missing)


async def _audit(database: Database, event_type: str) -> list[dict[str, Any]]:
    async with database.transaction() as tx:
        rows = await tx.fetchall(
            "SELECT details FROM quarantine_events WHERE event_type=? ORDER BY occurred_at",
            (event_type,),
        )
    return [json.loads(str(row["details"])) for row in rows]


async def test_the_owner_lists_and_revokes_families(harness: Harness) -> None:
    client_id = await harness.register()
    first = await harness.code_tokens(client_id)
    second = await harness.code_tokens(client_id)
    listed = await harness.store.families()
    assert [row["client_name"] for row in listed] == ["Claude", "Claude"]
    assert {row["principal_id"] for row in listed} == {"claude-ai"}
    assert all(row["first_used_at_ms"] is None for row in listed)

    used = await harness.store.access(first["access_token"])
    assert used is not None
    assert used.first_use
    again = await harness.store.access(first["access_token"])
    assert again is not None
    assert not again.first_use
    [event] = await _audit(harness.database, "oauth_token_first_use")
    assert event == {"actor": "oauth", "family": used.family_id, "client_id": client_id}
    rows = {row["family_id"]: row for row in await harness.store.families()}
    assert rows[used.family_id]["first_used_at_ms"] is not None

    assert await harness.store.revoke_family(used.family_id, "console:owner")
    assert not await harness.store.revoke_family(used.family_id, "console:owner")
    assert not await harness.store.revoke_family("unknown", "console:owner")
    assert await harness.store.access(first["access_token"]) is None
    [revoked] = await _audit(harness.database, "oauth_family_revoked")
    assert revoked["actor"] == "console:owner"
    assert revoked["reason"] == "owner_revoked"

    pending = await harness.authorize(client_id)
    assert pending.status_code == 302
    assert await harness.store.revoke_live("console:owner") == 1
    assert await harness.store.access(second["access_token"]) is None
    assert await harness.store.families() == []
    async with harness.database.transaction() as tx:
        assert await tx.fetchone("SELECT 1 present FROM oauth_requests") is None
    [kill] = await _audit(harness.database, "oauth_tokens_revoked")
    assert kill == {"actor": "console:owner", "families": 1, "reason": "kill_switch"}
    assert await harness.store.client(client_id) is not None


async def test_the_webhook_hears_approvals_and_first_use(harness: Harness) -> None:
    received: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        received.append(json.loads(request.content))
        return httpx.Response(204)

    webhook = EdgeWebhook("https://hooks.example/edge", httpx.MockTransport(handler))
    harness.server.webhook = webhook
    client_id = await harness.register()
    tokens = await harness.code_tokens(client_id)
    assert await harness.server.access(tokens["access_token"]) is not None
    assert await harness.server.access(tokens["access_token"]) is not None
    assert await harness.server.access("mra_unknown") is None
    await webhook.aclose()
    expected = {
        "client_id": client_id,
        "client_name": "Claude",
        "principal": "claude-ai",
        "scope": "memory.read memory.write",
    }
    assert [{k: v for k, v in body.items() if k != "at"} for body in received] == [
        {"event": "oauth_client_approved", **expected},
        {"event": "oauth_token_first_use", **expected},
    ]
    assert all(body["at"].endswith("Z") for body in received)
