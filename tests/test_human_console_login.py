"""The login of a person in a browser: it returns to an address of the console (#1249)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from pydantic import ValidationError

from memory_router.db import create_database
from memory_router.errors import HttpError
from memory_router.human_auth import ExchangeLogin, HumanAuth, StartLogin
from memory_router.human_auth_config import HumanAuthConfig, generation_for
from memory_router.human_auth_store import HumanAuthStore, refresh_policy
from memory_router.human_oidc import HumanOidc
from memory_router.principals import PrincipalRegistry, PrincipalResolver
from memory_router.rate_limit import InMemoryConcurrencyLimiter, InMemoryRateLimiter
from tests.request_helpers import request
from tests.test_human_auth import CHALLENGE, REDIRECT, STATE, VERIFIER, Provider

CONSOLE = "https://console.example/review/"
REGISTRY = {
    "principals": {
        "human-test": {
            "source": "human",
            "grants": [{"bank": "personal", "scopes": ["bank.list", "memory.recall"]}],
        }
    }
}


def _config(**changes: object) -> HumanAuthConfig:
    values: dict[str, object] = {
        "router_url": "https://router.example",
        "issuer": "https://id.example",
        "client_id": "coding-agent",
        "subjects": {"subject-1": "human-test"},
        "session_idle_seconds": 3600,
        "session_absolute_seconds": 7200,
        "console_redirect_uris": [CONSOLE],
        **changes,
    }
    return HumanAuthConfig.model_validate(values)


@pytest.fixture
def provider() -> Provider:
    return Provider()


async def _service(provider: Provider, config: HumanAuthConfig) -> HumanAuth:
    db = await create_database("sqlite::memory:")
    registry = PrincipalRegistry.model_validate(REGISTRY)
    store = HumanAuthStore(db, generation_for(config, registry), refresh_policy(config))
    await store.initialize()
    oidc = HumanOidc(config, httpx.AsyncClient(transport=httpx.MockTransport(provider.respond)))
    return HumanAuth(
        config,
        store,
        PrincipalResolver(registry),
        InMemoryRateLimiter(),
        InMemoryConcurrencyLimiter(),
        oidc,
    )


@pytest.fixture
async def service(provider: Provider) -> AsyncIterator[HumanAuth]:
    result = await _service(provider, _config())
    yield result
    await result.close()
    await result.store.db.close()


async def _login(service: HumanAuth, provider: Provider, redirect_uri: str) -> dict[str, object]:
    started = await service.start(
        StartLogin(redirect_uri=redirect_uri, state=STATE, code_challenge=CHALLENGE)
    )
    query = parse_qs(urlsplit(started["authorization_url"]).query)
    assert query["redirect_uri"] == [redirect_uri]
    provider.nonce = query["nonce"][0]
    return await service.exchange(
        ExchangeLogin(
            transaction_id=started["transaction_id"],
            code="authorization-code",
            state=STATE,
            code_verifier=VERIFIER,
        )
    )


async def test_a_console_login_gives_a_session_without_a_refresh_token(
    service: HumanAuth, provider: Provider
) -> None:
    session = await _login(service, provider, CONSOLE)

    assert session["principal_id"] == "human-test"
    assert str(session["token"]).startswith("mrh_")
    assert "refresh_token" not in session
    result = await service.authenticate(f"Bearer {session['token']}")
    assert result.session is not None


async def test_a_loopback_login_keeps_its_refresh_token(
    service: HumanAuth, provider: Provider
) -> None:
    session = await _login(service, provider, REDIRECT)

    assert str(session["refresh_token"]).startswith("mrr_")


@pytest.mark.parametrize(
    "redirect_uri",
    [
        "https://console.example/review",
        "https://console.example/review/?next=1",
        "https://console.example/review/x",
        "https://CONSOLE.example/review/",
        "https://evil.example/review/",
        "http://console.example/review/",
    ],
)
async def test_start_takes_only_an_exact_console_address(
    service: HumanAuth, redirect_uri: str
) -> None:
    login = StartLogin(redirect_uri=redirect_uri, state=STATE, code_challenge=CHALLENGE)

    with pytest.raises(HttpError) as refused:
        await service.start(login)

    assert (refused.value.status, refused.value.code) == (400, "invalid_human_login")


async def test_without_the_list_only_a_loopback_login_is_possible(provider: Provider) -> None:
    service = await _service(provider, _config(console_redirect_uris=None))
    login = StartLogin(redirect_uri=CONSOLE, state=STATE, code_challenge=CHALLENGE)
    try:
        with pytest.raises(HttpError) as refused:
            await service.start(login)
        mode = await service.dispatch(request("GET", "/auth/human/mode"), "mode")
    finally:
        await service.close()
        await service.store.db.close()

    assert refused.value.code == "invalid_human_login"
    assert mode.body == b'{"console_login":false}'


async def test_the_mode_tells_the_console_that_a_person_can_sign_in(service: HumanAuth) -> None:
    mode = await service.dispatch(request("GET", "/auth/human/mode"), "mode")
    other = await service.dispatch(request("GET", "/auth/human/start"), "start")

    assert mode.status_code == 200
    assert mode.body == b'{"console_login":true}'
    assert mode.headers["cache-control"] == "no-store"
    assert other.status_code == 404


@pytest.mark.parametrize(
    "uris",
    [
        [],
        [CONSOLE, CONSOLE],
        ["http://console.example/"],
        ["https://console.example/?a=1"],
        ["https://console.example/#x"],
        ["https://user@console.example/"],
        ["https://console.example/" + "a" * 512],
        [f"https://c{index}.example/" for index in range(9)],
    ],
)
def test_the_configuration_refuses_a_console_address_that_is_not_safe(uris: list[str]) -> None:
    with pytest.raises(ValidationError):
        _config(console_redirect_uris=uris)


def test_a_configuration_without_the_list_keeps_its_generation() -> None:
    registry = PrincipalRegistry.model_validate(REGISTRY)
    plain = _config(console_redirect_uris=None)

    assert "console_redirect_uris" not in plain.model_dump(exclude_none=True)
    assert generation_for(plain, registry) != generation_for(_config(), registry)
