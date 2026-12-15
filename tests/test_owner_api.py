"""The owner API: a person manages their own agents and banks (#1247)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from copy import deepcopy
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from memory_router import app as app_module
from memory_router.config import RouterSettings
from memory_router.principals import (
    SCOPE_MEMORY_RECALL,
    SCOPE_MEMORY_RETAIN,
    Authentication,
    PrincipalGrant,
    PrincipalSession,
    parse_principal_registry,
)
from tests.key_material import rsa_keypair

PRINCIPALS_TOKEN = "principals-" + "p" * 32  # noqa: S105 - test credential
REVIEW_TOKEN = "review-" + "r" * 32  # noqa: S105 - test credential
ALICE, BOB = "human-alice", "human-bob"
READ = ["bank.list", "memory.recall"]
# The tests make many owner requests: the default limit of that class is for real use.
LIMITS = {"admin": {"rate_limit_max": 1000}}
REGISTRY: dict[str, Any] = {
    "principals": {
        ALICE: {
            "source": "human",
            "limits": LIMITS,
            "grants": [
                {
                    "bank": "alice-personal",
                    "scopes": ["bank.list", "memory.recall", "memory.retain"],
                },
                {"bank": "team", "scopes": ["memory.recall"]},
            ],
        },
        BOB: {
            "source": "human",
            "limits": LIMITS,
            "grants": [{"bank": "bob-personal", "scopes": READ}],
        },
    },
    "banks": {"team": {"accessPolicy": {"allowedPrincipals": [ALICE]}}},
    "owners": {
        "enabled": True,
        "maxAgents": 2,
        "maxBanks": 1,
        "limits": {"retain": {"rate_limit_max": 5}},
    },
}


def _token(person: str) -> str:
    return "mrh_" + person.encode().hex().ljust(32, "0")[:32] + "_" + "0" * 64


async def _start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registry: dict[str, Any]) -> Any:
    path = tmp_path / "principals.json"
    path.write_text(json.dumps(registry))
    public_key, _ = rsa_keypair()
    runtime = app_module.Runtime(
        RouterSettings.model_construct(
            memory_router_principals=str(path),
            memory_router_admin_review_token=SecretStr(REVIEW_TOKEN),
            memory_router_admin_principals_token=SecretStr(PRINCIPALS_TOKEN),
            quarantine_database_url=f"sqlite:{tmp_path / 'quarantine.db'}",
            quarantine_public_key=public_key,
            quarantine_sweep_interval_seconds=0,
            hindsight_base_url="https://hindsight.example",
        )
    )
    monkeypatch.setattr(app_module, "runtime", runtime)
    await runtime.start()
    resolver = runtime.principal_resolver
    assert resolver is not None

    async def human(authorization: str) -> Authentication:
        # The session store is not the subject here: a token names its person.
        for person, principal in resolver.registry.principals.items():
            if authorization == f"Bearer {_token(person)}" and principal.source == "human":
                assert resolver.person_grants is not None
                grants = (*principal.grants, *await resolver.person_grants(person))
                limits = resolver._limits_for(principal)
                return Authentication(
                    "ok", PrincipalSession(person, "k" * 32, grants, limits, "human")
                )
        return Authentication("unknown-key")

    resolver.human_authenticate = human
    return runtime


@pytest.fixture
async def router(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[httpx.AsyncClient]:
    runtime = await _start(tmp_path, monkeypatch, REGISTRY)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_module.app), base_url="http://router"
        ) as client:
            yield client
    finally:
        await runtime.stop()


async def _call(
    client: httpx.AsyncClient, method: str, path: str, token: str | None, body: Any = None
) -> httpx.Response:
    headers = {"authorization": f"Bearer {token}"} if token else {}
    return await client.request(method, path, headers=headers, json=body)


async def _enrol(client: httpx.AsyncClient, code: str) -> str:
    enrolled = await _call(client, "POST", "/auth/enrol", None, {"code": code})
    assert enrolled.status_code == 200, enrolled.text
    return str(enrolled.json()["token"])


def _session(token: str) -> Any:
    resolver = app_module.runtime.principal_resolver
    assert resolver is not None
    return resolver.authenticate_request(f"Bearer {token}")


async def test_a_person_makes_a_bank_and_an_agent_inside_what_they_have(
    router: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    alice = _token(ALICE)
    overview = await _call(router, "GET", "/v1/owner", alice)
    assert overview.status_code == 200
    assert overview.headers["cache-control"] == "no-store"
    assert overview.json() == {
        "owner": ALICE,
        "max_agents": 2,
        "max_banks": 1,
        "banks": [
            {
                "bank": "alice-personal",
                "scopes": ["bank.list", "memory.recall", "memory.retain"],
                "owned": False,
                "created_at_ms": None,
            },
            {"bank": "team", "scopes": ["memory.recall"], "owned": False, "created_at_ms": None},
        ],
    }

    made = await _call(router, "POST", "/v1/owner/banks", alice, {"name": "research"})
    assert made.status_code == 201
    assert made.json() == {"bank": f"{ALICE}:research"}
    enrolled = app_module.runtime.enrolled
    assert enrolled is not None
    async with enrolled.db.transaction() as tx:
        events = await tx.fetchall(
            "SELECT principal_id,action,actor FROM enrolled_principal_events ORDER BY at_ms"
        )
    assert [(e["principal_id"], e["action"], e["actor"]) for e in events] == [
        (f"{ALICE}:research", "bank_create", ALICE)
    ]
    again = await _call(router, "POST", "/v1/owner/banks", alice, {"name": "research"})
    assert again.status_code == 409
    assert again.json()["error"] == "bank_exists"
    full = await _call(router, "POST", "/v1/owner/banks", alice, {"name": "second"})
    assert full.status_code == 429
    assert full.json()["error"] == "owner_quota"
    for name in (None, "Bad", "a/b", "x" * 49, ""):
        bad = await _call(router, "POST", "/v1/owner/banks", alice, {"name": name})
        assert bad.status_code == 400
    person = (await _session(alice)).session
    resolver = app_module.runtime.principal_resolver
    assert person is not None
    assert resolver is not None
    # The bank is of the person from the next request.
    assert resolver.authorize(person, SCOPE_MEMORY_RETAIN, f"{ALICE}:research")
    # A later check of a queued retain, without the session, gives the same answer.
    assert await resolver.authorize_now(ALICE, SCOPE_MEMORY_RETAIN, f"{ALICE}:research")
    assert not await resolver.authorize_now(BOB, SCOPE_MEMORY_RETAIN, f"{ALICE}:research")
    assert not await resolver.authorize_now(ALICE, "bank.admin", f"{ALICE}:research")

    grants = [
        {"bank": f"{ALICE}:research", "scopes": ["memory.retain", "memory.recall", "bank.list"]},
        {"bank": "alice-personal", "scopes": ["memory.recall"]},
        {"bank": "team", "scopes": ["memory.recall"]},
    ]
    created = await _call(
        router, "POST", "/v1/owner/agents", alice, {"name": "researcher", "grants": grants}
    )
    assert created.status_code == 200, created.text
    assert created.json()["principal_id"] == f"{ALICE}:researcher"
    code = created.json()["enrolment_code"]
    assert code not in caplog.text
    token = await _enrol(router, code)

    result = await _session(token)
    agent = result.session
    assert result.status == "ok"
    assert agent is not None
    assert (agent.principal_id, agent.source, agent.owner, agent.role) == (
        f"{ALICE}:researcher",
        "enrolled",
        ALICE,
        None,
    )
    assert agent.limits["retain"].rate_limit_max == 5
    assert resolver.authorize(agent, SCOPE_MEMORY_RETAIN, f"{ALICE}:research")
    assert resolver.authorize(agent, SCOPE_MEMORY_RECALL, "alice-personal")
    assert not resolver.authorize(agent, SCOPE_MEMORY_RETAIN, "alice-personal")
    # The bank policy names the person, so the agent of the person passes it.
    assert resolver.authorize(agent, SCOPE_MEMORY_RECALL, "team")
    assert not resolver.authorize(agent, SCOPE_MEMORY_RECALL, "bob-personal")
    assert await resolver.authorize_now(f"{ALICE}:researcher", SCOPE_MEMORY_RECALL, "team")

    listed = await _call(router, "GET", "/v1/owner/agents", alice)
    (item,) = listed.json()["items"]
    assert (item["name"], item["state"], item["locked"]) == ("researcher", "active", False)
    assert [grant["bank"] for grant in item["grants"]] == [
        "alice-personal",
        f"{ALICE}:research",
        "team",
    ]
    assert "role" not in item
    assert "owner" not in item
    assert token not in listed.text
    actions = [
        (getattr(record, "action", None), getattr(record, "principal", None))
        for record in caplog.records
        if record.getMessage() == "owner_action"
    ]
    assert actions == [
        ("bank_create", f"{ALICE}:research"),
        ("principal_create", f"{ALICE}:researcher"),
    ]


@pytest.mark.parametrize(
    "grants",
    [
        [{"bank": "bob-personal", "scopes": ["memory.recall"]}],
        [{"bank": "human-bob:notes", "scopes": ["memory.recall"]}],
        [{"bank": "no-such-bank", "scopes": ["memory.recall"]}],
        [{"bank": "team", "scopes": ["memory.retain"]}],
        [{"bank": "alice-personal", "scopes": ["bank.admin"]}],
        [{"bank": "alice-personal", "scopes": ["quarantine.review"]}],
    ],
)
async def test_an_agent_cannot_get_more_than_its_owner_has(
    router: httpx.AsyncClient, grants: list[dict[str, Any]]
) -> None:
    await _call(router, "POST", "/v1/owner/banks", _token(BOB), {"name": "notes"})
    refused = await _call(
        router, "POST", "/v1/owner/agents", _token(ALICE), {"name": "a", "grants": grants}
    )
    assert refused.status_code == 403
    assert refused.json()["error"] == "grant_not_allowed"
    assert (await _call(router, "GET", "/v1/owner/agents", _token(ALICE))).json() == {"items": []}


@pytest.mark.parametrize(
    "body",
    [
        {},
        [],
        {"name": "a"},
        {"name": "a", "grants": []},
        {"name": "a", "grants": ["x"]},
        {"name": "a", "grants": [{"bank": "alice-personal"}]},
        {"name": "a", "grants": [{"bank": "alice-personal", "scopes": []}]},
        {"name": "a", "grants": [{"bank": 1, "scopes": ["memory.recall"]}]},
        {"name": "a", "grants": [{"bank": "alice-personal", "scopes": ["memory.recall"] * 2}]},
        {"name": "a", "grants": [{"bank": "alice-personal", "scopes": [1]}]},
        {"name": "a", "grants": [{"bank": "alice-personal", "scopes": ["memory.recall"]}] * 2},
        {"name": "A", "grants": [{"bank": "alice-personal", "scopes": ["memory.recall"]}]},
    ],
)
async def test_a_request_that_is_not_valid_makes_nothing(
    router: httpx.AsyncClient, body: Any
) -> None:
    refused = await _call(router, "POST", "/v1/owner/agents", _token(ALICE), body)
    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_request"


async def test_a_person_sees_and_changes_only_their_agents(router: httpx.AsyncClient) -> None:
    alice, bob = _token(ALICE), _token(BOB)
    grant = {"grants": [{"bank": "alice-personal", "scopes": ["memory.recall"]}]}
    first = await _call(router, "POST", "/v1/owner/agents", alice, {"name": "one", **grant})
    await _call(router, "POST", "/v1/owner/agents", alice, {"name": "two", **grant})
    third = await _call(router, "POST", "/v1/owner/agents", alice, {"name": "three", **grant})
    assert third.status_code == 429
    assert third.json()["error"] == "owner_quota"
    same = await _call(router, "POST", "/v1/owner/agents", alice, {"name": "one", **grant})
    assert same.status_code == 429

    assert (await _call(router, "GET", "/v1/owner/agents", bob)).json() == {"items": []}
    for action in ("code", "suspend", "resume", "revoke"):
        # The path of Bob names an agent in the namespace of Bob, so it finds nothing.
        other = await _call(router, "POST", f"/v1/owner/agents/one/{action}", bob, {})
        assert other.status_code == 404
        assert other.json()["error"] == "principal_not_found"
    token = await _enrol(router, first.json()["enrolment_code"])

    rotated = await _call(router, "POST", "/v1/owner/agents/one/code", alice, {})
    assert rotated.status_code == 200
    new = await _enrol(router, rotated.json()["enrolment_code"])
    assert (await _session(token)).status == "revoked"
    assert (await _session(new)).status == "ok"
    suspended = await _call(router, "POST", "/v1/owner/agents/one/suspend", alice, {})
    assert suspended.json() == {"principal_id": f"{ALICE}:one", "state": "suspended"}
    assert (await _session(new)).status == "revoked"
    resumed = await _call(router, "POST", "/v1/owner/agents/one/resume", alice, {})
    assert resumed.json()["state"] == "active"

    # An admin sees the owner, and the person cannot undo a suspension of the admin.
    listed = await _call(router, "GET", "/admin/principals", REVIEW_TOKEN)
    assert {item["owner"] for item in listed.json()["items"]} == {ALICE}
    assert all(item["role_known"] for item in listed.json()["items"])
    path = f"/admin/principals/{ALICE}:one"
    # The admin holds an agent that its owner suspended, and the agent gets no access between.
    await _call(router, "POST", "/v1/owner/agents/one/suspend", alice, {})
    held = await _call(router, "POST", f"{path}/suspend", PRINCIPALS_TOKEN, {})
    assert held.status_code == 200
    assert held.json()["state"] == "suspended"
    twice = await _call(router, "POST", f"{path}/suspend", PRINCIPALS_TOKEN, {})
    assert twice.status_code == 409
    for action in ("resume", "code", "revoke"):
        locked = await _call(router, "POST", f"/v1/owner/agents/one/{action}", alice, {})
        assert locked.status_code == 409
        assert locked.json()["error"] == "principal_locked"
    assert (await _call(router, "GET", "/v1/owner/agents", alice)).json()["items"][0]["locked"]
    await _call(router, "POST", f"{path}/resume", PRINCIPALS_TOKEN, {})
    assert (await _session(new)).status == "ok"

    revoked = await _call(router, "POST", "/v1/owner/agents/one/revoke", alice, {})
    assert revoked.json()["state"] == "revoked"
    # A revoked agent frees its place in the quota, and its name stays taken.
    fresh = await _call(router, "POST", "/v1/owner/agents", alice, {"name": "three", **grant})
    assert fresh.status_code == 200
    taken = await _call(router, "POST", "/v1/owner/agents", alice, {"name": "one", **grant})
    assert taken.status_code in (409, 429)

    # An admin cannot make an ID in the namespace of a person.
    forged = await _call(
        router,
        "POST",
        "/admin/principals",
        PRINCIPALS_TOKEN,
        {"principal_id": f"{BOB}:helper", "role": "x"},
    )
    assert forged.status_code == 400
    assert "namespace" in forged.json()["message"]


async def test_the_id_of_a_person_can_have_the_separator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    person = "team:carol"
    registry = deepcopy(REGISTRY)
    registry["principals"][person] = deepcopy(registry["principals"][BOB])
    registry["roles"] = {"helper": {"grants": [{"bank": "bob-personal", "scopes": READ}]}}
    runtime = await _start(tmp_path, monkeypatch, registry)
    grant = {"grants": [{"bank": "bob-personal", "scopes": ["memory.recall"]}]}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_module.app), base_url="http://router"
    ) as client:
        await _call(client, "POST", "/v1/owner/agents", _token(person), {"name": "one", **grant})
        listed = await _call(client, "GET", "/v1/owner/agents", _token(person))
        (item,) = listed.json()["items"]
        assert (item["principal_id"], item["name"]) == (f"{person}:one", "one")
        done = await _call(
            client, "POST", f"/v1/owner/agents/{item['name']}/suspend", _token(person), {}
        )
        assert done.status_code == 200
        forged = await _call(
            client,
            "POST",
            "/admin/principals",
            PRINCIPALS_TOKEN,
            {"principal_id": f"{person}:two", "role": "helper"},
        )
        assert forged.status_code == 400
        assert "namespace" in forged.json()["message"]
        free = await _call(
            client,
            "POST",
            "/admin/principals",
            PRINCIPALS_TOKEN,
            {"principal_id": "team:other", "role": "helper"},
        )
        assert free.status_code == 200
    await runtime.stop()


async def test_an_owner_request_has_the_body_limit_of_the_person(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = deepcopy(REGISTRY)
    registry["principals"][BOB]["limits"] = {"admin": {"max_body_bytes": 40}}
    runtime = await _start(tmp_path, monkeypatch, registry)
    grant = {"grants": [{"bank": "bob-personal", "scopes": ["memory.recall"]}]}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_module.app), base_url="http://router"
    ) as client:
        agent = await _call(client, "POST", "/v1/owner/agents", _token(BOB), {"name": "a", **grant})
        assert agent.status_code == 413
        bank = await _call(client, "POST", "/v1/owner/banks", _token(BOB), {"name": "x" * 40})
        assert bank.status_code == 413
        small = await _call(client, "POST", "/v1/owner/banks", _token(BOB), {"name": "notes"})
        assert small.status_code == 201
    await runtime.stop()


async def test_an_owner_request_takes_the_concurrency_lease_of_the_person(
    router: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    leases: list[tuple[str, str]] = []
    original = app_module._with_principal_concurrency

    async def record(request: Any, session: PrincipalSession, scope: str, operation: Any) -> Any:
        leases.append((session.principal_id, scope))
        return await original(request, session, scope, operation)

    monkeypatch.setattr(app_module, "_with_principal_concurrency", record)
    assert (await _call(router, "GET", "/v1/owner", _token(ALICE))).status_code == 200
    made = await _call(router, "POST", "/v1/owner/banks", _token(ALICE), {"name": "notes"})
    assert made.status_code == 201
    assert leases == [(ALICE, "bank.admin")] * 2


async def test_only_a_person_reaches_the_owner_routes(router: httpx.AsyncClient) -> None:
    alice = _token(ALICE)
    grant = {"grants": [{"bank": "alice-personal", "scopes": ["memory.recall", "bank.list"]}]}
    created = await _call(router, "POST", "/v1/owner/agents", alice, {"name": "one", **grant})
    agent = await _enrol(router, created.json()["enrolment_code"])
    for path in ("/v1/owner", "/v1/owner/agents", "/v1/owner/banks"):
        assert (await _call(router, "GET", path, None)).status_code == 401
        # An agent cannot make agents: the routes are absent for it.
        assert (await _call(router, "GET", path, agent)).status_code == 404
    made = await _call(router, "POST", "/v1/owner/agents", agent, {"name": "two", **grant})
    assert made.status_code == 404
    for method, path in (
        ("GET", "/v1/owner/other"),
        ("DELETE", "/v1/owner/agents"),
        ("GET", "/v1/owner/banks"),
    ):
        assert (await _call(router, method, path, alice)).status_code == 404
    assert (await _call(router, "GET", "/v1/default/banks", agent)).status_code != 401


async def test_the_agents_of_a_person_stop_with_the_person(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = await _start(tmp_path, monkeypatch, REGISTRY)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_module.app), base_url="http://router"
    ) as client:
        await _call(client, "POST", "/v1/owner/banks", _token(ALICE), {"name": "research"})
        grants = [
            {"bank": "alice-personal", "scopes": ["memory.recall", "memory.retain"]},
            {"bank": f"{ALICE}:research", "scopes": ["memory.recall"]},
        ]
        created = await _call(
            client, "POST", "/v1/owner/agents", _token(ALICE), {"name": "one", "grants": grants}
        )
        token = await _enrol(client, created.json()["enrolment_code"])
    await first.stop()

    # The configuration takes a scope from the person: the agent loses it too.
    less = deepcopy(REGISTRY)
    less["principals"][ALICE]["grants"][0]["scopes"] = ["memory.recall"]
    less["owners"]["agentScopes"] = ["memory.recall", "memory.retain"]
    second = await _start(tmp_path, monkeypatch, less)
    agent = (await _session(token)).session
    assert agent is not None
    assert agent.grants == (
        PrincipalGrant(bank="alice-personal", scopes=["memory.recall"]),
        PrincipalGrant(bank=f"{ALICE}:research", scopes=["memory.recall"]),
    )
    await second.stop()

    for change in ("gone", "off", "taken"):
        registry = deepcopy(REGISTRY)
        if change == "gone":
            del registry["principals"][ALICE]
            del registry["banks"]
        elif change == "off":
            registry["owners"]["enabled"] = False
        else:
            registry["principals"][f"{ALICE}:one"] = deepcopy(registry["principals"][BOB])
        runtime = await _start(tmp_path, monkeypatch, registry)
        assert (await _session(token)).status == "revoked", change
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_module.app), base_url="http://router"
        ) as client:
            expected = 404 if change == "off" else 200
            assert (await _call(client, "GET", "/v1/owner", _token(BOB))).status_code == expected
        await runtime.stop()


@pytest.mark.parametrize(
    "owners",
    [
        {"agentScopes": ["bank.admin"]},
        {"agentScopes": ["memory.recall", "memory.recall"]},
        {"agentScopes": []},
        {"maxAgents": 0},
        {"unknown": 1},
    ],
)
def test_the_registry_refuses_an_owner_policy_that_is_not_valid(owners: dict[str, Any]) -> None:
    dumps_value = json.dumps({**REGISTRY, "owners": owners})
    with pytest.raises(RuntimeError, match="invalid principal registry"):
        parse_principal_registry(dumps_value)


async def test_a_name_of_the_configuration_stays_with_the_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = deepcopy(REGISTRY)
    registry["principals"][f"{ALICE}:taken"] = deepcopy(registry["principals"][BOB])
    registry["principals"][BOB]["grants"].append({"bank": f"{ALICE}:granted", "scopes": READ})
    registry["banks"][f"{ALICE}:listed"] = {}
    runtime = await _start(tmp_path, monkeypatch, registry)
    grant = {"grants": [{"bank": "alice-personal", "scopes": ["memory.recall"]}]}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_module.app), base_url="http://router"
    ) as client:
        agent = await _call(
            client, "POST", "/v1/owner/agents", _token(ALICE), {"name": "taken", **grant}
        )
        assert agent.status_code == 409
        assert agent.json()["error"] == "principal_exists"
        for name in ("granted", "listed"):
            bank = await _call(client, "POST", "/v1/owner/banks", _token(ALICE), {"name": name})
            assert bank.status_code == 409
            assert bank.json()["error"] == "bank_exists"
        long = await _call(client, "POST", "/v1/owner/banks", _token(ALICE), {"name": "x" * 48})
        assert long.status_code == 201
    await runtime.stop()


def test_owners_are_off_without_the_policy() -> None:
    registry = parse_principal_registry(json.dumps({"principals": REGISTRY["principals"]}))
    assert registry.owners.enabled is False
    assert registry.owners.max_agents == 10


async def test_an_owner_without_registry_grants_keeps_a_session_that_refreshes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from memory_router.human_auth import HumanAuth

    registry = deepcopy(REGISTRY)
    registry["principals"]["human-new"] = {"source": "human", "grants": []}
    runtime = await _start(tmp_path, monkeypatch, registry)
    resolver = runtime.principal_resolver
    assert resolver is not None
    auth = HumanAuth.__new__(HumanAuth)
    auth.resolver = resolver
    issued = tuple(resolver.registry.principals[ALICE].grants)
    assert auth._refresh_grants("human-new", ()) == ()
    assert auth._refresh_grants(ALICE, issued) == issued
    assert auth._refresh_grants("human-gone", ()) is None
    resolver.registry.owners.enabled = False
    # Without owners, a session that has no grant ends as before.
    assert auth._refresh_grants("human-new", ()) is None
    await runtime.stop()


async def test_a_person_links_a_bank_to_a_second_agent_as_read_only(
    router: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    alice, bob = _token(ALICE), _token(BOB)
    resolver = app_module.runtime.principal_resolver
    assert resolver is not None
    await _call(router, "POST", "/v1/owner/banks", alice, {"name": "research"})
    research, own = f"{ALICE}:research", "alice-personal"
    write = ["bank.list", "memory.recall", "memory.retain"]
    first = await _call(
        router,
        "POST",
        "/v1/owner/agents",
        alice,
        {"name": "researcher", "grants": [{"bank": research, "scopes": write}]},
    )
    second = await _call(
        router,
        "POST",
        "/v1/owner/agents",
        alice,
        {"name": "builder", "grants": [{"bank": own, "scopes": write}]},
    )
    await _enrol(router, first.json()["enrolment_code"])
    token = await _enrol(router, second.json()["enrolment_code"])
    before = (await _session(token)).session
    assert before is not None
    assert not resolver.authorize(before, SCOPE_MEMORY_RECALL, research)

    path = "/v1/owner/agents/builder/grants"
    link = {"bank": research, "scopes": ["bank.list", "memory.recall"]}
    linked = await _call(
        router, "PUT", path, alice, {"grants": [{"bank": own, "scopes": write}, link]}
    )
    assert linked.status_code == 200, linked.text
    assert linked.json()["principal_id"] == f"{ALICE}:builder"
    assert linked.json()["grants"][1] == link
    # The same token has the link at its next request, as read-only.
    agent = (await _session(token)).session
    assert agent is not None
    assert resolver.authorize(agent, SCOPE_MEMORY_RECALL, research)
    assert not resolver.authorize(agent, SCOPE_MEMORY_RETAIN, research)
    assert resolver.authorize(agent, SCOPE_MEMORY_RETAIN, own)
    assert research in resolver.list_banks(agent)

    for grants in (
        [{"bank": "bob-personal", "scopes": ["memory.recall"]}],
        [{"bank": "team", "scopes": ["memory.retain"]}],
        [{"bank": own, "scopes": ["bank.admin"]}],
    ):
        refused = await _call(router, "PUT", path, alice, {"grants": grants})
        assert refused.status_code == 403
        assert refused.json()["error"] == "grant_not_allowed"
    for body in ({}, [], {"grants": []}, {"grants": [{"bank": own}]}):
        assert (await _call(router, "PUT", path, alice, body)).status_code == 400
    other = await _call(router, "PUT", path, bob, {"grants": [link]})
    assert other.status_code == 404
    missing = await _call(router, "PUT", "/v1/owner/agents/none/grants", alice, {"grants": [link]})
    assert missing.status_code == 404
    still = (await _session(token)).session
    assert still is not None
    assert resolver.authorize(still, SCOPE_MEMORY_RECALL, research)

    removed = await _call(router, "PUT", path, alice, {"grants": [{"bank": own, "scopes": write}]})
    assert removed.status_code == 200
    after = (await _session(token)).session
    assert after is not None
    assert not resolver.authorize(after, SCOPE_MEMORY_RECALL, research)
    assert research not in resolver.list_banks(after)

    admin = f"/admin/principals/{ALICE}:builder"
    await _call(router, "POST", f"{admin}/suspend", PRINCIPALS_TOKEN, {})
    locked = await _call(router, "PUT", path, alice, {"grants": [link]})
    assert locked.status_code == 409
    assert locked.json()["error"] == "principal_locked"
    await _call(router, "POST", f"{admin}/resume", PRINCIPALS_TOKEN, {})
    await _call(router, "POST", "/v1/owner/agents/builder/revoke", alice, {})
    gone = await _call(router, "PUT", path, alice, {"grants": [link]})
    assert gone.status_code == 409
    assert gone.json()["error"] == "principal_not_active"

    enrolled = app_module.runtime.enrolled
    assert enrolled is not None
    async with enrolled.db.transaction() as tx:
        events = await tx.fetchall(
            "SELECT actor FROM enrolled_principal_events WHERE principal_id=? AND action=?",
            (f"{ALICE}:builder", "grants"),
        )
    assert [event["actor"] for event in events] == [ALICE, ALICE]
    logged = [
        record
        for record in caplog.records
        if record.getMessage() == "owner_action"
        and getattr(record, "action", None) == "principal_grants"
    ]
    assert len(logged) == 2
