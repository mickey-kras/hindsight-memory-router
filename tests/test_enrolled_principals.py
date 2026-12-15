"""Agent principals of the router database and their enrolment (#1246)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import AsyncIterator
from copy import deepcopy
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from memory_router import app as app_module
from memory_router import enrolled_principals as module
from memory_router.config import RouterSettings
from memory_router.db import Database, create_database
from memory_router.enrolled_principals import EnrolledPrincipals
from memory_router.errors import HttpError
from memory_router.principals import (
    SCOPE_MEMORY_RECALL,
    SCOPE_MEMORY_RETAIN,
    PrincipalResolver,
    parse_principal_registry,
)
from tests.key_material import rsa_keypair

STATIC_SECRET = "a" * 64
PRINCIPALS_TOKEN = "principals-" + "p" * 32  # noqa: S105 - test credential
REVIEW_TOKEN = "review-" + "r" * 32  # noqa: S105 - test credential
ACTOR = "principals"
REGISTRY: dict[str, Any] = {
    "principals": {
        "agent-static": {
            "keys": [
                {
                    "id": "static-1",
                    "sha256": hashlib.sha256(STATIC_SECRET.encode()).hexdigest(),
                    "created_at": "2026-09-01T00:00:00Z",
                }
            ],
            "grants": [{"bank": "open", "scopes": ["memory.recall"]}],
        }
    },
    "roles": {
        "coding-agent": {
            "grants": [
                {"bank": "team", "scopes": ["bank.list", "memory.recall", "memory.retain"]},
                {"bank": "open", "scopes": ["memory.recall"]},
            ],
            "limits": {"retain": {"rate_limit_max": 7}},
        },
        "reader": {"grants": [{"bank": "open", "scopes": ["memory.recall"]}]},
    },
    "banks": {
        "team": {"accessPolicy": {"allowedPrincipals": [], "allowedRoles": ["coding-agent"]}}
    },
}


def _resolver(value: dict[str, Any] | None = None) -> PrincipalResolver:
    return PrincipalResolver(parse_principal_registry(json.dumps(value or REGISTRY)))


@pytest.fixture
async def db(tmp_path: Path) -> AsyncIterator[Database]:
    database = await create_database(f"sqlite:{tmp_path / 'enrolled.db'}")
    try:
        yield database
    finally:
        await database.close()


@pytest.fixture
async def store(db: Database) -> EnrolledPrincipals:
    principals = EnrolledPrincipals(db, _resolver())
    await principals.initialize()
    return principals


def _bearer(token: str) -> str:
    return f"Bearer {token}"


async def _enrol(store: EnrolledPrincipals, principal_id: str, role: str = "coding-agent") -> str:
    issued = await store.create(principal_id, role, ACTOR)
    return (await store.exchange(issued.code)).token


async def _status(store: EnrolledPrincipals, token: str) -> str:
    return (await store.resolver.authenticate_request(_bearer(token))).status


async def _error(awaitable: Any) -> tuple[int, str]:
    with pytest.raises(HttpError) as raised:
        await awaitable
    return raised.value.status, raised.value.code


async def test_an_enrolled_agent_gets_the_grants_and_the_limits_of_its_role(
    store: EnrolledPrincipals,
) -> None:
    issued = await store.create("agent-one", "coding-agent", ACTOR)
    assert issued.code.startswith("mre_")
    assert issued.expires_at_ms > 0
    listed = (await store.principals())[0]
    assert (listed["state"], listed["key_id"], listed["role_known"]) == ("pending", None, True)
    assert listed["code_expires_at_ms"] == issued.expires_at_ms

    token = await store.exchange(issued.code)
    assert token.principal_id == "agent-one"
    assert token.token == f"mr_{token.key_id}_" + (token.token.rsplit("_", 1)[1])
    result = await store.resolver.authenticate_request(_bearer(token.token))
    session = result.session
    assert result.status == "ok"
    assert session is not None
    assert (session.principal_id, session.source, session.role) == (
        "agent-one",
        "enrolled",
        "coding-agent",
    )
    assert session.limits["retain"].rate_limit_max == 7
    assert session.limits["recall"].rate_limit_max == 120
    resolver = store.resolver
    assert resolver.authorize(session, SCOPE_MEMORY_RETAIN, "team")
    assert resolver.authorize(session, SCOPE_MEMORY_RECALL, "open")
    assert not resolver.authorize(session, SCOPE_MEMORY_RETAIN, "open")
    assert resolver.list_banks(session) == ["team"]
    assert await resolver.authorize_now("agent-one", SCOPE_MEMORY_RETAIN, "team")
    assert not await resolver.authorize_now("agent-none", SCOPE_MEMORY_RETAIN, "team")
    assert not await resolver.authorize_now("agent-static", SCOPE_MEMORY_RETAIN, "team")
    assert await resolver.authorize_now("agent-static", SCOPE_MEMORY_RECALL, "open")
    listed = (await store.principals())[0]
    assert (listed["state"], listed["key_id"]) == ("active", token.key_id)
    assert listed["code_expires_at_ms"] is None


async def test_a_code_gives_one_token_and_stops_at_its_time_limit(
    store: EnrolledPrincipals, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = await store.create("agent-one", "reader", ACTOR)
    second = await store.new_code("agent-one", ACTOR)
    refused = (401, "enrolment_refused")
    assert await _error(store.exchange(first.code)) == refused
    await store.exchange(second.code)
    assert await _error(store.exchange(second.code)) == refused
    for code in ("", "mre_x", second.code[:-1] + "0", "mre_" + "0" * 32 + "_" + "0" * 64):
        assert await _error(store.exchange(code)) == refused

    late = await store.new_code("agent-one", ACTOR)
    monkeypatch.setattr(module, "CODE_TTL_MS", -1)
    expired = await store.new_code("agent-one", ACTOR)
    assert await _error(store.exchange(late.code)) == refused
    assert await _error(store.exchange(expired.code)) == refused


async def test_a_new_code_replaces_the_key_and_states_change_at_the_next_request(
    store: EnrolledPrincipals,
) -> None:
    old = await _enrol(store, "agent-one")
    other = await _enrol(store, "agent-two", "reader")
    new = (await store.exchange((await store.new_code("agent-one", ACTOR)).code)).token
    assert await _status(store, old) == "revoked"
    assert await _status(store, new) == "ok"
    assert await _status(store, new[:-1] + ("0" if new[-1] != "0" else "1")) == "wrong-secret"
    assert await _status(store, "mr_" + "0" * 32 + "_" + "0" * 64) == "unknown-key"
    assert await _status(store, f"mr_static-1_{STATIC_SECRET}") == "ok"

    assert await store.set_state("agent-one", "suspend", ACTOR) == "suspended"
    assert await _status(store, new) == "revoked"
    assert await _status(store, other) == "ok"
    assert not await store.resolver.authorize_now("agent-one", SCOPE_MEMORY_RETAIN, "team")
    assert await _error(store.new_code("agent-one", ACTOR)) == (409, "principal_not_active")
    assert await _error(store.set_state("agent-one", "suspend", ACTOR)) == (
        409,
        "principal_state_conflict",
    )
    assert await store.set_state("agent-one", "resume", ACTOR) == "active"
    assert await _status(store, new) == "ok"
    assert await _error(store.set_state("agent-one", "resume", ACTOR)) == (
        409,
        "principal_state_conflict",
    )

    assert await store.set_state("agent-one", "revoke", ACTOR) == "revoked"
    assert await _status(store, new) == "revoked"
    assert await _error(store.set_state("agent-one", "revoke", ACTOR)) == (
        409,
        "principal_state_conflict",
    )
    assert await _error(store.create("agent-one", "reader", ACTOR)) == (409, "principal_exists")
    assert await _error(store.new_code("agent-none", ACTOR)) == (404, "principal_not_found")
    assert await _error(store.set_state("agent-none", "revoke", ACTOR)) == (
        404,
        "principal_not_found",
    )

    pending = await store.create("agent-three", "reader", ACTOR)
    await store.set_state("agent-three", "suspend", ACTOR)
    assert await _error(store.exchange(pending.code)) == (401, "enrolment_refused")
    assert await store.set_state("agent-three", "resume", ACTOR) == "pending"


async def test_create_refuses_what_the_configuration_cannot_serve(
    store: EnrolledPrincipals, monkeypatch: pytest.MonkeyPatch
) -> None:
    for principal_id in ("..", "bad id", "x" * 129):
        assert await _error(store.create(principal_id, "reader", ACTOR)) == (400, "invalid_request")
    assert await _error(store.create("agent-static", "reader", ACTOR)) == (409, "principal_exists")
    assert await _error(store.create("agent-one", "no-role", ACTOR)) == (400, "unknown_role")
    await store.create("agent-one", "reader", ACTOR)
    monkeypatch.setattr(module, "MAX_PRINCIPALS", 1)
    assert await _error(store.create("agent-two", "reader", ACTOR)) == (429, "principal_capacity")


async def test_a_principal_that_the_configuration_no_longer_serves_stops_alone(
    db: Database, store: EnrolledPrincipals, caplog: pytest.LogCaptureFixture
) -> None:
    lost_role = await _enrol(store, "agent-one", "reader")
    taken_id = await _enrol(store, "agent-two")
    healthy = await _enrol(store, "agent-three")

    changed = deepcopy(REGISTRY)
    del changed["roles"]["reader"]
    changed["principals"]["agent-two"] = deepcopy(changed["principals"]["agent-static"])
    changed["principals"]["agent-two"]["keys"][0]["id"] = "static-2"
    later = EnrolledPrincipals(db, _resolver(changed))
    await later.initialize()

    assert await _status(later, lost_role) == "revoked"
    assert await _status(later, taken_id) == "revoked"
    assert await _status(later, healthy) == "ok"
    # The log limits a repeated event, so one record is sufficient.
    assert any(r.getMessage() == "enrolled_principal_unusable" for r in caplog.records)
    assert {item["principal_id"]: item["role_known"] for item in await later.principals()} == {
        "agent-one": False,
        "agent-two": True,
        "agent-three": True,
    }
    assert not await later.resolver.authorize_now("agent-one", SCOPE_MEMORY_RECALL, "open")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda r: r["roles"].update({"Bad": r["roles"]["reader"]}), "role name"),
        (
            lambda r: r["roles"]["reader"]["grants"].append(r["roles"]["reader"]["grants"][0]),
            "unique per role",
        ),
        (lambda r: r["roles"]["reader"]["grants"][0].update(scopes=["x"]), "unknown grant scope"),
        (
            lambda r: r["banks"]["team"]["accessPolicy"].update(allowedRoles=["reader"] * 2),
            "allowedRoles must be unique",
        ),
        (
            lambda r: r["banks"]["team"]["accessPolicy"].update(allowedRoles=["none"]),
            "unknown role",
        ),
        (
            lambda r: r["banks"]["team"]["accessPolicy"].update(allowedRoles=[]),
            "role grant conflicts",
        ),
    ],
)
def test_the_registry_refuses_roles_that_are_not_valid(change: Any, message: str) -> None:
    value = deepcopy(REGISTRY)
    change(value)
    dumps_value = json.dumps(value)
    with pytest.raises(RuntimeError, match=message):
        parse_principal_registry(dumps_value)


def test_a_bank_policy_gives_no_access_by_a_list_of_static_ids() -> None:
    value = deepcopy(REGISTRY)
    value["banks"]["open"] = {"accessPolicy": {"allowedPrincipals": ["agent-static", "agent-one"]}}
    value["roles"] = {"reader": {"grants": [{"bank": "team", "scopes": ["memory.recall"]}]}}
    value["banks"]["team"]["accessPolicy"]["allowedRoles"] = ["reader"]
    resolver = _resolver(value)
    session = resolver.enrolled_session("agent-one", "key", "reader")
    assert session is not None
    # The name of an enrolled principal in `allowedPrincipals` opens nothing.
    assert not resolver._policy_allows("agent-one", "enrolled", "open", "reader")
    assert resolver._policy_allows("agent-one", "enrolled", "team", "reader")
    assert resolver.enrolled_session("agent-static", "key", "reader") is None
    assert resolver.enrolled_session("agent-one", "key", "none") is None


@pytest.fixture
async def router(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[httpx.AsyncClient]:
    registry = tmp_path / "principals.json"
    registry.write_text(json.dumps(REGISTRY))
    public_key, _ = rsa_keypair()
    runtime = app_module.Runtime(
        RouterSettings.model_construct(
            memory_router_principals=str(registry),
            memory_router_admin_review_token=SecretStr(REVIEW_TOKEN),
            memory_router_admin_principals_token=SecretStr(PRINCIPALS_TOKEN),
            quarantine_database_url=f"sqlite:{tmp_path / 'quarantine.db'}",
            quarantine_public_key=public_key,
            quarantine_sweep_interval_seconds=0,
            hindsight_base_url="https://hindsight.example",
        )
    )
    monkeypatch.setattr(app_module, "runtime", runtime)
    try:
        await runtime.start()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_module.app), base_url="http://router"
        ) as client:
            yield client
    finally:
        await runtime.stop()
    assert runtime.enrolled is None
    assert runtime.principal_resolver is not None
    assert runtime.principal_resolver.enrolled_authenticate is None


async def _call(
    client: httpx.AsyncClient, method: str, path: str, token: str | None, body: Any = None
) -> httpx.Response:
    headers = {"authorization": _bearer(token)} if token else {}
    return await client.request(method, path, headers=headers, json=body)


async def test_the_admin_routes_need_the_principals_token(
    router: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    create = {"principal_id": "agent-one", "role": "coding-agent"}
    assert (await _call(router, "POST", "/admin/principals", None, create)).status_code == 401
    # A review token decides quarantine items. It cannot make an agent.
    assert (
        await _call(router, "POST", "/admin/principals", REVIEW_TOKEN, create)
    ).status_code == 401
    for body in ({}, {"principal_id": "agent-one"}, {"principal_id": 1, "role": "reader"}):
        invalid = await _call(router, "POST", "/admin/principals", PRINCIPALS_TOKEN, body)
        assert invalid.status_code == 400
        assert invalid.json()["error"] == "invalid_request"

    created = await _call(router, "POST", "/admin/principals", PRINCIPALS_TOKEN, create)
    assert created.status_code == 200, created.text
    assert created.headers["cache-control"] == "no-store"
    code = created.json()["enrolment_code"]
    assert created.json()["principal_id"] == "agent-one"
    assert created.json()["expires_at_ms"] > 0
    assert code not in caplog.text

    listed = await _call(router, "GET", "/admin/principals", REVIEW_TOKEN)
    assert listed.status_code == 200
    assert listed.json()["roles"] == ["coding-agent", "reader"]
    assert [item["state"] for item in listed.json()["items"]] == ["pending"]
    assert code not in listed.text

    wrong = await _call(router, "POST", "/auth/enrol", None, {"code": "mre_no"})
    assert wrong.status_code == 401
    assert wrong.json()["error"] == "enrolment_refused"
    assert (await _call(router, "POST", "/auth/enrol", None, {"code": 1})).status_code == 401
    assert (await _call(router, "GET", "/auth/enrol", None)).status_code == 404
    enrolled = await _call(router, "POST", "/auth/enrol", None, {"code": code})
    assert enrolled.status_code == 200
    assert enrolled.headers["cache-control"] == "no-store"
    token = enrolled.json()["token"]
    assert enrolled.json()["principal_id"] == "agent-one"
    assert token not in caplog.text
    assert (await _call(router, "POST", "/auth/enrol", None, {"code": code})).status_code == 401

    banks = await _call(router, "GET", "/v1/default/banks", token)
    assert banks.status_code != 401
    claim = await router.get(
        "/v1/default/banks",
        headers={"authorization": _bearer(token), "x-memory-router-agent": "agent-two"},
    )
    assert claim.status_code == 403
    assert claim.json()["error"] == "agent_claim_mismatch"

    path = "/admin/principals/agent-one"
    rotated = await _call(router, "POST", f"{path}/code", PRINCIPALS_TOKEN, {})
    assert rotated.status_code == 200
    assert rotated.json()["enrolment_code"] != code
    suspended = await _call(router, "POST", f"{path}/suspend", PRINCIPALS_TOKEN, {})
    assert suspended.json() == {"principal_id": "agent-one", "state": "suspended"}
    assert (await _call(router, "GET", "/v1/default/banks", token)).status_code == 401
    resumed = await _call(router, "POST", f"{path}/resume", PRINCIPALS_TOKEN, {})
    assert resumed.json()["state"] == "active"
    revoked = await _call(router, "POST", f"{path}/revoke", PRINCIPALS_TOKEN, {})
    assert revoked.json()["state"] == "revoked"
    assert (await _call(router, "GET", "/v1/default/banks", token)).status_code == 401
    static = await _call(router, "GET", "/v1/default/banks", f"mr_static-1_{STATIC_SECRET}")
    assert static.status_code != 401

    for unknown in (f"{path}/delete", "/admin/principals/a/b/c"):
        missing = await _call(router, "POST", unknown, PRINCIPALS_TOKEN, {})
        assert missing.status_code == 404
    actions = [
        (getattr(record, "action", None), getattr(record, "principal", None))
        for record in caplog.records
        if "admin_action" in record.getMessage()
    ]
    assert actions == [
        (f"principal_{action}", "agent-one")
        for action in ("create", "code", "suspend", "resume", "revoke")
    ]


async def test_the_routes_are_absent_without_principal_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module.runtime, "enrolled", None)
    monkeypatch.setattr(app_module.runtime, "principal_resolver", None)
    monkeypatch.setattr(
        app_module.runtime,
        "admin_tokens",
        {"principals": PRINCIPALS_TOKEN, "legacy": None, "read": None, "review": None},
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_module.app), base_url="http://router"
    ) as client:
        enrol = await _call(client, "POST", "/auth/enrol", None, {"code": "x"})
        assert enrol.status_code == 404
