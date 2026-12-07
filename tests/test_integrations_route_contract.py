"""The integrations client route table must match the router's bank routes and scopes.

integrations/compat/router-routes.json records, for each bank route, the scope the router
enforces and how the client classifies the route. This test reads the router's own route
and scope tables, so a router change fails here in the same PR. The integrations vitest
suite then checks the client against the updated table.
"""

import json
from pathlib import Path

from memory_router.facade_routes import FACADE_ROUTES
from memory_router.principals import facade_scope

TABLE = Path(__file__).resolve().parents[1] / "integrations" / "compat" / "router-routes.json"
PAYLOAD_QUERY = [("include_payload", "true")]


def router_routes() -> dict[str, dict[str, str]]:
    routes: dict[str, dict[str, str]] = {}
    for route in FACADE_ROUTES:
        entry = {"scope": facade_scope(route)}
        payload_scope = facade_scope(route, query=PAYLOAD_QUERY)
        if payload_scope != entry["scope"]:
            entry["payloadScope"] = payload_scope
        routes[f"{route.method} /{route.template}"] = entry
    return routes


def table_routes() -> dict[str, dict[str, str]]:
    entries = json.loads(TABLE.read_text())
    routes = {
        f"{entry['method']} /{entry['route']}": {
            key: entry[key] for key in ("scope", "payloadScope") if key in entry
        }
        for entry in entries
    }
    assert len(routes) == len(entries), "integrations route table has duplicate routes"
    return routes


def test_integrations_route_table_matches_router() -> None:
    router = router_routes()
    table = table_routes()
    assert sorted(router.keys() - table.keys()) == [], (
        "router routes missing from integrations/compat/router-routes.json"
    )
    assert sorted(table.keys() - router.keys()) == [], (
        "integrations/compat/router-routes.json lists routes the router does not serve"
    )
    assert {name: table[name] for name in sorted(table)} == {
        name: router[name] for name in sorted(router)
    }
