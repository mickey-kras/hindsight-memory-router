from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from memory_router import openclaw as openclaw_module
from memory_router import security
from memory_router.facade_response_structure import RESPONSE_SHAPES
from memory_router.facade_routes import (
    GRAPH_UPSTREAM_RESPONSE_BYTES,
    LIST_FACADE_RESPONSE_BYTES,
    MAX_ENTITY_GRAPH_EDGES,
    MAX_ENTITY_GRAPH_LIMIT,
    MAX_GRAPH_EDGES,
    MAX_GRAPH_LIMIT,
    FacadeResponseProfile,
    facade_route,
)
from memory_router.hindsight import HindsightGateway, HindsightGatewayError, hindsight_log_fields
from memory_router.logging_contract import sanitize_fields
from memory_router.openclaw import OpenClawFacade, bound_graph_edges
from memory_router.security import MAX_FACADE_SCAN_FIELDS, SafetyFinding, SafetyResult
from tests.test_facade_extended_routes import _policy


def _uuid(index: int) -> str:
    return f"00000000-0000-4000-8000-{index:012x}"


def _edge(source: int, target: int, weight: float, kind: str = "semantic") -> dict[str, Any]:
    return {
        "data": {
            "id": f"{_uuid(source)}-{_uuid(target)}-{kind}",
            "source": _uuid(source),
            "target": _uuid(target),
            "linkType": kind,
            "weight": weight,
            "entityName": "",
            "color": "#ff69b4",
            "lineStyle": "solid",
        }
    }


def dense_graph(nodes: int, edges_per_node: int) -> dict[str, Any]:
    """A graph like a real bank: each memory links to the next memories by several kinds."""
    kinds = ("semantic", "temporal", "entity")
    return {
        "nodes": [
            {
                "data": {
                    "id": _uuid(index),
                    "label": "m",
                    "text": f"memory {index}",
                    "color": "#90caf9",
                }
            }
            for index in range(nodes)
        ],
        "edges": [
            _edge(
                index,
                (index + 1 + step // len(kinds)) % nodes,
                round(1 - step / edges_per_node, 3),
                kinds[step % len(kinds)],
            )
            for index in range(nodes)
            for step in range(edges_per_node)
        ],
        "table_rows": [{"id": _uuid(index), "text": f"memory {index}"} for index in range(nodes)],
        "total_units": nodes,
        "limit": nodes,
    }


def _scan_fields(value: Any, profile: FacadeResponseProfile = "graph") -> int:
    walked = security._walk_strings(  # noqa: SLF001
        value,
        "facade_response",
        include_numbers=False,
        isolated_numbers=True,
        shape=RESPONSE_SHAPES[profile],
    )
    return sum(1 for _ in walked)


def dense_entity_graph(nodes: int, edges_per_node: int) -> dict[str, Any]:
    """An entity graph in the Hindsight 1.3 wire shape, each entity linked to the next ones."""
    return {
        "nodes": [
            {
                "data": {
                    "id": _uuid(index),
                    "label": f"entity {index}",
                    "mentionCount": index + 1,
                    "color": "#42a5f5",
                }
            }
            for index in range(nodes)
        ],
        "edges": [
            {
                "data": {
                    "id": f"{_uuid(index)}-{_uuid((index + step) % nodes)}",
                    "source": _uuid(index),
                    "target": _uuid((index + step) % nodes),
                    "linkType": "cooccurrence",
                    "weight": edges_per_node - step + 1,
                    "color": "#ffd700",
                    "lineStyle": "solid",
                    "lastCooccurred": "2026-12-07T18:32:58.552885+00:00",
                }
            }
            for index in range(nodes)
            for step in range(1, edges_per_node + 1)
        ],
        "total_entities": nodes * 5,
        "total_edges": nodes * edges_per_node * 5,
        "limit": nodes,
    }


def test_a_small_graph_passes_unchanged() -> None:
    graph = dense_graph(3, 2)

    assert bound_graph_edges(graph, 6) is graph


def test_every_node_keeps_its_strongest_edges_first() -> None:
    edges = [
        _edge(0, 1, 0.9),
        _edge(0, 2, 0.8),
        _edge(0, 3, 0.7),
        _edge(4, 5, 0.1),
        _edge(4, 6, 0.2),
    ]

    graph = {"nodes": [], "edges": edges}
    bounded = bound_graph_edges(graph, 4)

    # Round 1 takes the strongest edge of each node, nodes with stronger edges first:
    # nodes 0 to 3 take three edges of node 0, then node 4 takes its 0.2 edge, not its 0.1 edge.
    assert bounded["edges"] == [edges[0], edges[1], edges[2], edges[4]]
    assert bounded["total_edges"] == 5
    assert graph == {"nodes": [], "edges": edges}


def test_equal_weights_keep_the_upstream_order() -> None:
    edges = [_edge(0, 1, 0.5), _edge(2, 3, 0.5), _edge(4, 5, 0.5)]

    assert bound_graph_edges({"edges": edges}, 2)["edges"] == edges[:2]


def test_edges_without_nodes_or_weights_are_handled() -> None:
    edges: list[Any] = ["text", {"data": "x"}, {"data": {"source": _uuid(1)}}, _edge(2, 3, True)]

    bounded = bound_graph_edges({"edges": edges}, 1)

    # A boolean weight counts as no weight; edges without a node are dropped.
    assert bounded["edges"] == [edges[2]]
    assert bounded["total_edges"] == 4


@pytest.mark.parametrize("value", [None, [], {"nodes": []}, {"edges": "x"}])
def test_other_values_pass_unchanged(value: Any) -> None:
    assert bound_graph_edges(value, 1) is value


def test_a_dense_graph_at_the_node_limit_stays_within_the_scan_field_budget() -> None:
    graph = dense_graph(MAX_GRAPH_LIMIT, 40)

    bounded = bound_graph_edges(graph, MAX_GRAPH_EDGES)

    assert _scan_fields(graph) > MAX_FACADE_SCAN_FIELDS
    assert len(bounded["edges"]) == MAX_GRAPH_EDGES
    assert bounded["total_edges"] == MAX_GRAPH_LIMIT * 40
    assert _scan_fields(bounded) < MAX_FACADE_SCAN_FIELDS * 3 // 4
    assert {edge["data"]["source"] for edge in bounded["edges"]} == {
        node["data"]["id"] for node in graph["nodes"]
    }


@pytest.mark.asyncio
async def test_the_facade_scans_and_returns_the_bounded_graph(monkeypatch) -> None:
    graph = dense_graph(25, 20)
    policy = _policy(graph)
    scan = AsyncMock(return_value=SafetyResult())
    monkeypatch.setattr(openclaw_module, "scan_facade_response", scan)
    route = facade_route("GET", "graph")

    value = await OpenClawFacade(policy).forward(
        route=route, writer_id="openclaw", params={}, query=[("limit", "120")]
    )

    assert len(value["edges"]) == MAX_GRAPH_EDGES
    assert value["total_edges"] == 500
    assert scan.await_args.args[0] is value
    request = policy.hindsight.openclaw_request.await_args
    assert request.args[2].endswith(f"/graph?limit={MAX_GRAPH_LIMIT}")
    assert request.kwargs["response_limit"] == GRAPH_UPSTREAM_RESPONSE_BYTES


@pytest.mark.asyncio
async def test_a_graph_over_the_response_limit_after_the_bound_is_a_client_error(
    monkeypatch,
) -> None:
    graph = dense_graph(2, 1)
    graph["table_rows"][0]["text"] = "x" * LIST_FACADE_RESPONSE_BYTES
    scan = AsyncMock(return_value=SafetyResult())
    monkeypatch.setattr(openclaw_module, "scan_facade_response", scan)

    open_claw_facade = OpenClawFacade(_policy(graph))
    route_2 = facade_route("GET", "graph")
    with pytest.raises(HindsightGatewayError) as blocked:
        await open_claw_facade.forward(route=route_2, writer_id="openclaw", params={})

    assert blocked.value.status == 422
    assert "Retry-After" not in (blocked.value.headers or {})
    assert f"limit of {LIST_FACADE_RESPONSE_BYTES} bytes" in blocked.value.message
    assert blocked.value.limit_check == "bounded-graph"
    assert blocked.value.response_bytes is not None
    assert blocked.value.response_bytes > LIST_FACADE_RESPONSE_BYTES
    scan.assert_not_awaited()


def test_a_dense_entity_graph_at_the_limit_stays_within_the_scan_field_budget() -> None:
    graph = dense_entity_graph(MAX_ENTITY_GRAPH_LIMIT, 10)

    bounded = bound_graph_edges(graph, MAX_ENTITY_GRAPH_EDGES)

    assert _scan_fields(graph, "entity_graph") > MAX_FACADE_SCAN_FIELDS
    assert len(bounded["edges"]) == MAX_ENTITY_GRAPH_EDGES
    # The entity graph reports the total of the bank, so the router keeps it.
    assert bounded["total_edges"] == graph["total_edges"]
    assert _scan_fields(bounded, "entity_graph") < MAX_FACADE_SCAN_FIELDS


@pytest.mark.asyncio
async def test_the_facade_bounds_the_entity_graph(monkeypatch) -> None:
    graph = dense_entity_graph(MAX_ENTITY_GRAPH_LIMIT, 10)
    policy = _policy(graph)
    scan = AsyncMock(return_value=SafetyResult())
    monkeypatch.setattr(openclaw_module, "scan_facade_response", scan)

    value = await OpenClawFacade(policy).forward(
        route=facade_route("GET", "entities/graph"),
        writer_id="openclaw",
        params={},
        query=[("limit", "2000"), ("min_count", "1")],
    )

    assert len(value["edges"]) == MAX_ENTITY_GRAPH_EDGES
    assert scan.await_args.args[0] is value
    assert scan.await_args.kwargs["profile"] == "entity_graph"
    request = policy.hindsight.openclaw_request.await_args
    assert request.args[2].endswith(f"/entities/graph?limit={MAX_ENTITY_GRAPH_LIMIT}&min_count=1")
    assert request.kwargs["response_limit"] == GRAPH_UPSTREAM_RESPONSE_BYTES


def test_only_the_graphs_read_more_upstream_bytes_than_they_return() -> None:
    for template in ("graph", "entities/graph"):
        assert facade_route("GET", template).response_limit_bytes == LIST_FACADE_RESPONSE_BYTES
        assert facade_route("GET", template).upstream_limit_bytes == GRAPH_UPSTREAM_RESPONSE_BYTES
    route = facade_route("GET", "memories/list")
    assert route.upstream_limit_bytes == route.response_limit_bytes


@pytest.mark.asyncio
async def test_a_scan_budget_422_names_the_bound(monkeypatch) -> None:
    findings = [SafetyFinding("facade_field_limit", "span_limit")]
    monkeypatch.setattr(
        openclaw_module, "scan_facade_response", AsyncMock(return_value=SafetyResult(findings))
    )

    open_claw_facade_2 = OpenClawFacade(_policy({"nodes": []}))
    route_3 = facade_route("GET", "graph")
    with pytest.raises(HindsightGatewayError) as blocked:
        await open_claw_facade_2.forward(route=route_3, writer_id="openclaw", params={})

    assert blocked.value.status == 422
    assert f"safety scan budget of {MAX_FACADE_SCAN_FIELDS} fields" in blocked.value.message
    assert (blocked.value.limit_check, blocked.value.response_limit) == (
        "scan-fields",
        MAX_FACADE_SCAN_FIELDS,
    )


@pytest.mark.asyncio
async def test_an_upstream_size_422_names_the_bound() -> None:
    policy = _policy()
    policy.hindsight.openclaw_request.side_effect = HindsightGatewayError(
        "response-too-large",
        upstream_status=200,
        limit_check="response-body",
        response_bytes=4_200_000,
        response_limit=GRAPH_UPSTREAM_RESPONSE_BYTES,
    )

    open_claw_facade_3 = OpenClawFacade(policy)
    route_4 = facade_route("GET", "graph")
    with pytest.raises(HindsightGatewayError) as blocked:
        await open_claw_facade_3.forward(route=route_4, writer_id="openclaw", params={})

    assert blocked.value.status == 422
    assert f"limit of {GRAPH_UPSTREAM_RESPONSE_BYTES} bytes" in blocked.value.message
    assert blocked.value.response_bytes == 4_200_000
    fields = sanitize_fields({**hindsight_log_fields(blocked.value), "route_class": "openclaw"})
    assert fields["limit_check"] == "response-body"
    assert fields["response_bytes"] == 4_200_000
    assert fields["response_limit"] == GRAPH_UPSTREAM_RESPONSE_BYTES


def test_the_log_contract_drops_unknown_limit_checks() -> None:
    fields = sanitize_fields({"limit_check": "other", "response_bytes": -1, "response_limit": True})

    assert "limit_check" not in fields
    assert "response_bytes" not in fields
    assert "response_limit" not in fields


async def _gateway_error(response: httpx.Response, limit: int) -> HindsightGatewayError:
    gateway = HindsightGateway("http://hindsight", None)
    await gateway.client.aclose()
    gateway.client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: response)  # noqa: ARG005
    )
    try:
        with pytest.raises(HindsightGatewayError) as raised:
            await gateway.openclaw_request("openclaw_graph", "GET", "/graph", response_limit=limit)
    finally:
        await gateway.close()
    return raised.value


@pytest.mark.asyncio
async def test_the_gateway_records_a_declared_length_over_the_limit() -> None:
    response = httpx.Response(200, headers={"content-length": "2048"}, content=b"{}")

    error = await _gateway_error(response, 1024)

    assert (error.limit_check, error.response_bytes, error.response_limit) == (
        "content-length",
        2048,
        1024,
    )


@pytest.mark.asyncio
async def test_the_gateway_treats_a_very_long_declared_length_as_over_the_limit() -> None:
    response = httpx.Response(200, headers={"content-length": "9" * 5000}, content=b"{}")

    error = await _gateway_error(response, 1024)

    assert error.limit_check == "content-length"
    assert error.response_bytes is not None
    assert error.response_bytes > 1024


@pytest.mark.asyncio
async def test_the_gateway_records_the_bytes_read_over_the_limit() -> None:
    response = httpx.Response(200, content=b'{"value":"' + b"x" * 4096 + b'"}')
    response.headers.pop("content-length")

    error = await _gateway_error(response, 1024)

    assert error.limit_check == "response-body"
    assert error.response_bytes is not None
    assert error.response_bytes > 1024
    assert error.response_limit == 1024


def test_the_log_fields_of_a_422_name_the_bound() -> None:
    error = HindsightGatewayError(
        "response-too-large",
        client_status=422,
        limit_check="scan-fields",
        response_limit=MAX_FACADE_SCAN_FIELDS,
    )

    fields = hindsight_log_fields(error)

    assert fields["limit_check"] == "scan-fields"
    assert fields["response_limit"] == MAX_FACADE_SCAN_FIELDS
    assert fields["response_bytes"] is None
