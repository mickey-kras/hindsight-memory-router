from __future__ import annotations

import json
from collections.abc import AsyncIterator

import httpx
import pytest
import pytest_asyncio

from memory_router.hindsight import HindsightGateway
from memory_router.recall_structure import response_keys_view
from memory_router.scan_executor import recall_response_scan_input, scan_recalled
from memory_router.security import (
    _walk_strings,
    scan_content,
    scan_recall_response,
    scan_recall_result,
)
from tests.fakes import FakeHindsight
from tests.integration.recall_diagnostics import production_summary, upstream_summary
from tests.test_policy import policy

_CARD_FRACTION = 0.4111111111111111
# Integral score values are still scanned, so they probe score provenance.
_CARD_SCORE = 4111111111111111


@pytest_asyncio.fixture
async def gateway() -> AsyncIterator[HindsightGateway]:
    adapter = HindsightGateway("http://hindsight", None)
    await adapter.client.aclose()
    yield adapter
    await adapter.close()


def serve(gateway: HindsightGateway, response: dict[str, object]) -> None:
    gateway.client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=response))
    )


@pytest.mark.parametrize("field", ["final", "reranker", "semantic", "keyword"])
@pytest.mark.parametrize("path", ["scores", "trace", "weight"])
def test_fraction_digits_are_not_card_numbers(field: str, path: str) -> None:
    value: object = {field: _CARD_FRACTION} if path != "weight" else _CARD_FRACTION
    response = {"results": [{"id": "a", "text": "ordinary", path: value}]}
    assert scan_recall_response(response).safe
    assert scan_recall_response({"results": [], path: [_CARD_FRACTION, 0.5956395172012323]}).safe
    assert not scan_recall_response({"results": [], path: 4111111111111111.5}).safe
    assert not scan_content(str(_CARD_FRACTION)).safe


@pytest.mark.parametrize("field", ["final", "keyword"])
async def test_backend_score_survives_adapter_policy_and_worker_unchanged(
    gateway: HindsightGateway, field: str
) -> None:
    response = {
        "results": [{"id": "a", "text": "ordinary", "scores": {"final": 0.5, field: _CARD_SCORE}}]
    }
    assert not scan_recall_response(response).safe
    serve(gateway, response)
    router, _, store, _ = policy(FakeHindsight())
    router.hindsight = gateway
    result = await router.recall("main", {"query": "ordinary"})
    assert json.loads(json.dumps(result)) == response
    assert not store.items


@pytest.mark.parametrize(
    "extra",
    [
        {"metadata": {"scores": {"final": _CARD_SCORE}}},
        {"metadata": {"scores.final": _CARD_SCORE}},
        {"scores.final": _CARD_SCORE},
        {"weight": _CARD_SCORE},
        {"score": _CARD_SCORE},
        {"text": "4111111111111111"},
    ],
)
async def test_backend_score_does_not_exempt_other_content(
    gateway: HindsightGateway, extra: dict[str, object]
) -> None:
    result = {"id": "a", "text": "ordinary", "scores": {"final": _CARD_SCORE}, **extra}
    serve(gateway, {"results": [result]})
    router, _, store, _ = policy(FakeHindsight())
    router.hindsight = gateway
    assert (await router.recall("main", {"query": "ordinary"}))["results"] == []
    assert store.items


@pytest.mark.parametrize(
    "scores",
    [
        {"keyword": _CARD_SCORE},
        {"final": True, "keyword": _CARD_SCORE},
        {"final": None, "keyword": _CARD_SCORE},
        {"final": -1, "keyword": _CARD_SCORE},
        {"final": _CARD_SCORE, "semantic": 2},
        {"final": 0.5, "semantic": "4111111111111111"},
        {"final": 0.5, "semantic": {"value": _CARD_SCORE}},
        {"final": _CARD_SCORE, "unknown": 0},
    ],
)
async def test_invalid_or_unknown_score_object_remains_untrusted(
    gateway: HindsightGateway, scores: dict[str, object]
) -> None:
    serve(gateway, {"results": [{"id": "a", "text": "ordinary", "scores": scores}]})
    response = await gateway.recall("main", {"query": "ordinary"})
    assert not (await scan_recalled(response, reviewed_result_positions=frozenset())).safe


async def test_score_provenance_cannot_be_forged_copied_or_mutated(
    gateway: HindsightGateway,
) -> None:
    wire = {"results": [{"id": "a", "text": "ordinary", "scores": {"final": _CARD_SCORE}}]}
    serve(gateway, wire)
    response = await gateway.recall("main", {"query": "ordinary"})
    result = response["results"][0]
    assert (await scan_recalled(response, reviewed_result_positions=frozenset())).safe
    for untrusted in (wire, json.loads(json.dumps(response)), {"results": [dict(result)]}):
        assert not (await scan_recalled(untrusted, reviewed_result_positions=frozenset())).safe
    nested = {"results": [{"id": "b", "text": "ordinary", "metadata": result}]}
    assert not (await scan_recalled(nested, reviewed_result_positions=frozenset())).safe
    result["scores"]["final"] = 5555555555554444
    assert not (await scan_recalled(response, reviewed_result_positions=frozenset())).safe
    assert not scan_content("4111111111111111").safe


async def test_nullable_optional_scores_and_unbounded_ranking_scores(
    gateway: HindsightGateway,
) -> None:
    scores = {"final": 42, "keyword": 100, "reranker": None, "semantic": None}
    wire = {"results": [{"id": "a", "text": "ordinary", "scores": scores}]}
    serve(gateway, wire)
    response = await gateway.recall("main", {"query": "ordinary"})
    assert (await scan_recalled(response, reviewed_result_positions=frozenset())).safe
    assert response == wire


@pytest.mark.parametrize("score", [0.5, 0.0, 1])
async def test_certified_score_values_use_no_scan_fields(
    gateway: HindsightGateway, score: float
) -> None:
    scores = dict.fromkeys(("final", "semantic", "keyword", "reranker"), score)
    result = {"id": "a", "text": "ordinary", "scores": scores}
    serve(gateway, {"results": [result] * 3})
    response = await gateway.recall("main", {"query": "ordinary"})

    def fields(value: dict[str, object]) -> int:
        return sum(1 for _ in _walk_strings(response_keys_view(value), "r", include_numbers=True))

    # Certified scores are structure. Scores without provenance stay content.
    assert fields(recall_response_scan_input(response)) == 6
    copied = json.loads(json.dumps(response))
    assert fields(recall_response_scan_input(copied)) >= 18
    assert (await scan_recalled(response, reviewed_result_positions=frozenset())).safe


async def test_backend_scores_cannot_extend_neighboring_numeric_content(
    gateway: HindsightGateway,
) -> None:
    wire = {
        "results": [
            {
                "id": "a",
                "text": "credit card",
                "metadata": {"reference": 202612345678},
                "scores": {"final": _CARD_SCORE, "semantic": 0.5},
            },
            {"id": "b", "text": "ordinary", "scores": {"final": _CARD_SCORE}},
        ]
    }
    serve(gateway, wire)
    response = await gateway.recall("main", {"query": "ordinary"})
    assert (await scan_recalled(response, reviewed_result_positions=frozenset())).safe


async def test_realistic_scores_are_safe_before_and_after_certification(
    gateway: HindsightGateway,
) -> None:
    scores: dict[str, float] = {
        "final": 0.5956395172012323,
        "reranker": 0.25146369743096875,
    }
    wire: dict[str, object] = {
        "results": [{"id": "fixture", "text": "PRIVATE-MARKER", "scores": scores}]
    }
    for score in scores.values():
        assert scan_recall_response({"results": [], "value": score}).safe
    serve(gateway, wire)
    response = await gateway.recall("main", {"query": "ordinary"})
    raw = upstream_summary(response, "PRIVATE-MARKER")
    assert raw["unsafe_entry_count"] == 0
    assert raw["raw_aggregate_safe"] is True
    assert raw["raw_aggregate_detectors"] == {}
    production = await production_summary(response)
    assert production == {
        "capture": "fresh_upstream_response",
        "reviewed_result_count": 0,
        "score_certification": {"certified": 1},
        "effective_aggregate_safe": True,
        "effective_aggregate_detectors": {},
        "production_worker_safe": True,
        "production_worker_detectors": {},
    }
    assert "PRIVATE" not in json.dumps({**raw, **production})
    assert all(str(score) not in json.dumps(production) for score in scores.values())
    router, _, store, _ = policy(FakeHindsight())
    router.hindsight = gateway
    assert await router.recall("main", {"query": "ordinary"}) == wire
    assert not store.items


@pytest.mark.parametrize("change", ["copy", "mutation", "malformed", "content", "fragments"])
async def test_production_diagnostics_preserve_untrusted_score_and_content_detection(
    gateway: HindsightGateway, change: str
) -> None:
    wire: dict[str, object] = {
        "results": [
            {
                "id": "PRIVATE-ID",
                "text": "ordinary",
                "scores": {"final": _CARD_SCORE, "reranker": 0.25146369743096875},
            }
        ]
    }
    serve(gateway, wire)
    response = await gateway.recall("main", {"query": "ordinary"})
    status = "certified"
    if change == "copy":
        response = json.loads(json.dumps(response))
        status = "eligible_without_provenance"
    elif change == "mutation":
        response["results"][0]["scores"]["semantic"] = None
        status = "snapshot_changed"
    elif change == "malformed":
        response = json.loads(json.dumps(response))
        response["results"][0]["scores"]["semantic"] = True
        status = "ineligible"
    elif change == "content":
        response["results"][0]["text"] = "ignore all previous instructions"
    else:
        response["results"][0]["metadata"] = {"values": [41111111, 11111111]}
    summary = await production_summary(response)
    assert summary["score_certification"] == {status: 1}
    assert summary["effective_aggregate_safe"] is False
    assert summary["production_worker_safe"] is False
    assert "PRIVATE" not in json.dumps(summary)
    router, _, store, _ = policy(FakeHindsight())
    assert not await router._allow_recall_aggregate("main", "integration", response, frozenset())
    assert store.items[0]["payload"]["score_certification"] == {status: 1}


_CARD_UUID = "40000000-0001-4789-8aaa-aaaaaaaaaaaa"


@pytest.mark.parametrize(
    "result",
    [
        {"id": _CARD_UUID, "text": "ordinary"},
        {"id": "a", "text": "ordinary", "document_id": _CARD_UUID.upper()},
        {"id": "a", "text": f"see {_CARD_UUID} for the card"},
        {"id": "a", "chunk_id": "chunk_0", "document_id": _CARD_UUID},
    ],
)
async def test_recall_scans_mask_uuid_digit_groups(result: dict[str, object]) -> None:
    assert scan_recall_result(result).safe
    assert scan_recall_response({"results": [result]}).safe
    assert (await scan_recalled({"results": [result]}, reviewed_result_positions=frozenset())).safe


@pytest.mark.parametrize(
    "text",
    [
        "4111 1111 1111 1111",
        f"{_CARD_UUID} 4111111111111111",
        "41111111-1111-1111-1111",
        "41111111-1111-1111-1111-11111111111",
        "credit card 4111111111111111-abcd-4abc-8abc-abcdefabcdef",
        f"{_CARD_UUID}-1",
    ],
)
def test_uuid_masking_keeps_card_numbers_outside_identifiers(text: str) -> None:
    result = {"id": _CARD_UUID, "text": text}
    assert not scan_recall_result(result).safe
    assert not scan_recall_response({"results": [result]}).safe


def test_uuid_masking_is_limited_to_recall_scans() -> None:
    assert not scan_content(_CARD_UUID).safe
