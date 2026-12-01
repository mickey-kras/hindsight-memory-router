from __future__ import annotations

from itertools import combinations, pairwise
from random import Random
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import pytest

from memory_router import security
from memory_router.facade_routes import FacadeResponseProfile, facade_route
from memory_router.openclaw import OpenClawFacade

_TEXT = (
    "The project uses TypeScript for the client and Python for the API.",
    "The API tests run in GitHub Actions before merge.",
    "Use the shared query client in the control plane.",
    "The migration updates the index for the search table.",
    "An empty result should return an empty array.",
    "The integration test uses the default profile.",
    "The deployment docs describe the staging configuration.",
    "Use the package script to regenerate the schema.",
    "The release branch is ready for the next review.",
)
_DATE = "2026-11-18T17:43:10.368478+00:00"
_BANK = "project-main"


@pytest.fixture
def provider_responses(has_event_date: bool, has_context: bool) -> dict[str, dict[str, object]]:
    """Nine facts and four documents in the Hindsight 1.3.0 wire shapes."""
    generator = Random(859)  # noqa: S311 - reproducible fixture UUIDs
    ids = [str(UUID(int=generator.getrandbits(128), version=4)) for _ in range(22)]
    graph_rows = [
        {
            "id": ids[index],
            "text": text,
            "context": "Project handoff" if has_context else "N/A",
            "occurred_start": _DATE if has_event_date else None,
            "occurred_end": _DATE if has_event_date else None,
            "mentioned_at": _DATE,
            "date": "2026-11-18 17:43" if has_event_date else "N/A",
            "entities": "Project",
            "document_id": ids[9 + index % 4],
            "chunk_id": f"{_BANK}_{ids[9 + index % 4]}_0",
            "fact_type": "world",
            "tags": ["engineering"],
            "created_at": _DATE,
            "proof_count": 1,
        }
        for index, text in enumerate(_TEXT)
    ]
    nodes = [
        {
            "data": {
                "id": ids[index],
                "label": f"{text[:30]}...",
                "text": text,
                "date": _DATE if has_event_date else "",
                "context": "Project handoff" if has_context else "",
                "entities": "Project",
                "color": "#90caf9",
            }
        }
        for index, text in enumerate(_TEXT)
    ]
    edges = [
        {
            "data": {
                "id": f"{source}-{target}-{kind}",
                "source": source,
                "target": target,
                "linkType": kind,
                "weight": weight,
                "entityName": entity,
                "color": color,
                "lineStyle": "solid",
            }
        }
        for links, kind, weight, entity, color in (
            (pairwise(ids[:9]), "semantic", 0.75, "", "#ff69b4"),
            (pairwise(ids[:9]), "caused_by", 1.0, "", "#999999"),
            ([(ids[0], ids[2])], "causes", 1.0, "", "#999999"),
            ([(ids[1], ids[3])], "enables", 1.0, "", "#999999"),
            ([(ids[2], ids[4])], "prevents", 1.0, "", "#999999"),
            (combinations(ids[:9], 2), "entity", 1.0, "Project", "#ffd700"),
        )
        for source, target in links
    ]
    items = [
        {
            **{key: value for key, value in row.items() if key != "created_at"},
            "date": _DATE,
            "metadata": {"source": "agent"},
            "consolidated_at": _DATE,
            "consolidation_failed_at": None,
            "state": "valid",
            "invalidation_reason": None,
            "invalidated_at": None,
            "edited_at": None,
            "updated_at": None,
            "source_memory_ids": [],
        }
        for row in graph_rows
    ]
    operations = [
        {
            "id": ids[13 + index],
            "task_type": operation_type,
            "operation_id": ids[13 + index],
            "operation_type": operation_type,
            "items_count": 1 if operation_type == "retain" else 0,
            "document_id": ids[9 + index % 4] if operation_type == "retain" else None,
            "filename": None,
            "mental_model_id": None,
            "details": None,
            "created_at": _DATE,
            "updated_at": _DATE,
            "status": "completed",
            "error_message": None,
            "retry_count": 0,
            "next_retry_at": None,
            "progress": None,
        }
        for index, operation_type in enumerate(["retain"] * 8 + ["webhook_delivery"])
    ]
    return {
        "graph": {
            "nodes": nodes,
            "edges": edges,
            "table_rows": graph_rows,
            "total_units": 9,
            "limit": 20,
        },
        "memories/list": {"items": items, "total": 9, "limit": 100, "offset": 0},
        "operations": {
            "bank_id": _BANK,
            "total": 9,
            "limit": 20,
            "offset": 0,
            "operations": operations,
        },
    }


@pytest.mark.parametrize(
    ("template", "has_event_date", "has_context"),
    [
        ("graph", True, True),
        ("graph", False, True),
        ("graph", True, False),
        ("graph", False, False),
        ("memories/list", True, True),
        ("operations", True, True),
    ],
)
async def test_facade_releases_small_clean_bank(
    template: str, provider_responses: dict[str, dict[str, object]]
) -> None:
    response = provider_responses[template]
    policy = SimpleNamespace(
        registry=SimpleNamespace(writers={"openclaw": SimpleNamespace(write_bank=_BANK)}),
        hindsight=SimpleNamespace(openclaw_request=AsyncMock(return_value=response)),
        limits=SimpleNamespace(consume_recall=AsyncMock()),
        quarantine_security_event=AsyncMock(),
        blocked_content_allowed=AsyncMock(return_value=False),
        capture_blocked_content=AsyncMock(),
    )
    assert security.scan_retain_body({"items": [{"content": text} for text in _TEXT]}).safe
    assert (
        await OpenClawFacade(policy).forward(
            route=facade_route("GET", template), writer_id="openclaw", params={}
        )
        == response
    )
    policy.quarantine_security_event.assert_not_awaited()


@pytest.mark.parametrize(
    ("profile", "response"),
    [
        ("graph", {"edges": [{"data": {"entityName": "Project\u200b"}}]}),
        ("graph", {"edges": [{"data": {"source": "Project\u200b"}}]}),
        ("graph", {"table_rows": [{"date": "N/A\u200b"}]}),
        ("graph", {"table_rows": [{"context": "N/A\u200b"}]}),
        ("memory_list", {"items": [{"metadata": {"stage\u200b": "build"}}]}),
        ("memory_list", {"items": [{"date": _DATE + "\u200b"}]}),
        ("memory_list", {"items": {"metadata": {"id": "Project\u200b"}}}),
        ("operations", {"operations": [{"progress": {"detail": {"stage\u200b": 1}}}]}),
        ("operations", {"operations": [{"error_message": "Build stopped\u200b"}]}),
    ],
)
def test_facade_profiles_keep_scanning_content(
    profile: FacadeResponseProfile, response: dict[str, object]
) -> None:
    result = security.scan_facade_result(response, profile=profile)
    assert any(finding.reason == "invisible_unicode" for finding in result.findings)


def test_facade_generated_operation_id_keeps_direct_sensitive_data_detection() -> None:
    # Same synthetic, card-like UUID used by the generated page ID regression.
    response = {"operations": [{"operation_id": "40000000-0001-4789-8aaa-aaaaaaaaaaaa"}]}

    assert not security.scan_facade_result(response, profile="operations").safe


@pytest.mark.parametrize("kind", ["caused_by", "causes", "enables", "prevents"])
def test_facade_reassembles_only_content_from_causal_edges(
    kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = "1f349eb7-383c-4ff6-9043-4b0b928c9142"
    target = "4e267d8c-9f30-4eb5-87f4-151044b29b46"
    response = {
        "edges": [
            {
                "data": {
                    "id": f"{source}-{target}-{kind}",
                    "linkType": kind,
                    "source": source,
                    "target": target,
                    "entityName": "Project",
                }
            }
        ]
    }
    reassemble = Mock(wraps=security._scan_split_base64)
    monkeypatch.setattr(security, "_scan_split_base64", reassemble)

    assert security.scan_facade_result(response, profile="graph").safe
    reassemble.assert_called_once()
    assert [value for _, value, _ in reassemble.call_args.args[1]] == ["Project"]


@pytest.mark.parametrize("kind", ["caused_by", "causes", "enables", "prevents"])
def test_facade_causal_edge_id_keeps_direct_sensitive_data_detection(kind: str) -> None:
    # The endpoint fields are scanned separately; this checks the composite ID itself.
    source = "40000000-0001-4789-8aaa-aaaaaaaaaaaa"
    target = "1f349eb7-383c-4ff6-9043-4b0b928c9142"
    response = {"edges": [{"data": {"id": f"{source}-{target}-{kind}", "linkType": kind}}]}

    assert not security.scan_facade_result(response, profile="graph").safe


def test_facade_fixed_structure_still_counts_toward_field_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(security, "MAX_FACADE_SCAN_FIELDS", security.FACADE_SCAN_BATCH_FIELDS)
    response = {"edges": [{"data": {"lineStyle": "solid"}} for _ in range(16)]}

    result = security.scan_facade_result(response, profile="graph")

    assert [finding.matched for finding in result.findings] == ["facade_field_limit"]
