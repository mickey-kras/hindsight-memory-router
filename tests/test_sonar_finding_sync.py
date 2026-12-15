from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import urllib.error
from pathlib import Path
from types import ModuleType

import pytest


@pytest.fixture(scope="module")
def sync_module() -> ModuleType:
    path = Path(__file__).parents[1] / ".github/scripts/sync-sonar-findings.py"
    spec = importlib.util.spec_from_file_location("sync_sonar_findings", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def github_context(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.com")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_RUN_ID", "42")
    monkeypatch.setenv("SONAR_HOST_URL", "https://sonar.example")
    monkeypatch.setenv("SONAR_ADVERTISED_HOST_URL", "https://advertised.example")


def test_two_hotspots_create_two_stable_findings(sync_module: ModuleType) -> None:
    gate = {
        "projectStatus": {
            "conditions": [
                {
                    "status": "ERROR",
                    "metricKey": "new_security_hotspots_reviewed",
                    "actualValue": "0.0",
                    "comparator": "LT",
                    "errorThreshold": "100",
                }
            ]
        }
    }
    hotspots = [
        {
            "key": "hotspot-1",
            "component": "router:memory_router/app.py",
            "line": 10,
            "message": "Review this use of subprocess",
        },
        {
            "key": "hotspot-2",
            "component": "router:memory_router/security.py",
            "line": 20,
            "message": "Review this regular expression",
        },
    ]

    findings = sync_module.tracked_findings(gate, [], hotspots, "router")

    assert [finding.key for finding in findings] == ["hotspot-hotspot-1", "hotspot-hotspot-2"]
    assert all("Detected at commit: `abc123`" in finding.body for finding in findings)


def test_individual_issue_and_aggregate_metric_are_both_tracked(sync_module: ModuleType) -> None:
    gate = {
        "projectStatus": {
            "conditions": [
                {
                    "status": "ERROR",
                    "metricKey": "new_coverage",
                    "actualValue": "79.0",
                    "comparator": "LT",
                    "errorThreshold": "80",
                }
            ]
        }
    }
    issues = [
        {
            "key": "issue-1",
            "component": "router:memory_router/app.py",
            "line": 30,
            "message": "Refactor this function",
            "type": "CODE_SMELL",
            "severity": "MAJOR",
            "rule": "python:S3776",
        }
    ]

    findings = sync_module.tracked_findings(gate, issues, [], "router")

    assert [finding.key for finding in findings] == ["issue-issue-1", "condition-new_coverage"]
    assert "Rule: `python:S3776`" in findings[0].body
    assert "Actual: `79.0`" in findings[1].body


def test_failed_condition_is_fallback_when_no_findings_are_returned(
    sync_module: ModuleType,
) -> None:
    gate = {
        "projectStatus": {
            "conditions": [
                {
                    "status": "ERROR",
                    "metricKey": "new_reliability_rating",
                    "actualValue": "3",
                    "comparator": "GT",
                    "errorThreshold": "1",
                }
            ]
        }
    }

    findings = sync_module.tracked_findings(gate, [], [], "router")

    assert len(findings) == 1
    assert findings[0].key == "condition-new_reliability_rating"


def test_all_failed_conditions_are_fallback_when_no_findings_are_returned(
    sync_module: ModuleType,
) -> None:
    gate = {
        "projectStatus": {
            "conditions": [
                {"status": "ERROR", "metricKey": "new_reliability_rating"},
                {"status": "ERROR", "metricKey": "new_security_rating"},
            ]
        }
    }

    findings = sync_module.tracked_findings(gate, [], [], "router")

    assert [finding.key for finding in findings] == [
        "condition-new_reliability_rating",
        "condition-new_security_rating",
    ]


def test_optional_paged_falls_back_only_for_forbidden(sync_module: ModuleType) -> None:
    class Client:
        @staticmethod
        def paged(*_: object, **__: object) -> list[dict[str, object]]:
            raise urllib.error.HTTPError("https://sonar.example", 403, "", {}, None)

    result = sync_module.optional_paged(Client(), "/api/issues/search", "issues")
    assert result.values == []
    assert result.forbidden is True


def test_optional_paged_preserves_other_http_errors(sync_module: ModuleType) -> None:
    class Client:
        @staticmethod
        def paged(*_: object, **__: object) -> list[dict[str, object]]:
            raise urllib.error.HTTPError("https://sonar.example", 500, "", {}, None)

    client_2 = Client()
    with pytest.raises(urllib.error.HTTPError):
        sync_module.optional_paged(client_2, "/api/issues/search", "issues")


def test_optional_paged_preserves_pages_before_forbidden(
    sync_module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = sync_module.SonarClient("https://sonar.example", "token")
    calls = 0

    def get(*_: object, **__: object) -> dict[str, object]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return {"issues": [{"key": "issue-1"}], "paging": {"total": 501}}
        raise urllib.error.HTTPError("https://sonar.example", 403, "Forbidden", {}, None)

    monkeypatch.setattr(client, "get", get)

    result = sync_module.optional_paged(client, "/api/issues/search", "issues")

    assert result.values == [{"key": "issue-1"}]
    assert result.forbidden is True


def test_optional_paged_preserves_non_forbidden_partial_page_error(
    sync_module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = sync_module.SonarClient("https://sonar.example", "token")
    calls = 0

    def get(*_: object, **__: object) -> dict[str, object]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return {"issues": [{"key": "issue-1"}], "paging": {"total": 501}}
        raise urllib.error.HTTPError("https://sonar.example", 500, "Failure", {}, None)

    monkeypatch.setattr(client, "get", get)

    with pytest.raises(urllib.error.HTTPError) as failed:
        sync_module.optional_paged(client, "/api/issues/search", "issues")

    assert failed.value.code == 500


@pytest.mark.parametrize(
    ("issues_forbidden", "hotspots_forbidden", "expected"),
    [
        (False, True, ["issue-issue-1", "condition-new_security_hotspots_reviewed"]),
        (True, False, ["hotspot-hotspot-1", "condition-new_reliability_rating"]),
        (
            True,
            True,
            ["condition-new_security_hotspots_reviewed", "condition-new_reliability_rating"],
        ),
    ],
)
def test_partial_api_denial_preserves_failed_category(
    sync_module: ModuleType,
    issues_forbidden: bool,
    hotspots_forbidden: bool,
    expected: list[str],
) -> None:
    gate = {
        "projectStatus": {
            "conditions": [
                {"status": "ERROR", "metricKey": "new_security_hotspots_reviewed"},
                {"status": "ERROR", "metricKey": "new_reliability_rating"},
            ]
        }
    }
    issues = (
        [
            {
                "key": "issue-1",
                "component": "router:memory_router/app.py",
                "message": "Fix reliability issue",
            }
        ]
        if not issues_forbidden
        else []
    )
    hotspots = (
        [
            {
                "key": "hotspot-1",
                "component": "router:memory_router/app.py",
                "message": "Review security hotspot",
            }
        ]
        if not hotspots_forbidden
        else []
    )

    findings = sync_module.tracked_findings(
        gate,
        issues,
        hotspots,
        "router",
        issues_forbidden=issues_forbidden,
        hotspots_forbidden=hotspots_forbidden,
    )

    assert [finding.key for finding in findings] == expected


def test_partial_values_and_forbidden_category_are_both_tracked(
    sync_module: ModuleType,
) -> None:
    gate = {
        "projectStatus": {
            "conditions": [{"status": "ERROR", "metricKey": "new_reliability_rating"}]
        }
    }
    issues = [
        {
            "key": "issue-1",
            "component": "router:memory_router/app.py",
            "message": "Fix reliability issue",
        }
    ]

    findings = sync_module.tracked_findings(gate, issues, [], "router", issues_forbidden=True)

    assert [finding.key for finding in findings] == [
        "issue-issue-1",
        "condition-new_reliability_rating",
    ]


def test_existing_closed_finding_is_reopened_not_duplicated(sync_module: ModuleType) -> None:
    calls: list[tuple[str, ...]] = []

    def run(args: tuple[str, ...], **_: object) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[:3] == ("gh", "issue", "list"):
            stdout = json.dumps(
                [
                    {
                        "number": 180,
                        "state": "CLOSED",
                        "body": "<!-- sonar-finding:hotspot-stable-key -->",
                    }
                ]
            )
        else:
            stdout = ""
        return subprocess.CompletedProcess(args, 0, stdout=stdout, stderr="")

    tracker = sync_module.GitHubTracker("owner", run=run)
    reference = tracker.upsert(
        sync_module.TrackedFinding("hotspot-stable-key", "title", "updated body")
    )

    assert reference == "#180"
    assert any(call[:4] == ("gh", "issue", "reopen", "180") for call in calls)
    assert any(call[:4] == ("gh", "issue", "edit", "180") for call in calls)
    assert not any(call[:3] == ("gh", "issue", "create") for call in calls)


@pytest.mark.parametrize("configured_server", ["https://sonar.example/private", None])
def test_public_finding_bodies_preserve_diagnostics_without_server_links(
    sync_module: ModuleType, monkeypatch: pytest.MonkeyPatch, configured_server: str | None
) -> None:
    if configured_server is None:
        monkeypatch.delenv("SONAR_HOST_URL", raising=False)
    else:
        monkeypatch.setenv("SONAR_HOST_URL", configured_server)
    findings = [
        sync_module.issue_finding(
            {
                "key": "issue-1",
                "component": "project:src/app.py",
                "line": 7,
                "message": "Refactor this function",
                "rule": "python:S3776",
            },
            "project",
        ),
        sync_module.hotspot_finding(
            {
                "key": "hotspot-1",
                "component": "project:src/app.py",
                "line": 8,
                "message": "Review this expression",
                "securityCategory": "dos",
                "vulnerabilityProbability": "HIGH",
            },
            "project",
        ),
        sync_module.condition_finding(
            {
                "metricKey": "new_coverage",
                "actualValue": "79",
                "comparator": "LT",
                "errorThreshold": "80",
            },
            "project",
        ),
    ]
    for finding in findings:
        assert "sonar.example" not in finding.body
        assert "- SonarQube:" not in finding.body
        assert "Detected at commit: `abc123`" in finding.body
        assert "Workflow: https://github.com/owner/repo/actions/runs/42" in finding.body
    assert "Finding ID: `issue-1`" in findings[0].body
    assert "Rule: `python:S3776`" in findings[0].body
    assert "Location: `src/app.py:7`" in findings[0].body
    assert "Refactor this function" in findings[0].body
    assert "Finding ID: `hotspot-1`" in findings[1].body
    assert "Location: `src/app.py:8`" in findings[1].body
    assert "Review this expression" in findings[1].body
    assert "Category: `dos`" in findings[1].body
    assert "Probability: `HIGH`" in findings[1].body
    assert "Metric: `new_coverage`" in findings[2].body
    assert "Actual: `79`" in findings[2].body
    assert "actual `LT` threshold `80`" in findings[2].body


def test_a_flood_of_findings_becomes_one_issue_for_each_failed_condition(
    sync_module: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    gate = {
        "projectStatus": {
            "conditions": [
                {
                    "status": "ERROR",
                    "metricKey": "new_violations",
                    "actualValue": "26",
                    "comparator": "GT",
                    "errorThreshold": "0",
                },
                {"status": "OK", "metricKey": "new_coverage"},
            ]
        }
    }
    issues = [
        {
            "key": f"issue-{number}",
            "component": "router:tests/test_app.py",
            "line": number,
            "message": "Split this assertion",
            "rule": "python:S9073" if number else "python:S3776",
        }
        for number in range(sync_module.MAX_ITEM_FINDINGS + 1)
    ]

    findings = sync_module.tracked_findings(gate, issues, [], "router")

    assert [finding.key for finding in findings] == ["condition-new_violations"]
    assert "By rule: python:S9073: 25, python:S3776: 1" in capsys.readouterr().err
    at_limit = sync_module.tracked_findings(gate, issues[1:], [], "router")
    assert len(at_limit) == sync_module.MAX_ITEM_FINDINGS


def test_the_hotspot_query_uses_the_parameter_names_of_the_present_server() -> None:
    source = Path(".github/scripts/sync-sonar-findings.py").read_text()
    assert "project=project_key" in source
    assert "inNewCodePeriod=True" in source
    assert "sinceLeakPeriod" not in source.replace("`sinceLeakPeriod`", "")
