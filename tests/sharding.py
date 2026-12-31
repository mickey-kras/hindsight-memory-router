"""Split the test suite over CI jobs and record what each job ran.

CI loads this plugin with `-p tests.sharding`. Each shard writes a report with
all collected tests and its own finished tests. `.github/scripts/test-shards.py`
compares the reports, so a test that no shard ran fails the coverage job.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

# Seconds in CI for the slowest tests. A stale entry only makes the shards less
# even: every test still belongs to exactly one shard.
SLOW_TESTS = {
    "tests/test_security_direct_memo.py::test_direct_scan_memo_keeps_findings_equal[recall]": 104,
    "tests/test_recall_structure.py::test_split_instruction_survives_recall_scan_batch_boundaries": 59,
    "tests/test_security_provenance.py::test_large_source_fields_do_not_allocate_full_origin_masks_for_edge_windows": 36,
    "tests/test_security.py::test_a_split_payload_among_short_names_fails_closed": 29,
    "tests/test_scan_segments.py::test_a_segmented_scan_finds_what_one_scan_finds": 27,
    "tests/test_recall_review_batches_smoke.py::test_probe_waits_for_delayed_spawn_then_runs_real_duplicate_checks[14]": 16,
    "tests/test_scan_segments.py::test_a_busy_scanner_scans_a_large_response_in_one_part": 16,
    "tests/test_recall_diagnostics.py::test_diagnostic_file_invocation_waits_for_delayed_spawn[14]": 15,
    "tests/test_recall_structure.py::test_realistic_recall_sizes_are_released[50]": 14,
    "tests/test_security_direct_memo.py::test_direct_scan_memo_keeps_findings_equal[facade]": 13,
    "tests/test_security_direct_memo.py::test_direct_scan_memo_keeps_findings_equal[retain]": 12,
    "tests/test_principals.py::test_bank_list_scans_authorized_metadata_through_asgi_gateway[metadata4-503-facade_scan_unavailable]": 12,
    "tests/test_scan_segments.py::test_segment_scans_run_together": 11,
    "tests/test_recall_review_batches_smoke.py::test_probe_waits_for_delayed_spawn_then_runs_real_duplicate_checks[8]": 11,
    "tests/test_scan_segments.py::test_the_wait_of_a_large_response_for_its_first_slot_is_counted": 10,
    "tests/test_scan_segments.py::test_a_large_response_is_scanned_in_segments_and_leaves_one_worker_free": 10,
    "tests/test_recall_structure.py::test_batch_carry_of_many_short_values_stays_within_the_field_budget[160]": 9,
    "tests/test_query_window_screen.py::test_window_screen_preserves_findings_on_random_queries": 9,
    "tests/test_recall_diagnostics.py::test_diagnostic_file_invocation_waits_for_delayed_spawn[8]": 9,
    "tests/test_request_scanning.py::test_request_capacity_follows_concurrency_across_cancellation_and_restart[4]": 9,
    "tests/test_facade_extended_routes.py::test_a_summary_over_the_split_base64_budget_is_a_limit_not_a_hold": 8,
}
OTHER_TEST_SECONDS = 0.13


def assign(nodeids: list[str], shards: int) -> dict[str, int]:
    """Give each test one shard: slow tests by weight, the others by a stable order."""
    load = [0.0] * shards
    result: dict[str, int] = {}

    def order(nodeid: str) -> tuple[float, str]:
        digest = hashlib.sha256(nodeid.encode("utf-8", "surrogatepass")).hexdigest()
        return -SLOW_TESTS.get(nodeid, OTHER_TEST_SECONDS), digest

    for nodeid in sorted(nodeids, key=order):
        shard = load.index(min(load))
        load[shard] += SLOW_TESTS.get(nodeid, OTHER_TEST_SECONDS)
        result[nodeid] = shard + 1
    return result


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--shard", default="1/1", help="Run one part of the suite, for example 2/4.")
    parser.addoption("--shard-report", default=None, help="Write the shard report to this file.")


def pytest_configure(config: pytest.Config) -> None:
    config.pluginmanager.register(Shard(config), "test-shard")


class Shard:
    def __init__(self, config: pytest.Config) -> None:
        match = re.fullmatch(r"([1-9]\d?)/([1-9]\d?)", config.getoption("--shard"))
        if not match or int(match[1]) > int(match[2]):
            raise pytest.UsageError("--shard must be INDEX/TOTAL, for example 2/4")
        self.index, self.total = int(match[1]), int(match[2])
        self.config = config
        self.collected: list[list[str]] = []
        self.finished: list[str] = []

    @pytest.hookimpl(trylast=True)
    def pytest_collection_modifyitems(self, items: list[pytest.Item]) -> None:
        nodeids = [item.nodeid for item in items]
        self.collected.append(sorted(nodeids))
        shards = assign(nodeids, self.total)
        other = [item for item in items if shards[item.nodeid] != self.index]
        items[:] = [item for item in items if shards[item.nodeid] == self.index]
        self.config.hook.pytest_deselected(items=other)

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when == "teardown":
            self.finished.append(report.nodeid)

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node: Any) -> None:
        # A crashed worker has no output; pytest already fails that run.
        self.collected.extend(getattr(node, "workeroutput", {}).get("shard_collected", []))

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self) -> None:
        if hasattr(self.config, "workeroutput"):
            self.config.workeroutput["shard_collected"] = self.collected
            return
        target = self.config.getoption("--shard-report")
        if target is None:
            return
        if not self.collected or any(names != self.collected[0] for names in self.collected):
            raise pytest.UsageError("pytest workers collected different tests")
        report = {
            "shard": self.index,
            "shards": self.total,
            "collected": self.collected[0],
            "finished": sorted(self.finished),
        }
        Path(target).write_text(json.dumps(report))
