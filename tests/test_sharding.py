from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.sharding import SLOW_TESTS, assign

pytest_plugins = ["pytester"]


@pytest.fixture(autouse=True)
def importable_plugin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).parents[1]))


@pytest.mark.parametrize("shards", [1, 3, 4])
def test_each_test_belongs_to_one_shard_in_any_collection_order(shards: int) -> None:
    nodeids = [f"tests/test_x.py::test_{number}" for number in range(500)] + list(SLOW_TESTS)
    result = assign(nodeids, shards)
    assert set(result) == set(nodeids)
    assert set(result.values()) == set(range(1, shards + 1))
    assert assign(nodeids[::-1], shards) == result


@pytest.mark.parametrize("workers", [[], ["-n", "2"]])
def test_the_shards_report_the_complete_suite(
    pytester: pytest.Pytester, workers: list[str]
) -> None:
    pytester.makepyfile(
        """
        import pytest

        @pytest.mark.parametrize("value", range(9))
        def test_value(value):
            if value == 3:
                pytest.skip("still reported")
        """
    )
    finished: list[str] = []
    for index in range(1, 4):
        target = pytester.path / f"shard-{index}.json"
        result = pytester.runpytest_subprocess(
            "-p", "tests.sharding", *workers, "--shard", f"{index}/3", "--shard-report", str(target)
        )
        assert result.ret == 0
        report = json.loads(target.read_text())
        assert (report["shard"], report["shards"]) == (index, 3)
        assert len(report["collected"]) == 9
        assert 0 < len(report["finished"]) < 9
        finished += report["finished"]
    assert sorted(finished) == report["collected"]


@pytest.mark.parametrize("value", ["0/4", "5/4", "1", "1/0", "a/b"])
def test_an_invalid_shard_stops_the_run(pytester: pytest.Pytester, value: str) -> None:
    result = pytester.runpytest_subprocess("-p", "tests.sharding", "--shard", value)
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    result.stderr.fnmatch_lines("*--shard must be INDEX/TOTAL*")
