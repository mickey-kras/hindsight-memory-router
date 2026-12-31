import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("test-shards.py").resolve()
SHA = "a" * 40
TESTS = ["tests/a.py::one", "tests/a.py::two", "tests/b.py::three"]


class TestShardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.shard(1, TESTS[:2])
        self.shard(2, TESTS[2:])

    def shard(self, index, finished, attempt=1, **changes):
        path = self.root / f"python-tests-{SHA}-{index}-{attempt}"
        path.mkdir(exist_ok=True)
        report = {"shard": index, "shards": 2, "collected": TESTS, "finished": finished, **changes}
        (path / "shard.json").write_text(json.dumps(report))
        (path / "shard.coverage").write_bytes(b"data")
        return path

    def run_script(self):
        return subprocess.run(  # noqa: S603 - fixed script and local fixture.
            [sys.executable, str(SCRIPT), str(self.root)], capture_output=True, text=True
        )

    def assert_fails(self, message):
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("TestShardError: ", result.stderr)
        self.assertIn(message, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_complete_shards_list_their_coverage_data(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            [str(self.root / f"python-tests-{SHA}-{n}-1" / "shard.coverage") for n in (1, 2)],
        )

    def test_a_rerun_replaces_only_its_own_shard(self):
        rerun = self.shard(2, TESTS[2:], attempt=10)
        self.shard(2, [], attempt=9)
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[1], str(rerun / "shard.coverage"))

    def test_a_test_that_no_shard_ran_fails(self):
        self.shard(1, TESTS[:1])
        self.assert_fails("1 tests did not run")

    def test_a_test_that_two_shards_ran_fails(self):
        self.shard(2, TESTS[1:])
        self.assert_fails("more than one shard")

    def test_a_missing_shard_fails(self):
        for shards in (2, 3):
            with self.subTest(shards=shards):
                self.shard(1, TESTS[:2], shards=shards)
                path = self.root / f"python-tests-{SHA}-2-1"
                if path.exists():
                    for item in path.iterdir():
                        item.unlink()
                    path.rmdir()
                self.assert_fails("a shard is missing")

    def test_inconsistent_reports_fail(self):
        for changes, message in [
            ({"shard": 1}, "another shard"),
            ({"shards": 3}, "disagree"),
            ({"collected": TESTS[2:]}, "collected different tests"),
        ]:
            with self.subTest(changes=changes):
                self.shard(2, TESTS[2:], **changes)
                self.assert_fails(message)

    def test_missing_files_and_unknown_artifacts_fail(self):
        (self.root / f"python-tests-{SHA}-2-1" / "shard.coverage").unlink()
        self.assert_fails("no coverage data")
        (self.root / f"python-tests-{SHA}-2-1" / "shard.json").unlink()
        self.assert_fails("shard.json")
        (self.root / "other").mkdir()
        self.assert_fails("unexpected shard artifact")

    def test_an_empty_download_or_suite_fails(self):
        self.shard(1, [], collected=[])
        self.shard(2, [], collected=[])
        self.assert_fails("no collected tests")
        with tempfile.TemporaryDirectory() as empty:
            self.root = Path(empty)
            self.assert_fails("no shard artifacts")


if __name__ == "__main__":
    unittest.main()
