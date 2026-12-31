"""Prove that the CI test shards ran the complete suite, and list their coverage files."""

import argparse
import json
import re
import sys
from pathlib import Path


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def latest(directory: Path) -> dict[int, Path]:
    """Return one artifact directory per shard; a rerun replaces an earlier attempt."""
    found: dict[int, tuple[int, Path]] = {}
    for path in directory.iterdir():
        match = re.fullmatch(r"python-tests-[0-9a-f]{40}-([1-9]\d*)-([1-9]\d*)", path.name)
        if not match:
            raise ValueError(f"unexpected shard artifact: {path.name}")
        shard, attempt = int(match[1]), int(match[2])
        if shard not in found or attempt > found[shard][0]:
            found[shard] = (attempt, path)
    return {shard: path for shard, (_, path) in sorted(found.items())}


def verify(directory: Path) -> list[Path]:
    artifacts = latest(directory)
    require(bool(artifacts), "no shard artifacts")
    reports = {
        shard: json.loads((path / "shard.json").read_text()) for shard, path in artifacts.items()
    }
    first = next(iter(reports.values()))
    collected = first["collected"]
    require(bool(collected), "no collected tests")
    require(list(reports) == list(range(1, first["shards"] + 1)), "a shard is missing")
    finished: list[str] = []
    for shard, report in reports.items():
        require(report["shard"] == shard, f"shard {shard} has the report of another shard")
        require(report["shards"] == first["shards"], "shards disagree about their number")
        require(report["collected"] == collected, "shards collected different tests")
        finished += report["finished"]
    missing = sorted(set(collected) - set(finished))
    require(not missing, f"{len(missing)} tests did not run, first: {missing[:1]}")
    require(sorted(finished) == sorted(collected), "a test ran in more than one shard")
    data = [path / "shard.coverage" for path in artifacts.values()]
    require(all(path.is_file() for path in data), "a shard has no coverage data")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        data = verify(args.directory)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"TestShardError: {error}", file=sys.stderr)
        return 1
    print("\n".join(str(path) for path in data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
