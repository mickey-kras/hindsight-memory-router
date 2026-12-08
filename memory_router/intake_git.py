"""List and read the files of a git repository for a pull source (#1028).

A shallow fetch of one ref runs in a child process with CPU, memory, file and
process limits. The child keeps the repository in memory, writes no file, and
contacts only the origin of the configured repository URL: it refuses other
origins and redirects. The credential reaches the child on its standard input,
never in its arguments or environment.
"""

from __future__ import annotations

import asyncio
import base64
import fnmatch
import json
import os
import resource
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast

import urllib3
from dulwich.client import Urllib3HttpGitClient
from dulwich.errors import GitProtocolError, HangupException, NotGitRepository
from dulwich.objects import Blob, Commit, ObjectID
from dulwich.refs import Ref
from dulwich.repo import MemoryRepo

from .intake_config import PullSource, origin

_FETCH_FAILED = "the repository fetch failed"
CPU_SECONDS = 120
WALL_SECONDS = 180.0
MEMORY_BYTES = 2 * 1024 * 1024 * 1024
# The most file bytes one run reads; the rest wait for the next run.
MAX_RUN_BYTES = 256 * 1024 * 1024
# Variables the child needs to reach the repository through a proxy.
_PASSED_ENV = ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE")
FORMAT_BY_SUFFIX = {
    ".md": "md",
    ".markdown": "md",
    ".txt": "txt",
    ".pdf": "pdf",
    ".epub": "epub",
    ".html": "html",
    ".htm": "html",
}


class GitFetchError(RuntimeError):
    """The repository listing failed; the message is safe to show and store."""


@dataclass(frozen=True, slots=True)
class GitFile:
    path: str
    version: str
    format: str
    data: bytes | None
    # The file is larger than max_bytes: it stays listed and keeps its last version.
    failed: bool = False


async def git_files(
    source: PullSource, credential: str | None, known: dict[str, str]
) -> list[GitFile]:
    """Every matching file with its blob ID, and the content of each changed one."""
    request = {
        "url": source.links[0],
        "ref": source.ref,
        "paths": source.paths,
        "formats": source.formats,
        "max_bytes": source.max_bytes,
        "max_items": source.max_items,
        "credential": credential,
        "known": known,
    }
    env = {name: os.environ[name] for name in _PASSED_ENV if name in os.environ}
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-I",
        "-B",
        "-m",
        "memory_router.intake_git",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        env=env,
    )
    try:
        output, _ = await asyncio.wait_for(
            process.communicate(json.dumps(request).encode()), WALL_SECONDS
        )
    except TimeoutError as exc:
        process.kill()
        await process.wait()
        raise GitFetchError("the repository fetch timed out") from exc
    try:
        result: Any = json.loads(output)
    except ValueError as exc:
        raise GitFetchError(_FETCH_FAILED) from exc
    if not isinstance(result, dict):
        raise GitFetchError(_FETCH_FAILED)
    if not isinstance(result.get("files"), list):
        raise GitFetchError(str(result.get("error", _FETCH_FAILED))[:200])
    return [
        GitFile(
            str(entry["path"]),
            str(entry["version"]),
            str(entry["format"]),
            base64.b64decode(entry["data"]) if entry.get("data") is not None else None,
            entry.get("failed") is True,
        )
        for entry in result["files"]
    ]


class _OriginGuard:
    """A urllib3 pool manager that refuses other origins and every redirect."""

    def __init__(self, inner: urllib3.PoolManager, allowed: tuple[str, str, int]) -> None:
        self._inner = inner
        self.headers = inner.headers
        self._allowed = allowed

    def request(self, method: str, url: str, **options: Any) -> Any:
        try:
            allowed = origin(url) == self._allowed
        except ValueError:
            allowed = False
        if not allowed:
            raise urllib3.exceptions.HTTPError("the repository moved to another origin")
        options["redirect"] = False
        return self._inner.request(method, url, **options)


def _pool() -> urllib3.PoolManager:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    ca_certs = os.environ.get("SSL_CERT_FILE")
    if proxy:
        return urllib3.ProxyManager(proxy, ca_certs=ca_certs)
    return urllib3.PoolManager(ca_certs=ca_certs)


def _fetch(request: dict[str, Any]) -> dict[str, Any]:
    url = str(request["url"])
    credential = request.get("credential")
    headers = {"Authorization": str(credential)} if credential else None
    guard = _OriginGuard(_pool(), origin(url))
    client = Urllib3HttpGitClient(
        url, pool_manager=cast(urllib3.PoolManager, guard), extra_headers=headers
    )
    ref = request.get("ref")
    wanted = Ref(f"refs/heads/{ref}".encode() if ref else b"HEAD")
    repo = MemoryRepo()

    def wants(refs: Mapping[Ref, ObjectID], depth: int | None = None) -> list[ObjectID]:
        if wanted not in refs:
            raise GitFetchError("the ref is not in the repository")
        return [refs[wanted]]

    result = client.fetch("", repo, determine_wants=wants, depth=1)
    if (head := result.refs.get(wanted)) is None:
        raise GitFetchError("the ref is not in the repository")
    commit = repo[head]
    if not isinstance(commit, Commit):
        raise GitFetchError("the ref does not name a commit")
    return {"files": _files(repo, commit, request)}


def _matches_entry(
    mode: int, format_: str | None, formats: set[str], path: str, patterns: list[str]
) -> bool:
    return (
        stat.S_ISREG(mode)
        and format_ in formats
        and any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)
    )


def _files(repo: MemoryRepo, commit: Commit, request: dict[str, Any]) -> list[dict[str, Any]]:
    known: dict[str, str] = request["known"]
    patterns: list[str] = request["paths"]
    formats = set(request["formats"])
    files: list[dict[str, Any]] = []
    budget = MAX_RUN_BYTES
    for entry in repo.object_store.iter_tree_contents(commit.tree):
        path = entry.path.decode("utf-8", errors="replace")
        suffix = os.path.splitext(path)[1].lower()
        format_ = FORMAT_BY_SUFFIX.get(suffix)
        if not _matches_entry(entry.mode, format_, formats, path, patterns):
            continue
        if len(files) >= request["max_items"]:
            raise GitFetchError("the repository has more files than max_items")
        version = entry.sha.decode()
        data: str | None = None
        failed = False
        if known.get(path) != version:
            blob = repo[entry.sha]
            if not isinstance(blob, Blob):
                continue
            if len(blob.data) > request["max_bytes"]:
                # Still in the repository: a missing path would remove its last version.
                version, failed = known.get(path, ""), True
            elif len(blob.data) <= budget:
                budget -= len(blob.data)
                data = base64.b64encode(blob.data).decode()
            else:
                # Over this run's budget: keep the old version and read it next run.
                version = known.get(path, "")
        files.append(
            {"path": path, "version": version, "format": format_, "data": data, "failed": failed}
        )
    return files


def _sandbox() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def main() -> None:
    request = json.loads(sys.stdin.buffer.read())
    _sandbox()
    try:
        output = _fetch(request)
    except GitFetchError as exc:
        output = {"error": str(exc)}
    except NotGitRepository:
        output = {"error": "the link is not a git repository"}
    except (GitProtocolError, HangupException, urllib3.exceptions.HTTPError, OSError):
        output = {"error": "the repository cannot be fetched"}
    except MemoryError:
        output = {"error": "the repository is too large"}
    # Any client failure is a failed listing, not a crash.
    except Exception:  # noqa: BLE001
        output = {"error": _FETCH_FAILED}
    sys.stdout.write(json.dumps(output))


if __name__ == "__main__":
    main()
