"""Get the token of an agent for its one-time enrolment code (#1246).

The code comes from standard input, so it is in no shell history and no process list.
The token goes to a new file that only the owner can read, or to standard output.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import httpx

from memory_router.intake_invite_code import check_scheme

_TIMEOUT_SECONDS = 30.0


def enrol(router: str, code: str, client: httpx.Client | None = None) -> dict[str, str]:
    """The principal ID, the key ID and the token that the router gives for a code."""
    # Plain HTTP shows the code and the token to the network: only for a local address.
    check_scheme(router)
    http = client or httpx.Client(timeout=_TIMEOUT_SECONDS)
    try:
        response = http.post(router.rstrip("/") + "/auth/enrol", json={"code": code})
    except httpx.HTTPError as exc:
        raise RuntimeError(f"the router gave no answer: {type(exc).__name__}") from exc
    finally:
        if client is None:
            http.close()
    if response.status_code != 200:
        raise RuntimeError(f"the router refused the enrolment (HTTP {response.status_code})")
    try:
        body = response.json()
        return {name: str(body[name]) for name in ("principal_id", "key_id", "token")}
    except (ValueError, LookupError, TypeError) as exc:
        raise RuntimeError("the answer of the router is not an enrolment") from exc


def reserve(path: Path) -> int:
    """Make the new token file (mode 0600) and return its descriptor.

    The file comes before the exchange: a code works one time, so a path that cannot
    take the token must stop the command while the code is still good.
    """
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)


def _enrol_to_file(router: str, code: str, path: Path) -> dict[str, str]:
    descriptor = reserve(path)
    try:
        issued = enrol(router, code)
        os.write(descriptor, (issued["token"] + "\n").encode("utf-8"))
    except BaseException:
        # Without a token the file has no use, and the next try needs the path free.
        os.close(descriptor)
        path.unlink(missing_ok=True)
        raise
    os.close(descriptor)
    return issued


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="memory-router-enrol",
        description="Exchange a one-time enrolment code for the token of an agent.",
    )
    parser.add_argument("--router", required=True, help="base URL of the memory router")
    parser.add_argument(
        "--token-file",
        type=Path,
        help="new file for the token (mode 0600); without it the token goes to standard output",
    )
    args = parser.parse_args(argv)
    code = sys.stdin.readline().strip()
    try:
        if not code:
            raise RuntimeError("give the enrolment code on standard input")
        if args.token_file is None:
            issued = enrol(args.router, code)
        else:
            issued = _enrol_to_file(args.router, code, args.token_file)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"memory-router-enrol: {exc}", file=sys.stderr)
        return 1
    if args.token_file is None:
        print(issued["token"])
    print(f"enrolled {issued['principal_id']} (key {issued['key_id']})", file=sys.stderr)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
