"""Checks from the internet that a public OAuth edge serves only its documented routes.

Usage: python scripts/check_public_edge.py https://router.example.ts.net:8443

Run it from a machine that is not on the tailnet, so that the requests go through Funnel.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit


@dataclass(frozen=True, slots=True)
class Reply:
    status: int
    # Header names in lower case.
    headers: dict[str, str]
    body: bytes


Fetch = Callable[[str, str], Reply]

SECURITY_HEADERS = {
    "strict-transport-security": "max-age=31536000",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "referrer-policy": "no-referrer",
}
# Router port, console, admin, facade and consent routes: the edge must answer 404 to each.
TAILNET_ONLY = (
    ("GET", "/"),
    ("GET", "/health"),
    ("GET", "/health/ready"),
    ("GET", "/ready"),
    ("GET", "/metrics"),
    ("GET", "/docs"),
    ("GET", "/openapi.json"),
    ("GET", "/auth/console/mode"),
    ("POST", "/auth/console/login/options"),
    ("POST", "/auth/human/start"),
    ("GET", "/admin/connectors"),
    ("POST", "/admin/connectors/revoke-all"),
    ("GET", "/admin/quarantine/queue"),
    ("GET", "/v1/default/banks"),
    ("POST", "/v1/default/banks/cloud/memories"),
    ("POST", "/v1/default/banks/cloud/memories/recall"),
    ("POST", "/v1/intake/sources/probe/uploads"),
    ("POST", "/v1/intake/enrolments"),
    ("GET", "/oauth/consent"),
    ("GET", "/oauth/consent/consent.js"),
    ("POST", "/oauth/consent/approve"),
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any) -> None:
        return None


def fetch(method: str, url: str) -> Reply:
    """One request without redirects; an HTTP error status is a reply, not an exception."""
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url, method=method, data=b"" if method == "POST" else None)  # noqa: S310
    try:
        with opener.open(request, timeout=10) as response:  # noqa: S310
            return Reply(response.status, _headers(response.headers), response.read())
    except urllib.error.HTTPError as error:
        return Reply(error.code, _headers(error.headers), error.read())


def _headers(headers: Any) -> dict[str, str]:
    return {name.lower(): value for name, value in headers.items()}


def _json(reply: Reply) -> dict[str, Any]:
    try:
        value = json.loads(reply.body)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def probe(origin: str, get: Fetch) -> list[str]:
    """Returns one line per failed check; an empty list means that the edge passed."""
    failures: list[str] = []

    def request(method: str, path: str) -> Reply:
        reply = get(method, origin + path)
        for name, value in SECURITY_HEADERS.items():
            if reply.headers.get(name) != value:
                failures.append(f"{method} {path}: header {name} is not {value!r}")
        return reply

    def expect(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    resource_url = f"{origin}/.well-known/oauth-protected-resource/mcp"
    resource = request("GET", "/.well-known/oauth-protected-resource/mcp")
    expect(resource.status == 200, f"protected resource metadata: status {resource.status}")
    metadata = _json(resource)
    expect(metadata.get("resource") == f"{origin}/mcp", "protected resource: wrong resource")
    expect(metadata.get("authorization_servers") == [origin], "protected resource: wrong issuer")

    server = request("GET", "/.well-known/oauth-authorization-server")
    expect(server.status == 200, f"authorization server metadata: status {server.status}")
    metadata = _json(server)
    expect(metadata.get("issuer") == origin, "authorization server: wrong issuer")
    expect(
        metadata.get("code_challenge_methods_supported") == ["S256"],
        "authorization server: PKCE is not S256 only",
    )
    expect(
        metadata.get("registration_endpoint") == f"{origin}/oauth/register",
        "authorization server: wrong registration endpoint",
    )

    mcp = request("POST", "/mcp")
    expect(mcp.status == 401, f"POST /mcp without a token: status {mcp.status}, not 401")
    expect(
        f'resource_metadata="{resource_url}"' in mcp.headers.get("www-authenticate", ""),
        "POST /mcp without a token: WWW-Authenticate does not point to the metadata",
    )

    for method, path in TAILNET_ONLY:
        reply = request(method, path)
        expect(reply.status == 404, f"{method} {path}: status {reply.status}, not 404")
    return failures


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    origin = argv[1].rstrip("/")
    parts = urlsplit(origin)
    if parts.scheme != "https" or not parts.hostname or parts.path or parts.query:
        print("The edge URL must be an https origin, without a path.", file=sys.stderr)
        return 2
    try:
        failures = probe(origin, fetch)
    except urllib.error.URLError as error:
        print(f"Cannot reach the edge: {error.reason}", file=sys.stderr)
        return 1
    for failure in failures:
        print(f"FAIL {failure}")
    print("PASS" if not failures else f"{len(failures)} check(s) failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
