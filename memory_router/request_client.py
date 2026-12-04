"""A redacted description of the client behind the current HTTP request.

Security events show it in plaintext, so every field is bounded and holds no
token, body, identifier, or query value.
"""

from __future__ import annotations

import ipaddress
import re
from contextvars import ContextVar, Token
from dataclasses import dataclass

from starlette.datastructures import Headers
from starlette.types import Scope

from .facade_routes import FACADE_ROUTES

_USER_AGENT_FAMILY = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,39}(?:/[A-Za-z0-9._-]{1,24})?")
NETWORK_LABELS_SETTING = "MEMORY_ROUTER_NETWORK_LABELS"
MAX_NETWORK_LABELS = 32
_NETWORK_LABEL = re.compile(r"[a-z][a-z0-9 _-]{0,23}")
_BUILT_IN_CLASSES = frozenset({"loopback", "private", "other"})
type _Network = ipaddress.IPv4Network | ipaddress.IPv6Network
type NetworkLabels = tuple[tuple[str, _Network], ...]
_network_labels: NetworkLabels = ()
# Path segments that name a route. Every other segment can be an identifier or a secret.
_ROUTE_WORDS = frozenset(
    {"v1", "default", "banks", "admin", "quarantine", "health", "live", "ready", "version"}
    | {"metrics"}
    | {
        segment
        for route in FACADE_ROUTES
        for segment in route.template.split("/")
        if segment and not segment.startswith("{")
    }
)
_MAX_PATH_SEGMENTS = 10


@dataclass(frozen=True, slots=True)
class RequestClient:
    method: str
    path: str
    user_agent: str
    network: str


_CLIENT = ContextVar[RequestClient | None]("memory_router_request_client", default=None)


def current_client() -> RequestClient | None:
    return _CLIENT.get()


def user_agent_family(value: str | None) -> str:
    """The leading product token of a User-Agent header, for example ``curl/8.5.0``."""
    if not value:
        return "none"
    match = _USER_AGENT_FAMILY.match(value)
    return match.group(0) if match else "other"


def parse_network_labels(value: str) -> NetworkLabels:
    """Parse comma-separated ``<label>=<CIDR network>`` entries. A label can have more than one."""
    entries = [entry.strip() for entry in value.split(",") if entry.strip()]
    if len(entries) > MAX_NETWORK_LABELS:
        raise ValueError(f"{NETWORK_LABELS_SETTING} has more than {MAX_NETWORK_LABELS} entries")
    labels: list[tuple[str, _Network]] = []
    for index, entry in enumerate(entries, start=1):
        label, separator, network = (part.strip() for part in entry.partition("="))
        if not separator or not _NETWORK_LABEL.fullmatch(label) or label in _BUILT_IN_CLASSES:
            raise ValueError(
                f"{NETWORK_LABELS_SETTING} entry {index} must be <label>=<CIDR network> with a "
                "lowercase label of 1 to 24 characters that is not loopback, private, or other"
            )
        try:
            labels.append((label, ipaddress.ip_network(network)))
        except ValueError:
            raise ValueError(
                f"{NETWORK_LABELS_SETTING} entry {index} has no valid CIDR network"
            ) from None
    return tuple(labels)


def set_network_labels(labels: NetworkLabels) -> None:
    """Set the operator labels of this process. The first network that has the peer gives it."""
    global _network_labels  # noqa: PLW0603
    _network_labels = labels


def network_class(host: str | None) -> str:
    """The network class of the direct peer. Behind a proxy, the peer is the proxy."""
    try:
        address = ipaddress.ip_address(host or "")
    except ValueError:
        return "other"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_loopback:
        return "loopback"
    for label, network in _network_labels:
        if address.version == network.version and address in network:
            return label
    return "private" if address.is_private else "other"


def masked_path(path: str, query: bool = False) -> str:
    """The request path with each segment that does not name a route replaced by ``{id}``."""
    segments = [segment for segment in path.split("/") if segment]
    masked = [
        segment if segment in _ROUTE_WORDS else "{id}" for segment in segments[:_MAX_PATH_SEGMENTS]
    ]
    if len(segments) > _MAX_PATH_SEGMENTS:
        masked.append("...")
    return "/" + "/".join(masked) + ("?..." if query else "")


def bind_client(scope: Scope) -> Token[RequestClient | None]:
    peer = scope.get("client")
    method = str(scope.get("method", "")).upper()
    return _CLIENT.set(
        RequestClient(
            method=method if re.fullmatch(r"[A-Z]{1,10}", method) else "OTHER",
            path=masked_path(str(scope.get("path", "")), bool(scope.get("query_string"))),
            user_agent=user_agent_family(Headers(scope=scope).get("user-agent")),
            network=network_class(peer[0] if peer else None),
        )
    )


def release_client(token: Token[RequestClient | None]) -> None:
    _CLIENT.reset(token)
