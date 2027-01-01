from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

BodyMode = Literal["none", "optional", "required"]
ResponseMode = Literal["object", "array"]
RequestScanMode = Literal["recall", "retain"]
FacadeResponseProfile = Literal[
    "audit_logs",
    "directives",
    "documents",
    "entities",
    "entity_graph",
    "graph",
    "memory_list",
    "mental_models",
    "operation",
    "operations",
    "retain",
    "summary",
]
# Profiles that apply only with MEMORY_ROUTER_EXTENDED_RESPONSE_SHAPES.
EXTENDED_RESPONSE_PROFILES: frozenset[FacadeResponseProfile] = frozenset(
    {"audit_logs", "directives", "documents", "mental_models"}
)

# Facade responses are also bounded by HINDSIGHT_MAX_RESPONSE_BYTES. The safety scan
# field and time budgets bound scan cost independently of these byte limits.
MAX_FACADE_RESPONSE_BYTES = 256 * 1024
LIST_FACADE_RESPONSE_BYTES = 1024 * 1024
# A larger memory graph exceeds the facade scan budgets on a typical bank.
MAX_GRAPH_LIMIT = 50
# Edges grow with the square of the nodes, so the node clamp does not bound them.
# The router keeps the strongest edges of each node up to this total. One edge
# costs 17 scan fields: 50 nodes and 200 edges stay well under the field budget.
MAX_GRAPH_EDGES = 200
# The entity graph has short labels and no memory text. One node costs 9 scan
# fields and one edge costs 17: 200 nodes and 300 edges stay under the field budget.
MAX_ENTITY_GRAPH_LIMIT = 200
MAX_ENTITY_GRAPH_EDGES = 300
# One listed memory costs about 40 to 70 scan fields, so 200 memories exceed the field
# budget. This is also the default `limit` of Hindsight.
MAX_MEMORY_LIST_LIMIT = 100
# One listed LLM call has two text previews and costs about 5 KiB and 60 scan fields.
MAX_LLM_REQUEST_LIMIT = 100
# With `group`, `limit` counts operation runs, and Hindsight returns each run complete.
MAX_LLM_REQUEST_RUN_LIMIT = 20
# The router reads the upstream graph up to this size, then drops the excess edges.
GRAPH_UPSTREAM_RESPONSE_BYTES = 4 * 1024 * 1024
# Profiles whose edges the router bounds before the scan, with the edge bound.
GRAPH_EDGE_BOUNDS: dict[FacadeResponseProfile | None, int] = {
    "graph": MAX_GRAPH_EDGES,
    "entity_graph": MAX_ENTITY_GRAPH_EDGES,
}

# Response bounds per profile: (response byte limit, cap on the forwarded `limit` query value).
_DEFAULT_BOUNDS: tuple[int, int | None] = (MAX_FACADE_RESPONSE_BYTES, None)
_PROFILE_BOUNDS: dict[FacadeResponseProfile | None, tuple[int, int | None]] = {
    "entity_graph": (LIST_FACADE_RESPONSE_BYTES, MAX_ENTITY_GRAPH_LIMIT),
    "graph": (LIST_FACADE_RESPONSE_BYTES, MAX_GRAPH_LIMIT),
    "memory_list": (LIST_FACADE_RESPONSE_BYTES, MAX_MEMORY_LIST_LIMIT),
}

_MENTAL_MODEL_PATH = "mental-models/{mental_model_id}"
_DOCUMENT_PATH = "documents/{document_id}"
_DIRECTIVE_PATH = "directives/{directive_id}"


@dataclass(frozen=True, slots=True)
class FacadeRoute:
    method: str
    template: str
    read: bool
    request_scan: RequestScanMode
    body: BodyMode
    strict_contract: bool
    success_status: int
    body_label: str
    resource: str
    operation: str
    params: tuple[str, ...]
    query_params: tuple[str, ...]
    required_query_params: tuple[str, ...]
    response: ResponseMode
    response_profile: FacadeResponseProfile | None
    allow_empty_response: bool
    response_limit_bytes: int
    # The router reads at most this many bytes from Hindsight. It is larger than
    # response_limit_bytes only where the router bounds the response before the scan.
    upstream_limit_bytes: int
    max_limit: int | None
    # The number of items that Hindsight returns without `limit`. None: more than max_limit.
    upstream_limit: int | None
    # The cap that applies instead when the request sets the `group` flag.
    max_grouped_limit: int | None
    pattern: re.Pattern[str]


@dataclass(frozen=True, slots=True)
class _Response:
    """What a route accepts from Hindsight when it differs from the defaults."""

    status: int = 200
    # None: the bound of the response profile.
    limit_bytes: int | None = None
    allow_empty: bool = False


@dataclass(frozen=True, slots=True)
class _ItemLimits:
    """Bounds on the forwarded `limit` value, with the meaning of the FacadeRoute fields."""

    # None: the bound of the response profile.
    maximum: int | None = None
    upstream: int | None = None
    grouped: int | None = None


_DEFAULT_RESPONSE = _Response()
_DEFAULT_ITEM_LIMITS = _ItemLimits()


def _route(
    method: str,
    template: str,
    *,
    read: bool,
    body: BodyMode,
    request_scan: RequestScanMode | None = None,
    strict: bool = False,
    body_label: str | None = None,
    query: tuple[str, ...] = (),
    required_query: tuple[str, ...] = (),
    response: ResponseMode = "object",
    response_profile: FacadeResponseProfile | None = None,
    accepts: _Response = _DEFAULT_RESPONSE,
    limits: _ItemLimits = _DEFAULT_ITEM_LIMITS,
) -> FacadeRoute:
    if not set(required_query) <= set(query):
        raise ValueError("required query parameters must be forwardable")
    params = tuple(re.findall(r"\{(\w+)\}", template))
    resource = "/".join(
        segment
        for segment in template.split("/")
        if not (segment.startswith("{") and segment.endswith("}"))
    )
    suffix = re.escape(template)
    for name in params:
        suffix = suffix.replace(re.escape("{" + name + "}"), f"(?P<{name}>[^/]+)")
    if suffix:
        suffix = "/" + suffix
    pattern = re.compile(rf"/v1/default/banks/(?P<bank>[^/]+){suffix}")
    label = body_label if body_label is not None else (resource.replace("/", " ") or "bank")
    response_limit_bytes, max_limit = _PROFILE_BOUNDS.get(response_profile, _DEFAULT_BOUNDS)
    if accepts.limit_bytes is not None:
        response_limit_bytes = accepts.limit_bytes
    return FacadeRoute(
        method=method,
        template=template,
        read=read,
        request_scan=request_scan or ("recall" if read else "retain"),
        body=body,
        strict_contract=strict,
        success_status=accepts.status,
        body_label=label,
        resource=resource,
        operation=resource.replace("/", "_") or "bank",
        params=params,
        query_params=query,
        required_query_params=required_query,
        response=response,
        response_profile=response_profile,
        allow_empty_response=accepts.allow_empty
        or method == "DELETE"
        or (method == "POST" and body == "none"),
        response_limit_bytes=response_limit_bytes,
        upstream_limit_bytes=(
            GRAPH_UPSTREAM_RESPONSE_BYTES
            if response_profile in GRAPH_EDGE_BOUNDS
            else response_limit_bytes
        ),
        max_limit=limits.maximum if limits.maximum is not None else max_limit,
        upstream_limit=limits.upstream,
        max_grouped_limit=limits.grouped,
        pattern=pattern,
    )


# Bank-scoped Hindsight facade surface. Static segments must precede parametrized
# siblings: dispatch forwards the first full match.
FACADE_ROUTES: tuple[FacadeRoute, ...] = (
    # OpenClaw plugin contract; upstream responses validated against strict models.
    _route("PUT", "", read=False, body="required", strict=True, body_label="bank"),
    _route("PATCH", "config", read=False, body="required", strict=True, body_label="bank config"),
    _route(
        "GET",
        "mental-models",
        read=True,
        body="none",
        strict=True,
        response_profile="mental_models",
        query=(
            "tags",
            "tags_match",
            "detail",
            "limit",
            "offset",
            "exclude_pages",
            "exclude_knowledge_pages",
        ),
    ),
    _route(
        "POST", "mental-models", read=False, body="required", strict=True, body_label="mental-model"
    ),
    _route(
        "GET",
        _MENTAL_MODEL_PATH,
        read=True,
        body="none",
        strict=True,
        query=("detail",),
    ),
    _route(
        "PATCH",
        _MENTAL_MODEL_PATH,
        read=False,
        body="required",
        strict=True,
        body_label="mental-model",
    ),
    _route("DELETE", _MENTAL_MODEL_PATH, read=False, body="none", strict=True),
    _route("POST", "reflect", read=True, body="required", strict=True, body_label="reflect"),
    # Bank management.
    _route("PATCH", "", read=False, body="required", body_label="bank"),
    _route("DELETE", "", read=False, body="none"),
    _route("GET", "config", read=True, body="none"),
    _route("DELETE", "config", read=False, body="none"),
    _route("GET", "stats", read=True, body="none", query=("refresh",)),
    _route(
        "GET",
        "stats/memories-timeseries",
        read=True,
        body="none",
        query=("period", "time_field"),
    ),
    # Quotes memory text, so it needs the recall scope, not the metadata scope of stats.
    _route(
        "GET",
        "stats/summary",
        read=True,
        body="none",
        query=("start_date", "end_date"),
        required_query=("start_date", "end_date"),
        response_profile="summary",
    ),
    _route("GET", "tags", read=True, body="none", query=("q", "source", "limit", "offset")),
    _route(
        "GET",
        "graph",
        read=True,
        body="none",
        response_profile="graph",
        query=("type", "limit", "q", "tags", "tags_match", "document_id", "chunk_id"),
    ),
    _route("POST", "consolidate", read=False, body="optional"),
    _route("POST", "consolidation/recover", read=False, body="none"),
    # Memories.
    _route(
        "GET",
        "memories/list",
        read=True,
        body="none",
        response_profile="memory_list",
        limits=_ItemLimits(upstream=100),
        query=(
            "type",
            "q",
            "consolidation_state",
            "state",
            "document_id",
            "entity_id",
            "tags",
            "tags_match",
            "time_field",
            "start_date",
            "end_date",
            "limit",
            "offset",
        ),
    ),
    _route("DELETE", "memories", read=False, body="none", query=("type",)),
    _route(
        "POST",
        "memories/dry-run-extract",
        read=True,
        body="required",
        request_scan="retain",
    ),
    _route("GET", "memories/{memory_id}", read=True, body="none"),
    _route("PATCH", "memories/{memory_id}", read=False, body="required"),
    _route("GET", "memories/{memory_id}/history", read=True, body="none", response="array"),
    _route("DELETE", "memories/{memory_id}/observations", read=False, body="none"),
    # Documents.
    _route(
        "GET",
        "documents",
        read=True,
        body="none",
        response_profile="documents",
        query=(
            "q",
            "tags",
            "tags_match",
            "tag_groups",
            "time_field",
            "start_date",
            "end_date",
            "limit",
            "offset",
            "cursor",
        ),
    ),
    # One long text field. The scan reads 1 MiB of prose in a small part of its time budget.
    _route(
        "GET",
        _DOCUMENT_PATH,
        read=True,
        body="none",
        accepts=_Response(limit_bytes=LIST_FACADE_RESPONSE_BYTES),
    ),
    _route("PATCH", _DOCUMENT_PATH, read=False, body="required"),
    _route("DELETE", _DOCUMENT_PATH, read=False, body="none"),
    _route(
        "GET",
        "documents/{document_id}/chunks",
        read=True,
        body="none",
        query=("limit", "offset"),
    ),
    _route("POST", "documents/{document_id}/reprocess", read=False, body="none"),
    # Entities.
    _route(
        "GET",
        "entities",
        read=True,
        body="none",
        response_profile="entities",
        query=("limit", "offset", "tags", "tags_match", "tag_groups"),
    ),
    _route(
        "GET",
        "entities/graph",
        read=True,
        body="none",
        response_profile="entity_graph",
        query=("limit", "min_count", "tags", "tags_match", "tag_groups"),
    ),
    _route(
        "GET",
        "entities/{entity_id}",
        read=True,
        body="none",
        query=("tags", "tags_match", "tag_groups"),
    ),
    # Mental model operations.
    _route(
        "POST",
        "mental-models/{mental_model_id}/refresh",
        read=False,
        body="optional",
        accepts=_Response(allow_empty=True),
    ),
    _route("POST", "mental-models/{mental_model_id}/clear", read=False, body="none"),
    _route("POST", "mental-models/{mental_model_id}/dry-run-refresh", read=True, body="none"),
    _route(
        "GET",
        "mental-models/{mental_model_id}/history",
        read=True,
        body="none",
        response="array",
    ),
    # Directives.
    _route(
        "GET",
        "directives",
        read=True,
        body="none",
        response_profile="directives",
        query=("tags", "tags_match", "active_only", "limit", "offset"),
    ),
    _route("POST", "directives", read=False, body="required"),
    _route("GET", _DIRECTIVE_PATH, read=True, body="none"),
    _route("PATCH", _DIRECTIVE_PATH, read=False, body="required"),
    _route("DELETE", _DIRECTIVE_PATH, read=False, body="none"),
    # Observations.
    _route("GET", "observations/scopes", read=True, body="none", query=("limit", "offset")),
    _route("DELETE", "observations", read=False, body="none"),
    # Background operations.
    _route(
        "GET",
        "operations",
        read=True,
        body="none",
        response_profile="operations",
        query=("status", "type", "limit", "offset", "exclude_parents"),
    ),
    _route(
        "GET",
        "operations/{operation_id}",
        read=True,
        body="none",
        response_profile="operation",
        query=("include_payload",),
    ),
    _route("DELETE", "operations/{operation_id}", read=False, body="none"),
    _route("DELETE", "operations/{operation_id}/delete", read=False, body="none"),
    _route("POST", "operations/{operation_id}/retry", read=False, body="none"),
    # Pages.
    _route(
        "GET",
        "pages/search",
        read=True,
        body="none",
        query=("q", "limit", "tags", "tags_match", "tag_groups", "min_scores"),
        required_query=("q",),
    ),
    _route(
        "GET",
        "pages/tree",
        read=True,
        body="none",
        query=("detail", "tags", "tags_match", "tag_groups"),
    ),
    _route("POST", "pages/folders", read=False, body="required", accepts=_Response(status=201)),
    _route("POST", "pages", read=False, body="required", accepts=_Response(status=201)),
    _route("GET", "pages/{page_id}", read=True, body="none"),
    _route("PATCH", "pages/nodes/{node_id}", read=False, body="required"),
    _route("DELETE", "pages/nodes/{node_id}", read=False, body="none"),
    # Bank observability.
    _route(
        "GET",
        "audit-logs",
        read=True,
        body="none",
        response_profile="audit_logs",
        query=("action", "transport", "start_date", "end_date", "limit", "offset"),
    ),
    _route("GET", "audit-logs/stats", read=True, body="none", query=("action", "period")),
    _route(
        "GET",
        "llm-requests",
        read=True,
        body="none",
        accepts=_Response(limit_bytes=LIST_FACADE_RESPONSE_BYTES),
        limits=_ItemLimits(
            maximum=MAX_LLM_REQUEST_LIMIT, upstream=50, grouped=MAX_LLM_REQUEST_RUN_LIMIT
        ),
        query=(
            "status",
            "operation",
            "scope",
            "call_type",
            "provider",
            "trace_id",
            "document_id",
            "memory_id",
            "operation_id",
            "otel_trace_id",
            "group",
            "start_date",
            "end_date",
            "limit",
            "offset",
        ),
    ),
    _route(
        "GET",
        "llm-requests/stats",
        read=True,
        body="none",
        query=("operation", "call_type", "period", "split_by"),
    ),
)


def facade_route(method: str, template: str) -> FacadeRoute:
    for route in FACADE_ROUTES:
        if route.method == method and route.template == template:
            return route
    raise KeyError(f"no facade route for {method} {template!r}")


# Hindsight 1.3.2 static reads that the router denies. Without this list, a parametrized
# sibling route would forward them with the static segment as an identifier.
_DENIED_STATIC_READS = re.compile(r"/v1/default/banks/[^/]+/mental-models/search")


def match_facade_route(method: str, pathname: str) -> tuple[FacadeRoute, re.Match[str]] | None:
    if method == "GET" and _DENIED_STATIC_READS.fullmatch(pathname) is not None:
        return None
    for route in FACADE_ROUTES:
        if route.method != method:
            continue
        match = route.pattern.fullmatch(pathname)
        if match is not None:
            return route, match
    return None
