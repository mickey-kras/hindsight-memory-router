"""Fixed Hindsight response positions whose values have a generated form."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime

from .facade_routes import FacadeResponseProfile
from .openclaw_contracts import _generated_uuid


class FacadeStructuralField(str):
    """Schema structure that consumes a scan field without entering text reassembly."""


class FacadeIdentifier(str):
    """A generated identifier that receives the normal direct scan in isolation."""


class FacadeCompositeIdentifier(tuple[FacadeIdentifier, ...]):
    """Generated identifiers that one value joins. Each one receives its own direct scan."""


@dataclass(frozen=True, slots=True)
class ResponseScalar:
    matches: Callable[[object], bool]
    scan_directly: bool = False
    # The generated identifiers in a composite value. A direct scan of the full value
    # reads digits from two identifiers as one number.
    parts: Callable[[str], tuple[str, ...]] | None = None


@dataclass(frozen=True, slots=True)
class ResponseObject:
    fields: Mapping[str, ResponseShape | None]


@dataclass(frozen=True, slots=True)
class ResponseArray:
    item: ResponseShape


type ResponseShape = ResponseObject | ResponseArray | ResponseScalar

_DATE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}"
    r"(?::[0-9]{2}(?:\.[0-9]{6})?)?(?:Z|[+-][0-9]{2}:[0-9]{2})?"
)


def _timestamp(value: object) -> bool:
    if not isinstance(value, str) or _DATE.fullmatch(value) is None:
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def _literal(*values: str) -> ResponseScalar:
    allowed = frozenset(values)
    return ResponseScalar(lambda value: isinstance(value, str) and value in allowed)


_FACT_TYPE = _literal("world", "experience", "observation")
_LINK_TYPE = _literal(
    "temporal", "semantic", "entity", "caused_by", "causes", "enables", "prevents"
)
_UUID = ResponseScalar(_generated_uuid, scan_directly=True)
_TIMESTAMP = ResponseScalar(_timestamp)
# A count gets a direct scan by itself: token counts side by side read as a card number.
_COUNT = ResponseScalar(
    lambda value: isinstance(value, int) and not isinstance(value, bool) and value >= 0,
    scan_directly=True,
)
_SHA256_HEX = re.compile("[0-9a-f]{64}")
_CONTENT_HASH = ResponseScalar(
    lambda value: isinstance(value, str) and _SHA256_HEX.fullmatch(value) is not None
)


def _graph_edge_id(value: object) -> bool:
    # The memory graph composes its edge IDs from two UUIDs and a link kind.
    return (
        isinstance(value, str)
        and 80 <= len(value) <= 83
        and value[36:37] == value[73:74] == "-"
        and _generated_uuid(value[:36])
        and _generated_uuid(value[37:73])
        and _LINK_TYPE.matches(value[74:])
    )


def _entity_edge_id(value: object) -> bool:
    # The entity graph composes its edge IDs from the two entity UUIDs.
    return (
        isinstance(value, str)
        and len(value) == 73
        and value[36] == "-"
        and _generated_uuid(value[:36])
        and _generated_uuid(value[37:])
    )


_MEMORY_FIELDS: dict[str, ResponseShape | None] = {
    "id": _UUID,
    "text": None,
    "context": None,
    "date": _TIMESTAMP,
    "entities": None,
    "document_id": None,
    "chunk_id": None,
    "fact_type": _FACT_TYPE,
    "tags": None,
    "proof_count": None,
    "occurred_start": _TIMESTAMP,
    "occurred_end": _TIMESTAMP,
    "mentioned_at": _TIMESTAMP,
}

_GRAPH_NODE = ResponseObject(
    {
        "id": _UUID,
        "text": None,
        "label": None,
        "date": ResponseScalar(lambda value: value == "" or _timestamp(value)),
        "context": None,
        "entities": None,
        "color": _literal("#e0e0e0", "#90caf9", "#42a5f5"),
    }
)
_GRAPH_EDGE = ResponseObject(
    {
        "id": ResponseScalar(
            _graph_edge_id, scan_directly=True, parts=lambda value: (value[:36], value[37:73])
        ),
        "source": _UUID,
        "target": _UUID,
        "linkType": _LINK_TYPE,
        "weight": None,
        "entityName": None,
        "color": _literal("#00bcd4", "#ff69b4", "#ffd700", "#999999"),
        "lineStyle": _literal("dashed", "solid"),
    }
)
_MEMORY_LIST_ITEM = ResponseObject(
    {
        **_MEMORY_FIELDS,
        "metadata": None,
        "consolidated_at": _TIMESTAMP,
        "consolidation_failed_at": _TIMESTAMP,
        "state": _literal("valid", "invalidated"),
        "invalidation_reason": None,
        "invalidated_at": _TIMESTAMP,
        "edited_at": _TIMESTAMP,
        "updated_at": _TIMESTAMP,
        "source_memory_ids": ResponseArray(_UUID),
    }
)
_OPERATION_TYPE = _literal(
    "retain",
    "batch_retain",
    "consolidation",
    "refresh_mental_model",
    "file_convert_retain",
    "webhook_delivery",
)
_OPERATION_STATUS = _literal(
    "pending", "processing", "completed", "failed", "cancelled", "not_found"
)
_OPERATION_FIELDS: dict[str, ResponseShape | None] = {
    "id": _UUID,
    "task_type": _OPERATION_TYPE,
    "operation_id": _UUID,
    "operation_type": _OPERATION_TYPE,
    "items_count": None,
    "document_id": None,
    "filename": None,
    "mental_model_id": None,
    "details": None,
    "created_at": _TIMESTAMP,
    "updated_at": _TIMESTAMP,
    "started_at": _TIMESTAMP,
    "completed_at": _TIMESTAMP,
    "status": _OPERATION_STATUS,
    "error_message": None,
    "retry_count": None,
    "next_retry_at": _TIMESTAMP,
    "progress": ResponseObject(
        {"stage": None, "at": _TIMESTAMP, "processed": None, "total": None, "detail": None}
    ),
}
_OPERATION = ResponseObject(_OPERATION_FIELDS)
# One operation read (Hindsight OperationStatusResponse). Free text, such as error
# messages, document IDs and the payload, keeps the full scan.
_OPERATION_READ = ResponseObject(
    {
        **_OPERATION_FIELDS,
        "result_metadata": ResponseObject(
            {
                "items_count": None,
                "total_tokens": None,
                "num_sub_batches": None,
                "is_parent": None,
                "document_id": None,
                "parent_operation_id": _UUID,
                "sub_batch_index": None,
                "total_sub_batches": None,
                "unit_ids_count": None,
                "extraction_errors_count": None,
                "extraction_errors_sample": None,
            }
        ),
        "child_operations": ResponseArray(
            ResponseObject(
                {
                    "operation_id": _UUID,
                    "status": _OPERATION_STATUS,
                    "sub_batch_index": None,
                    "items_count": None,
                    "error_message": None,
                }
            )
        ),
        "task_payload": None,
    }
)

_COUNTED_NAME = ResponseObject({"name": None, "count": None})
# A memory the summary quotes. Its text keeps the full scan.
_QUOTED_MEMORY = ResponseObject({"text": None, "time": _TIMESTAMP, "proof_count": None})


def _page(item: ResponseObject, **fields: ResponseShape | None) -> ResponseObject:
    return ResponseObject(
        {"items": ResponseArray(item), "total": None, "limit": None, "offset": None, **fields}
    )


RESPONSE_SHAPES: Mapping[FacadeResponseProfile, ResponseObject] = {
    # The four lists below apply only with MEMORY_ROUTER_EXTENDED_RESPONSE_SHAPES.
    # Hindsight 1.3 audit log list. Actions, transports and metadata keep the full scan.
    "audit_logs": _page(
        ResponseObject(
            {
                "id": _UUID,
                "action": None,
                "transport": None,
                "bank_id": None,
                "started_at": _TIMESTAMP,
                "ended_at": _TIMESTAMP,
                "duration_ms": None,
                "metadata": None,
            }
        ),
        bank_id=None,
    ),
    # Hindsight 1.3 directive list. Identifiers, names, content and tags keep the full scan.
    "directives": _page(
        ResponseObject(
            {
                "id": None,
                "bank_id": None,
                "name": None,
                "content": None,
                "priority": None,
                "is_active": None,
                "tags": None,
                "created_at": _TIMESTAMP,
                "updated_at": _TIMESTAMP,
            }
        )
    ),
    # Hindsight 1.3 document list. Client identifiers, parameters, metadata and tags
    # keep the full scan.
    "documents": _page(
        ResponseObject(
            {
                "id": None,
                "bank_id": None,
                "content_hash": _CONTENT_HASH,
                "created_at": _TIMESTAMP,
                "updated_at": _TIMESTAMP,
                "text_length": None,
                "memory_unit_count": None,
                "retain_params": None,
                "document_metadata": None,
                "tags": None,
                "matched_fields": None,
            }
        ),
        total_is_estimate=None,
    ),
    # Hindsight 1.3 mental model list. Identifiers, names, queries and content keep
    # the full scan.
    "mental_models": _page(
        ResponseObject(
            {
                "id": None,
                "bank_id": None,
                "name": None,
                "source_query": None,
                "content": None,
                "tags": None,
                "max_tokens": None,
                "trigger": None,
                "last_refreshed_at": _TIMESTAMP,
                "last_memory_seen_at": _TIMESTAMP,
                "last_refresh_failed_at": _TIMESTAMP,
                "last_full_refreshed_at": _TIMESTAMP,
                "created_at": _TIMESTAMP,
                "is_page": None,
                "is_knowledge_page": None,
                "reflect_response": None,
                "is_stale": None,
            }
        ),
    ),
    # Hindsight 1.3 entity list. Names and metadata keep the full scan.
    "entities": ResponseObject(
        {
            "items": ResponseArray(
                ResponseObject(
                    {
                        "id": _UUID,
                        "canonical_name": None,
                        "mention_count": None,
                        "first_seen": _TIMESTAMP,
                        "last_seen": _TIMESTAMP,
                        "metadata": None,
                    }
                )
            ),
            "total": None,
            "limit": None,
            "offset": None,
        }
    ),
    # Hindsight 1.3 entity co-occurrence graph. Labels keep the full scan.
    "entity_graph": ResponseObject(
        {
            "nodes": ResponseArray(
                ResponseObject(
                    {
                        "data": ResponseObject(
                            {
                                "id": _UUID,
                                "label": None,
                                "mentionCount": None,
                                "color": _literal("#42a5f5"),
                            }
                        )
                    }
                )
            ),
            "edges": ResponseArray(
                ResponseObject(
                    {
                        "data": ResponseObject(
                            {
                                "id": ResponseScalar(
                                    _entity_edge_id,
                                    scan_directly=True,
                                    parts=lambda value: (value[:36], value[37:]),
                                ),
                                "source": _UUID,
                                "target": _UUID,
                                "linkType": _literal("cooccurrence"),
                                "weight": None,
                                "color": _literal("#ffd700"),
                                "lineStyle": _literal("solid"),
                                "lastCooccurred": _TIMESTAMP,
                            }
                        )
                    }
                )
            ),
            "total_entities": None,
            "total_edges": None,
            "limit": None,
        }
    ),
    "graph": ResponseObject(
        {
            "nodes": ResponseArray(ResponseObject({"data": _GRAPH_NODE})),
            "edges": ResponseArray(ResponseObject({"data": _GRAPH_EDGE})),
            "table_rows": ResponseArray(
                ResponseObject(
                    {
                        **_MEMORY_FIELDS,
                        # Hindsight 1.3 emits these placeholders for missing table values.
                        "date": ResponseScalar(lambda value: value == "N/A" or _timestamp(value)),
                        "context": _literal("N/A"),
                        "created_at": _TIMESTAMP,
                    }
                )
            ),
            "total_units": None,
            "limit": None,
        }
    ),
    "memory_list": ResponseObject(
        {"items": ResponseArray(_MEMORY_LIST_ITEM), "total": None, "limit": None, "offset": None}
    ),
    "operation": _OPERATION_READ,
    # Hindsight 1.3 retain acknowledgment. Unknown fields keep the full scan.
    "retain": ResponseObject(
        {
            "success": None,
            "bank_id": None,
            "items_count": _COUNT,
            "async": None,
            "operation_id": _UUID,
            "operation_ids": ResponseArray(_UUID),
            "usage": ResponseObject(
                {"input_tokens": _COUNT, "output_tokens": _COUNT, "total_tokens": _COUNT}
            ),
        }
    ),
    # Hindsight 1.3 bank summary. Names and quoted text keep the full scan.
    "summary": ResponseObject(
        {
            "bank_id": None,
            "start_date": _TIMESTAMP,
            "end_date": _TIMESTAMP,
            "hours": ResponseArray(
                ResponseObject(
                    {"time": _TIMESTAMP, "world": None, "experience": None, "observation": None}
                )
            ),
            "documents": None,
            "harnesses": ResponseArray(_COUNTED_NAME),
            "entities": ResponseArray(_COUNTED_NAME),
            "strongest_observation": _QUOTED_MEMORY,
            "first_memory": _QUOTED_MEMORY,
        }
    ),
    "operations": ResponseObject(
        {
            "bank_id": None,
            "operations": ResponseArray(_OPERATION),
            "total": None,
            "limit": None,
            "offset": None,
        }
    ),
}
