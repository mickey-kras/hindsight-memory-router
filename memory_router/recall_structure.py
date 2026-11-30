"""Scan views for the structure that Hindsight generates in a recall response.

Only fixed schema positions qualify, and only when the value has the exact
generated form. Structure is not content, so it uses no scan field. Free text,
map keys and unknown positions stay fully scanned.
"""

from __future__ import annotations

import math

from .openclaw_contracts import _generated_uuid

_RESULT_IDENTIFIER_FIELDS = ("id", "document_id")
# A larger float can hold a complete card number in its integral digits.
_MAX_NEUTRAL_TRACE_FLOAT = 10**12
_MAX_TRACE_DEPTH = 64


def _identifier(value: object) -> object:
    # A null value yields no scan field.
    return None if isinstance(value, str) and _generated_uuid(value) else value


def _chunk_identifier(value: object) -> object:
    # Hindsight joins bank, document and index with underscores. Bank ids and
    # caller-supplied document ids are not generated values.
    if not isinstance(value, str):
        return value
    if _generated_uuid(value):
        return None
    parts = value.rsplit("_", 2)
    if (
        len(parts) != 3
        or not (parts[2].isascii() and parts[2].isdigit())
        or not _generated_uuid(parts[1])
    ):
        return value
    # The bank and index stay content. The placeholder has no digit and matches no rule.
    # It stays in the Base64 alphabet and decodes to invalid UTF-8, so split-Base64
    # reassembly never joins the bank and index parts across it.
    return f"{parts[0]}_{'x' * len(parts[1])}_{parts[2]}"


def _with_changes(value: dict[str, object], changes: dict[str, object]) -> dict[str, object]:
    return {**value, **changes} if changes else value


def result_scan_view(result: object) -> object:
    """Neutralize generated identifiers of one recall result."""
    if not isinstance(result, dict):
        return result
    changes: dict[str, object] = {}
    for key in _RESULT_IDENTIFIER_FIELDS:
        if key in result and (projected := _identifier(result[key])) is not result[key]:
            changes[key] = projected
    if (
        "chunk_id" in result
        and (projected := _chunk_identifier(result["chunk_id"])) is not result["chunk_id"]
    ):
        changes["chunk_id"] = projected
    sources = result.get("source_fact_ids")
    if isinstance(sources, list) and any(_identifier(entry) is not entry for entry in sources):
        changes["source_fact_ids"] = [_identifier(entry) for entry in sources]
    return _with_changes(result, changes)


def _entry_view(entry: object, key: str, *, chunk: bool = False) -> object:
    if not isinstance(entry, dict) or key not in entry:
        return entry
    projected = _chunk_identifier(entry[key]) if chunk else _identifier(entry[key])
    return entry if projected is entry[key] else {**entry, key: projected}


def _trace_view(value: object, depth: int = 0) -> object:
    if isinstance(value, float):
        neutral = (
            math.isfinite(value)
            and not value.is_integer()
            and abs(value) < _MAX_NEUTRAL_TRACE_FLOAT
        )
        return None if neutral else value
    if depth >= _MAX_TRACE_DEPTH:
        return value
    if isinstance(value, dict):
        return {key: _trace_view(entry, depth + 1) for key, entry in value.items()}
    if isinstance(value, list):
        return [_trace_view(entry, depth + 1) for entry in value]
    return value


def response_scan_view(
    response: dict[str, object], *, include_numbers: bool = False
) -> dict[str, object]:
    """Neutralize generated identifiers of a recall response.

    The same view applies to one supplemental entry wrapped in its field name.
    Trace scores change only for a scan that reads numbers.
    """
    changes: dict[str, object] = {}
    results = response.get("results")
    if isinstance(results, list):
        changes["results"] = [result_scan_view(result) for result in results]
    entities = response.get("entities")
    if isinstance(entities, dict):
        changes["entities"] = {
            key: _entry_view(entry, "entity_id") for key, entry in entities.items()
        }
    chunks = response.get("chunks")
    if isinstance(chunks, dict):
        changes["chunks"] = {
            key: _entry_view(entry, "id", chunk=True) for key, entry in chunks.items()
        }
    source_facts = response.get("source_facts")
    if isinstance(source_facts, dict):
        changes["source_facts"] = {
            key: result_scan_view(entry) for key, entry in source_facts.items()
        }
    if include_numbers and isinstance(response.get("trace"), dict):
        changes["trace"] = _trace_view(response["trace"])
    return _with_changes(response, changes)


class StructuralKey(str):
    """A fixed schema key name. The recall response scan does not read it as content."""


_RESPONSE_KEYS = frozenset(
    {"results", "entities", "chunks", "source_facts", "trace", "partial", "failed_banks"}
)
_SCORE_KEYS = frozenset({"final", "reranker", "semantic", "keyword"})
_RESULT_KEYS = frozenset(
    {
        "id",
        "text",
        "type",
        "entities",
        "context",
        "occurred_start",
        "occurred_end",
        "mentioned_at",
        "document_id",
        "metadata",
        "chunk_id",
        "tags",
        "source_fact_ids",
        "proof_count",
        "scores",
        "attachments",
    }
)
_ENTITY_KEYS = frozenset({"entity_id", "canonical_name", "observations"})
_OBSERVATION_KEYS = frozenset({"text", "mentioned_at"})
_CHUNK_KEYS = frozenset({"id", "text", "chunk_index", "truncated", "attachments"})


def _structural_keys(value: object, names: frozenset[str]) -> object:
    # Only the key object changes. A key outside the fixed schema stays content.
    if not isinstance(value, dict):
        return value
    return {
        StructuralKey(key) if isinstance(key, str) and key in names else key: entry
        for key, entry in value.items()
    }


def _result_keys_view(result: object) -> object:
    view = _structural_keys(result, _RESULT_KEYS)
    if isinstance(view, dict) and "scores" in view:
        view["scores"] = _structural_keys(view["scores"], _SCORE_KEYS)
    return view


def _entity_keys_view(entity: object) -> object:
    view = _structural_keys(entity, _ENTITY_KEYS)
    if isinstance(view, dict):
        observations = view.get("observations")
        if isinstance(observations, list):
            view["observations"] = [
                _structural_keys(entry, _OBSERVATION_KEYS) for entry in observations
            ]
    return view


def response_keys_view(response: dict[str, object]) -> dict[str, object]:
    """Mark the fixed Hindsight key names of a recall response as structure.

    Map keys, metadata keys, trace keys and unknown keys keep the full scan.
    """
    view = dict(response)
    results = view.get("results")
    if isinstance(results, list):
        view["results"] = [_result_keys_view(result) for result in results]
    maps = (
        ("entities", _entity_keys_view),
        ("chunks", lambda entry: _structural_keys(entry, _CHUNK_KEYS)),
        ("source_facts", _result_keys_view),
    )
    for field, entry_view in maps:
        entries = view.get(field)
        if isinstance(entries, dict):
            view[field] = {key: entry_view(entry) for key, entry in entries.items()}
    structural = _structural_keys(view, _RESPONSE_KEYS)
    return structural if isinstance(structural, dict) else view
