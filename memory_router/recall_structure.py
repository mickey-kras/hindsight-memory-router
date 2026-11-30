"""Scan views for the values that Hindsight generates in a recall response.

Only fixed schema positions qualify, and only when the value has the exact
generated form. Free text, map keys and unknown positions stay fully scanned.
"""

from __future__ import annotations

import math

from .openclaw_contracts import _generated_uuid

_RESULT_IDENTIFIER_FIELDS = ("id", "document_id")
# A larger float can hold a complete card number in its integral digits.
_MAX_NEUTRAL_TRACE_FLOAT = 10**12
_MAX_TRACE_DEPTH = 64


def _neutral(value: str) -> str:
    # Keep the field and byte budgets. The placeholder has no digit and matches no rule.
    # Like the identifier, it stays in the Base64 alphabet, so split-Base64 reassembly
    # still counts it as a field to skip. It decodes to invalid UTF-8, so a join that
    # contains it is never a candidate.
    return "x" * len(value)


def _identifier(value: object) -> object:
    return _neutral(value) if isinstance(value, str) and _generated_uuid(value) else value


def _chunk_identifier(value: object) -> object:
    # Hindsight joins bank, document and index with underscores. Bank ids and
    # caller-supplied document ids are not generated values.
    if not isinstance(value, str):
        return value
    if _generated_uuid(value):
        return _neutral(value)
    parts = value.rsplit("_", 2)
    if (
        len(parts) != 3
        or not (parts[2].isascii() and parts[2].isdigit())
        or not _generated_uuid(parts[1])
    ):
        return value
    return f"{parts[0]}_{_neutral(parts[1])}_{parts[2]}"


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
        # One empty field keeps the accounting of the one numeric spelling.
        return "" if neutral else value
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
    Trace scores change only for a scan that reads numbers. A scan that skips
    numbers must not gain fields.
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
