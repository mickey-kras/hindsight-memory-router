from __future__ import annotations

import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from .canonical import canonical_json, sha256_hex

ORDER_INSENSITIVE_ARRAY_KEYS = {"document_tags", "tags", "types"}


@dataclass(frozen=True)
class TextShape:
    text_length_bucket: int
    token_count_bucket: int


def request_dedupe_key(kind: str, writer_id: str | None, target: str | None, payload: Any) -> str:
    return sha256_hex(
        canonical_json(
            {
                "kind": kind,
                "writer_id": writer_id,
                "target": target,
                "payload": payload,
            }
        )
    )


def replacement_document_id(items: Sequence[Mapping[str, object]]) -> str | None:
    document_id: object = items[0].get("document_id") if items else None
    if (
        isinstance(document_id, str)
        and document_id
        and all(
            item.get("document_id") == document_id and item.get("update_mode") in (None, "replace")
            for item in items
        )
    ):
        return document_id
    return None


def security_event_dedupe_key(method: str, path: str, client: str | None = None) -> str:
    identity = {"method": method, "path": path}
    return canonical_json(identity if client is None else {**identity, "client": client})


def security_event_identity(input_: dict[str, Any]) -> str:
    return "security-event:" + sha256_hex(
        canonical_json(
            {
                "writer_id": input_.get("writerId"),
                "bank_id": input_.get("bankId"),
                "source": input_.get("source"),
                "reason": input_["reason"],
                "identity": input_.get("dedupeKey"),
                "payload": input_["payload"] if not input_.get("dedupeKey") else None,
            }
        )
    )


def request_family_identity(
    kind: str, reason: str, writer_id: str | None, payload: Any
) -> tuple[str, str] | None:
    if kind not in {"retain_request", "recall_request"}:
        return None
    scope_owner = "unknown-writer" if reason == "unknown_writer" else writer_id or "anonymous"
    base = {"kind": kind, "reason": reason}
    normalized = sha256_hex(canonical_json({**base, "payload": _normalize(payload)}))
    structural = sha256_hex(canonical_json({**base, "payload": _shape(payload)}))
    return f"{kind}:{reason}:{scope_owner}", sha256_hex(f"{normalized}:{structural}")


def _normalize(value: Any, key: str | None = None) -> Any:
    if isinstance(value, str):
        return " ".join(unicodedata.normalize("NFKC", value).strip().casefold().split())
    if isinstance(value, list):
        result = [_normalize(item) for item in value]
        return sorted(result, key=canonical_json) if key in ORDER_INSENSITIVE_ARRAY_KEYS else result
    if isinstance(value, dict):
        return {entry_key: _normalize(entry, entry_key) for entry_key, entry in value.items()}
    return value


def _shape(value: Any, key: str | None = None) -> Any:
    if isinstance(value, str):
        normalized = " ".join(unicodedata.normalize("NFKC", value).strip().casefold().split())
        tokens = 0 if not normalized else len(normalized.split())
        return asdict(TextShape(len(normalized) // 32, tokens // 4))
    if isinstance(value, list):
        result = [_shape(item) for item in value]
        return sorted(result, key=canonical_json) if key in ORDER_INSENSITIVE_ARRAY_KEYS else result
    if isinstance(value, dict):
        return {entry_key: _shape(entry, entry_key) for entry_key, entry in value.items()}
    if value is None:
        return "object"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    return type(value).__name__


def document_fields(
    writer_id: str, bank: str | None, identity_mode: str, items: Sequence[Mapping[str, object]]
) -> dict[str, object]:
    """The document that a retain writes, for a hold to record.

    A retain with one document across its items names it with a document key. A
    retain that replaces the whole document also supersedes older holds of it.
    """
    document_id = items[0].get("document_id") if items else None
    if (
        bank is None
        or not isinstance(document_id, str)
        or not document_id
        or any(item.get("document_id") != document_id for item in items)
    ):
        return {}
    key = request_dedupe_key(
        "retain_document",
        writer_id,
        bank,
        {"document_id": document_id, "identity_mode": identity_mode},
    )
    return {"documentKey": key, "fullDocument": replacement_document_id(items) is not None}
