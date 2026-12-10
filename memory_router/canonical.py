from __future__ import annotations

import asyncio
import hashlib
import math
from typing import Any

import rfc8785

from .unicode_security import remove_hidden_characters

_MAX_SAFE_INTEGER = (1 << 53) - 1
_JSON_VALUES_ONLY = "value must contain JSON values only"


def canonical_json(value: Any) -> str:
    try:
        return rfc8785.dumps(_rfc8785_safe(value)).decode("utf-8")
    except (
        rfc8785.CanonicalizationError,
        TypeError,
        ValueError,
        OverflowError,
    ) as exc:
        raise ValueError(_JSON_VALUES_ONLY) from exc


def _rfc8785_safe(value: Any) -> Any:
    match value:
        case None | bool():
            return value
        case str():
            value.encode("utf-8", errors="strict")
            return value
        case int():
            if not -_MAX_SAFE_INTEGER <= value <= _MAX_SAFE_INTEGER:
                raise ValueError("non-finite JSON number")
            return value
        case float():
            if not math.isfinite(value):
                raise ValueError("non-finite JSON number")
            return value
        case list():
            return [_rfc8785_safe(entry) for entry in value]
        case dict():
            if any(not isinstance(key, str) for key in value):
                raise ValueError(_JSON_VALUES_ONLY)
            return {key: _rfc8785_safe(entry) for key, entry in value.items()}
        case _:
            raise ValueError(_JSON_VALUES_ONLY)


def reject_json_constant(value: str) -> None:
    """json.loads parse_constant hook: NaN and Infinity are not JSON."""
    raise ValueError(f"non-finite JSON number is not allowed: {value}")


def clean_json(value: Any) -> Any:
    """Return the JSON value with hidden characters removed from each string and key.

    Call this after the depth check. A key that would collide after the removal stays
    as it is, and the scan then reports it.
    """
    match value:
        case str():
            return remove_hidden_characters(value)
        case list():
            return [clean_json(entry) for entry in value]
        case dict():
            cleaned: dict[Any, Any] = {}
            for key, entry in value.items():
                name = remove_hidden_characters(key) if isinstance(key, str) else key
                if name != key and (name in cleaned or name in value):
                    name = key
                cleaned[name] = clean_json(entry)
            return cleaned
        case _:
            return value


# A larger body is cleaned in a thread, so the event loop continues to serve requests.
_INLINE_CLEAN_BYTES = 64 * 1024


async def clean_json_body(value: Any, size: int) -> Any:
    """Clean a parsed JSON body of the given encoded size."""
    if size <= _INLINE_CLEAN_BYTES:
        return clean_json(value)
    return await asyncio.to_thread(clean_json, value)


def assert_json_depth(value: Any, *, max_depth: int) -> None:
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("JSON nesting depth exceeds limit")
        if isinstance(current, dict):
            stack.extend((entry, depth + 1) for entry in current.values())
        elif isinstance(current, list):
            stack.extend((entry, depth + 1) for entry in current)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
