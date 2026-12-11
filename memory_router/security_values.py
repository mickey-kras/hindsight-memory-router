from __future__ import annotations

import math
from collections.abc import Iterable, Iterator

from . import security_provenance
from .facade_response_structure import (
    FacadeCompositeIdentifier,
    FacadeIdentifier,
    FacadeStructuralField,
    ResponseArray,
    ResponseObject,
    ResponseScalar,
    ResponseShape,
)
from .recall_structure import StructuralKey
from .security_provenance import _ReviewedNumber


class _IsolatedNumber(str):
    """A JSON numeric scalar scanned directly, without text reassembly."""


type _ScanNode = tuple[object, str, bool, ResponseShape | None]


def _walk_strings(
    value: object,
    path: str,
    *,
    is_key: bool = False,
    include_numbers: bool = False,
    isolated_numbers: bool = False,
    integral_fractions: bool = False,
    shape: ResponseShape | None = None,
) -> Iterator[tuple[str, str, bool]]:
    stack: list[Iterator[_ScanNode]] = [iter(((value, path, is_key, shape),))]
    while stack:
        try:
            current, current_path, current_is_key, current_shape = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        if current_is_key and isinstance(current, StructuralKey):
            continue
        current = _typed_scalar(current, current_shape)
        spellings = _leaf_spellings(current, include_numbers, isolated_numbers, integral_fractions)
        if spellings is None:
            stack.append(_walk_children(current, current_path, current_shape))
            continue
        for spelling in spellings:
            yield current_path, spelling, current_is_key


def _leaf_spellings(
    value: object, include_numbers: bool, isolated_numbers: bool, integral_fractions: bool
) -> Iterable[str] | None:
    if isinstance(value, _ReviewedNumber):
        return [
            security_provenance.ReviewedText(spelling, value.origin)
            for spelling in _numeric_spellings(value.value, integral_fractions)
        ]
    if isinstance(value, FacadeCompositeIdentifier):
        return value
    if isinstance(value, str):
        return (value,)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if include_numbers:
        return _numeric_spellings(value, integral_fractions)
    if isolated_numbers:
        return (_isolated_numeric_spelling(value),)
    return None


def _isolated_numeric_spelling(value: int | float) -> _IsolatedNumber:
    # A fraction must not become a card number without its decimal point. Empty fields still count.
    integral = isinstance(value, int) or (math.isfinite(value) and value.is_integer())
    return _IsolatedNumber(str(int(value)) if integral else "")


def _numeric_spellings(value: int | float, integral_fractions: bool = False) -> Iterator[str]:
    if integral_fractions and isinstance(value, float) and not value.is_integer():
        # Recall scores are fractions: scan the integral part, not the decimal digits.
        yield str(int(value)) if math.isfinite(value) else str(value)
        return
    original = str(value)
    yield original
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        # A finite Python float has at most 309 decimal integer digits.
        # Keep the original spelling; each alternate consumes the same budgets.
        decimal = str(int(value))
        if decimal != original:
            yield decimal


def _typed_scalar(value: object, shape: ResponseShape | None) -> object:
    if (
        isinstance(value, int)
        and not isinstance(value, bool)
        and isinstance(shape, ResponseScalar)
        and shape.matches(value)
    ):
        # A count at a fixed position gets its direct scan, without joining its neighbours.
        return _isolated_numeric_spelling(value)
    if not (isinstance(value, str) and isinstance(shape, ResponseScalar) and shape.matches(value)):
        return value
    if not shape.scan_directly:
        return FacadeStructuralField(value)
    if shape.parts is not None:
        return FacadeCompositeIdentifier(FacadeIdentifier(part) for part in shape.parts(value))
    return FacadeIdentifier(value)


def _walk_children(value: object, path: str, shape: ResponseShape | None) -> Iterator[_ScanNode]:
    if isinstance(value, list):
        yield from _list_children(value, path, shape)
    elif isinstance(value, dict):
        yield from _dict_children(value, path, shape)


def _list_children(
    value: list[object], path: str, shape: ResponseShape | None
) -> Iterator[_ScanNode]:
    item_shape = shape.item if isinstance(shape, ResponseArray) else None
    for index, entry in enumerate(value):
        yield entry, f"{path}.{index}", False, item_shape


def _dict_children(
    value: dict[object, object], path: str, shape: ResponseShape | None
) -> Iterator[_ScanNode]:
    fields = shape.fields if isinstance(shape, ResponseObject) else {}
    for key, entry in value.items():
        if not isinstance(key, str):
            # Response shapes name string keys only.
            yield entry, path, False, None
            continue
        child = f"{path}.{key}"
        yield FacadeStructuralField(key) if key in fields else key, child, True, None
        yield entry, child, False, fields.get(key)
