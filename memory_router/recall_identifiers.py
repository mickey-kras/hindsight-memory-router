from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from .security_provenance import ReviewedText

# Hindsight returns UUID identifiers in recall responses. Their digit groups,
# alone or joined with neighboring fields, can form Luhn-valid card numbers.
# Boundaries keep a UUID shape inside a longer token, such as a card number
# followed by UUID-like groups, from masking that token's digits.
_UUID = re.compile(
    r"(?<![0-9A-Fa-f-])[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}(?![0-9A-Fa-f-])"
)
_DIGIT = re.compile(r"\d")


def mask_uuids(value: str) -> str:
    """The value with the digits of each generated UUID masked."""
    return _UUID.sub(lambda match: _DIGIT.sub("x", match.group(0)), value)


def mask_recall_identifiers(
    fields: Iterable[tuple[str, str, bool]],
) -> Iterator[tuple[str, str, bool]]:
    for key, value, is_key in fields:
        masked = mask_uuids(value)
        if masked != value and isinstance(value, ReviewedText):
            # Same-length replacement keeps per-character review provenance aligned.
            masked = ReviewedText(masked, value.trusted)
        yield key, (masked if masked != value else value), is_key
