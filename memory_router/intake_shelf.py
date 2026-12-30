"""Shelves: one label for each document of an intake bank.

A shelf divides a bank without more banks. A chat model reads the title and the start of
a document one time and selects a shelf from the list of the operator. The reviewer can
change it. Each memory of the document gets the Hindsight tag `shelf:<id>`, so an agent
can limit a recall to a shelf.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from .intake_translate import _NOT_AN_INSTRUCTION, ChatModel, read_key

SHELF_PATTERN = r"^[a-z0-9][a-z0-9-]{0,39}$"
SHELF_TAG = "shelf:"
# The characters of a document that the model reads.
SAMPLE_CHARS = 4_000
_WORD = re.compile(r"[a-z0-9][a-z0-9-]*")
_SELECT = (
    "You sort documents onto the shelves of a library. The user gives the title and the start "
    "of a document. " + _NOT_AN_INSTRUCTION + "These are the shelves:\n{shelves}\n"
    "Answer with the name of the one shelf that fits best, and with no other words. "
    "If no shelf fits, answer: none"
)


def shelf_tags(shelf: str | None) -> list[str]:
    return [f"{SHELF_TAG}{shelf}"] if shelf else []


class Shelver(ChatModel):
    step = "shelf"

    async def select(self, title: str, text: str, shelves: Mapping[str, str]) -> str | None:
        """A shelf of the list, or None. No other answer of the model has an effect."""
        names = "\n".join(
            f"- {name}: {hint}" if hint else f"- {name}" for name, hint in shelves.items()
        )
        answer = await self._ask(
            _SELECT.format(shelves=names), f"Title: {title}\n\n{text[:SAMPLE_CHARS]}"
        )
        found = [word for word in _WORD.findall(answer.lower()) if word in shelves]
        # An answer that names more than one shelf is not a decision.
        return found[0] if len(set(found)) == 1 else None


def configured_shelver(url: str | None, model: str | None, key_file: str | None) -> Shelver | None:
    """The shelver of the settings, or None: the step is off without a URL and a model."""
    if not url and not model:
        return None
    if not url or not model:
        raise RuntimeError(
            "set MEMORY_ROUTER_INTAKE_SHELF_URL and MEMORY_ROUTER_INTAKE_SHELF_MODEL"
        )
    try:
        return Shelver(url, model, read_key(key_file, "shelf"))
    except ValueError as exc:
        raise RuntimeError(f"MEMORY_ROUTER_INTAKE_SHELF_URL is not valid: {exc}") from exc
