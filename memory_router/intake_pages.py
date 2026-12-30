"""The pages of an intake document for the console, encrypted at rest.

The review converts a file one time and stores its pages here, so the console opens a
large book without a new conversion. Each batch of pages is encrypted to the intake key
and bound to its document and its position, like the stored translation.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Iterable, Sequence
from itertools import accumulate
from typing import Any

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as Recipient

from .db import Database, Tx
from .intake_convert import PAGE_BREAK, ConversionError
from .intake_envelope import EnvelopeError, open_stored, seal_stored

# The length of a page for a format that has no pages of its own.
PAGE_CHARS = 3_000
# The pages in one encrypted batch: the console reads one batch for a page.
BATCH_PAGES = 20
# The batch that holds the preview and the excerpts.
_SUMMARY = -1


def _page_end(text: str, start: int) -> int:
    """Prefer the end of a paragraph, then of a line, then of a word."""
    end = start + PAGE_CHARS
    if end < len(text):
        for mark in ("\n\n", "\n", " "):
            found = text.rfind(mark, start + PAGE_CHARS // 2, end)
            if found != -1:
                return found + len(mark)
    return end


def split_pages(text: str, sizes: Sequence[int]) -> list[str]:
    """The pages of the file, or pages of about PAGE_CHARS characters."""
    if sizes and sum(sizes) + len(PAGE_BREAK) * (len(sizes) - 1) == len(text):
        pages, start = [], 0
        for size in sizes:
            pages.append(text[start : start + size])
            start += size + len(PAGE_BREAK)
        return pages
    pages, start = [], 0
    while start < len(text):
        end = _page_end(text, start)
        if page := text[start:end].strip():
            pages.append(page)
        start = end
    return pages


def _letters(text: str) -> int:
    return sum(map(len, text.split()))


def _pages_at(counts: Iterable[int], pages: Sequence[str]) -> list[int]:
    """The page, counted from 1, of each ascending count of characters that are not space.

    The chunks and the pages differ only in white space, so this count gives a place in both.
    """
    ends = list(accumulate(map(_letters, pages)))
    found, index = [], 0
    for count in counts:
        while index < len(ends) - 1 and ends[index] <= count:
            index += 1
        found.append(index + 1)
    return found


def chunk_pages(chunks: Sequence[str], pages: Sequence[str]) -> list[int]:
    """The page on which each chunk starts."""
    return _pages_at(accumulate(map(_letters, chunks[:-1]), initial=0), pages)


def heading_pages(
    text: str, contents: Sequence[tuple[str, int]], pages: Sequence[str]
) -> list[dict[str, Any]]:
    """The headings with their pages, for the contents list of the console."""
    ordered = sorted(contents, key=lambda heading: heading[1])
    counts, total, start = [], 0, 0
    for _, offset in ordered:
        total += _letters(text[start:offset])
        start = offset
        counts.append(total)
    return [
        {"title": title, "page": page}
        for (title, _), page in zip(ordered, _pages_at(counts, pages), strict=True)
    ]


def _key(document_id: str, batch: int) -> str:
    return f"{document_id}#pages:{batch}"


def seal_pages(
    document_id: str, pages: Sequence[str], summary: dict[str, Any], key: Recipient
) -> list[tuple[int, str]]:
    """The encrypted batches of a document."""
    batches: list[tuple[int, Any]] = [(_SUMMARY, summary)]
    for start in range(0, len(pages), BATCH_PAGES):
        batches.append((start // BATCH_PAGES, list(pages[start : start + BATCH_PAGES])))
    public = key.public_key()
    return [
        (
            batch,
            base64.b64encode(
                seal_stored(json.dumps(value).encode(), _key(document_id, batch), public)
            ).decode("ascii"),
        )
        for batch, value in batches
    ]


async def store_pages(tx: Tx, document_id: str, sealed: Sequence[tuple[int, str]]) -> None:
    await drop_pages(tx, document_id)
    for batch, envelope in sealed:
        await tx.execute(
            "INSERT INTO intake_pages(document_id, batch, envelope) VALUES(?,?,?)",
            (document_id, batch, envelope),
        )


async def drop_pages(tx: Tx, document_id: str) -> None:
    await tx.execute("DELETE FROM intake_pages WHERE document_id=?", (document_id,))


async def _read(db: Database, document_id: str, batch: int, key: Recipient) -> Any:
    async with db.transaction() as tx:
        row = await tx.fetchone(
            "SELECT envelope FROM intake_pages WHERE document_id=? AND batch=?",
            (document_id, batch),
        )
    if row is None:
        return None
    try:
        data = open_stored(base64.b64decode(row["envelope"]), _key(document_id, batch), key)
    except EnvelopeError as exc:
        raise ConversionError(str(exc)) from exc
    return json.loads(data)


async def read_summary(db: Database, document_id: str, key: Recipient) -> dict[str, Any] | None:
    summary: dict[str, Any] | None = await _read(db, document_id, _SUMMARY, key)
    return summary


async def read_page(db: Database, document_id: str, number: int, key: Recipient) -> str | None:
    """The text of one page, counted from 1, or None."""
    pages = await _read(db, document_id, (number - 1) // BATCH_PAGES, key)
    index = (number - 1) % BATCH_PAGES
    return str(pages[index]) if pages is not None and index < len(pages) else None
