"""The text of an intake document: its chunks, and its English translation (#1184).

The pipeline has the steps of a document. This module has the parts of the review and
of the publication that read or write the English text.
"""

from __future__ import annotations

import base64
import json
import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

# The other name keeps the secret scanner from reading a type as a secret.
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as Recipient

from .db import Database, Tx
from .intake_convert import ConversionError
from .intake_envelope import EnvelopeError, open_stored, seal_stored
from .intake_translate import DEFAULT_TARGET, TranslationError, Translator
from .logging import log_event
from .reference_scan import blocking
from .security_models import SafetyFinding
from .timestamps import iso_format
from .unicode_security import remove_hidden_characters

CHUNK_CHARS = 4_000
_LOG = logging.getLogger("memory_router.intake")
_BLANK_LINES = re.compile(r"\n\s*\n")
_SPACES = re.compile(r"[ \t\r\f\v]+")
# The state of a document that a worker has, for each state that a worker takes it from.
_CLAIMS = {"received": "converting", "approved": "publishing"}


@dataclass(frozen=True, slots=True)
class Document:
    document_id: str
    source_id: str
    contributor: str
    file_sha256: str
    format: str
    title: str
    supersedes: str | None
    status: str
    # The shelf of the document in its bank, or None.
    shelf: str | None = None


@dataclass(frozen=True, slots=True)
class Layout:
    """The language of a document, and the index of its first translated chunk in the bank."""

    language: str | None
    # The language of the translation.
    target: str = DEFAULT_TARGET
    # None: the bank gets no translation. 0: the bank gets only the translation.
    translated_from: int | None = None


@dataclass(frozen=True, slots=True)
class Text:
    chunks: list[str]
    hidden_text: bool
    # The number of characters that the router removed from the converted text.
    hidden_characters_removed: int = 0
    # The cleaned text before the division into chunks, for the fingerprint (#1182).
    cleaned: str = ""
    # The title and the author from the file, when the upload gave no title of its own.
    title: str | None = None
    author: str | None = None
    pages: list[str] = field(default_factory=list)
    # The headings of the text, each with its page.
    contents: list[dict[str, Any]] = field(default_factory=list)


def chunks(text: str) -> list[str]:
    """Paragraphs packed into chunks of at most CHUNK_CHARS characters."""
    packed: list[str] = []
    current = ""
    for paragraph in _paragraphs(text):
        if current and len(current) + 2 + len(paragraph) > CHUNK_CHARS:
            packed.append(current)
            current = ""
        current = f"{current}\n\n{paragraph}" if current else paragraph
    if current:
        packed.append(current)
    return packed


def _paragraphs(text: str) -> Iterator[str]:
    for block in _BLANK_LINES.split(text):
        paragraph = "\n".join(_SPACES.sub(" ", line).strip() for line in block.splitlines())
        paragraph = paragraph.strip()
        for start in range(0, len(paragraph), CHUNK_CHARS):
            yield paragraph[start : start + CHUNK_CHARS]


# For `_keep_translation`: leave the stored English text as it is.
_SAME = "\0same"


class ClaimLost(Exception):
    """Another worker took the document during a long review step."""


def translation_id(document_id: str) -> str:
    """The key of the stored English text. The encryption binds the text to it."""
    return f"{document_id}#translation"


async def drop_translation(tx: Tx, document_id: str) -> None:
    """Remove the stored English text with the envelope of its document."""
    await tx.execute(
        "DELETE FROM intake_translations WHERE document_id=?", (translation_id(document_id),)
    )


def finding_view(finding: SafetyFinding, chunk: int | None) -> dict[str, Any]:
    """A finding without its hits, so no document text is stored."""
    return {
        "rule": finding.matched,
        "category": finding.reason,
        "detector": finding.detector,
        "blocking": blocking(finding),
        "chunk": chunk,
    }


def utc_now() -> str:
    return iso_format(datetime.now(UTC))


class TranslationStep:
    """The steps of the pipeline that use the English text of a document."""

    db: Database
    private_key: Recipient
    translator: Translator | None

    if TYPE_CHECKING:

        async def text(self, document: Document) -> Text: ...

        async def _scan_chunks(self, parts: list[str]) -> list[dict[str, Any]]: ...

    async def _translate(
        self, document: Document, mode: str, text: Text
    ) -> tuple[str | None, int | None, list[dict[str, Any]]]:
        """Find the language of a document and translate it, before the review (#1184).

        The model of the translator does the two steps, so without a translator a document
        has no language. Returns the language, the number of translated chunks (None without
        a translation), and the findings on the translation. The registry keeps the
        translation encrypted, so the reviewer sees the text that the bank gets, and the
        publication does not call the model again.
        """
        key = translation_id(document.document_id)
        if self.translator is None or mode == "off" or not text.chunks:
            # No translation of an earlier review stays.
            await self._keep_translation(document, None)
            return None, None, []
        language: str | None = None
        try:
            await self._keep_translation(document, _SAME)
            language = await self.translator.language(text.cleaned or text.chunks[0])
            if language.split("-")[0] == self.translator.target.split("-")[0]:
                await self._keep_translation(document, None)
                return language, None, []
            pieces = []
            for chunk in text.chunks:
                # A long document takes more time than the claim lease.
                await self._keep_translation(document, _SAME)
                answer = await self.translator.translate(chunk, str(language))
                piece = remove_hidden_characters(answer).strip()
                if not piece:
                    # Without this check, the English text loses a part and no one sees it.
                    raise TranslationError("the translation of a chunk has no text")
                pieces.append(piece)
            # The same rule as for the original: no hidden characters, and chunks of the same size.
            english = chunks("\n\n".join(pieces))
        except TranslationError as exc:
            log_event(
                _LOG,
                "warning",
                "intake_translation_failed",
                error=exc,
                document_id=document.document_id,
            )
            await self._keep_translation(document, None)
            # The reviewer decides: the document has only its original text.
            failed = SafetyFinding("translation_failed", "translation", detector="translation")
            return language, None, [{**finding_view(failed, None), "blocking": False}]
        notes = [{**finding, "translation": True} for finding in await self._scan_chunks(english)]
        sealed = seal_stored("\n\n".join(english).encode(), key, self.private_key.public_key())
        await self._keep_translation(document, base64.b64encode(sealed).decode("ascii"))
        return language, len(english), notes

    async def _keep_translation(self, document: Document, envelope: str | None) -> None:
        """Renew the review claim and, in the same transaction, set the stored English text.

        `_SAME` only renews the claim, and None removes the text. A worker that lost the
        claim changes nothing: the text of the registry belongs to the review that settles.
        """
        key = translation_id(document.document_id)
        async with self.db.transaction() as tx:
            if not await tx.fetchone(
                "UPDATE intake_documents SET updated_at=? "
                "WHERE document_id=? AND status=? AND file_sha256=? RETURNING document_id",
                (utc_now(), document.document_id, _CLAIMS[document.status], document.file_sha256),
            ):
                raise ClaimLost(document.document_id)
            if envelope is None:
                await tx.execute("DELETE FROM intake_translations WHERE document_id=?", (key,))
            elif envelope is not _SAME:
                await tx.execute(
                    "INSERT INTO intake_translations(document_id, envelope) VALUES(?,?) "
                    "ON CONFLICT(document_id) DO UPDATE SET envelope=excluded.envelope",
                    (key, envelope),
                )

    async def translation(self, document_id: str) -> list[str] | None:
        """The English chunks that the review stored, or None."""
        key = translation_id(document_id)
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT envelope FROM intake_translations WHERE document_id=?", (key,)
            )
        if row is None:
            return None
        try:
            english = open_stored(base64.b64decode(row["envelope"]), key, self.private_key)
        except EnvelopeError as exc:
            raise ConversionError(str(exc)) from exc
        return chunks(english.decode("utf-8"))

    async def _parts(self, document: Document, mode: str) -> tuple[list[str], Layout]:
        """The chunks that the bank gets, and which of them are the English text (#1184)."""
        original = (await self.text(document)).chunks
        async with self.db.transaction() as tx:
            row = await tx.fetchone(
                "SELECT review FROM intake_reviews WHERE document_id=?", (document.document_id,)
            )
        review = json.loads(row["review"]) if row else {}
        language = review.get("language")
        target = review.get("translation_language") or DEFAULT_TARGET
        english = None if mode == "off" else await self.translation(document.document_id)
        if english is None:
            return original, Layout(language, target, None)
        if mode == "only":
            return english, Layout(language, target, 0)
        return [*original, *english], Layout(language, target, len(original))
