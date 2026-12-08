"""Convert an intake file to plain text in a sandboxed child process (#1026).

Uploaded files can be hostile. The router runs each conversion in a fresh
Python process with no environment, CPU, memory, file and process limits, and
an audit hook that refuses network, process and file-write calls. The child
reads the file on stdin and writes one JSON object on stdout. The plaintext
stays in memory: the router does not store it.
"""

from __future__ import annotations

import asyncio
import json
import os
import posixpath
import resource
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from html.parser import HTMLParser
from io import BytesIO
from typing import Any
from xml.etree import ElementTree  # nosec B405 - expat 2.4+ limits entity expansion

FORMATS = ("txt", "md", "pdf", "epub", "html")
MAX_TEXT_CHARS = 8 * 1024 * 1024
MAX_PDF_PAGES = 5_000
MAX_EPUB_ENTRIES = 5_000
CPU_SECONDS = 60
WALL_SECONDS = 90.0
MEMORY_BYTES = 1024 * 1024 * 1024
_DENIED_EVENTS = (
    "socket.",
    "subprocess.",
    "os.system",
    "os.exec",
    "os.posix_spawn",
    "os.fork",
    "os.spawn",
    "ctypes.",
    "urllib.",
    "http.client.",
    "ftplib.",
    "smtplib.",
    "os.remove",
    "os.rename",
    "os.rmdir",
    "os.mkdir",
    "os.chmod",
    "os.chown",
    "os.link",
    "os.symlink",
    "os.truncate",
    "os.kill",
    "shutil.",
)
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
_BLOCK_TAGS = frozenset(
    {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre"}
)
_SKIPPED_TAGS = frozenset(
    {"script", "style", "head", "title", "svg", "math", "noscript", "template", "nav"}
)
_OPF_NS = "{http://www.idpf.org/2007/opf}"
_CONTAINER_NS = "{urn:oasis:names:tc:opendocument:xmlns:container}"


class ConversionError(ValueError):
    """The file cannot be converted; the message is safe to show to a reviewer."""


@dataclass(frozen=True, slots=True)
class Converted:
    text: str
    hidden_text: bool


async def convert(format_: str, file: bytes) -> Converted:
    """Run one conversion in a sandboxed child process."""
    if format_ not in FORMATS:
        raise ConversionError("the format is not supported")
    with tempfile.TemporaryDirectory(prefix="intake-convert-") as workdir:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-B",
            "-m",
            "memory_router.intake_convert",
            format_,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env={},
            cwd=workdir,
        )
        try:
            stdout, _ = await asyncio.wait_for(process.communicate(file), WALL_SECONDS)
        except TimeoutError as exc:
            process.kill()
            await process.wait()
            raise ConversionError("the conversion took too long") from exc
    try:
        result: Any = json.loads(stdout)
    except ValueError as exc:
        raise ConversionError("the conversion failed") from exc
    if not isinstance(result, dict) or not isinstance(result.get("text"), str):
        raise ConversionError(str(result.get("error", "the conversion failed"))[:200])
    return Converted(result["text"], result.get("hidden_text") is True)


def _sandbox() -> None:
    """Limit this child process before it parses any untrusted byte."""
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    def deny(event: str, args: tuple[Any, ...]) -> None:
        if event.startswith(_DENIED_EVENTS):
            raise RuntimeError(f"{event} is not allowed in the converter")
        # open() and os.open() both raise ("open", path, mode, flags).
        if (
            event == "open"
            and len(args) > 2
            and isinstance(args[2], int)
            and args[2] & _WRITE_FLAGS
        ):
            raise RuntimeError("file writes are not allowed in the converter")

    sys.addaudithook(deny)


def _text(file: bytes) -> Converted:
    try:
        text = file.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConversionError("the text is not UTF-8") from exc
    return Converted(text, False)


def _pdf(file: bytes) -> Converted:
    # Only the conversion child reads PDFs, so the router process does not import pypdf.
    from pypdf import PdfReader  # noqa: PLC0415
    from pypdf.errors import PyPdfError  # noqa: PLC0415

    hidden = False

    def visit(operator: bytes, operands: list[Any], *_: Any) -> None:
        nonlocal hidden
        # Text render mode 3 draws nothing: the text is invisible on the page.
        if operator == b"Tr" and operands and operands[0] == 3:
            hidden = True

    try:
        reader = PdfReader(BytesIO(file))
        if reader.is_encrypted:
            raise ConversionError("the PDF is encrypted")
        if len(reader.pages) > MAX_PDF_PAGES:
            raise ConversionError("the PDF has too many pages")
        pages = [page.extract_text(visitor_operand_before=visit) for page in reader.pages]
    except (PyPdfError, ValueError, KeyError, TypeError, AttributeError) as exc:
        if isinstance(exc, ConversionError):
            raise
        raise ConversionError("the PDF cannot be read") from exc
    return Converted("\n\n".join(pages), hidden)


class _XhtmlText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skipping = 0
        self.hidden = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        style = (values.get("style") or "").replace(" ", "").lower()
        if "hidden" in values or "display:none" in style or "visibility:hidden" in style:
            self.hidden = True
        if tag in _SKIPPED_TAGS:
            self.skipping += 1
        elif tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIPPED_TAGS and self.skipping:
            self.skipping -= 1
        elif tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.skipping:
            self.parts.append(data)


def _member(archive: zipfile.ZipFile, path: str) -> bytes:
    try:
        return archive.read(path)
    except KeyError as exc:
        raise ConversionError("the EPUB is missing a listed file") from exc


def _epub(file: bytes) -> Converted:
    try:
        archive = zipfile.ZipFile(BytesIO(file))
        names = archive.namelist()
        if len(names) > MAX_EPUB_ENTRIES:
            raise ConversionError("the EPUB has too many files")
        if "META-INF/encryption.xml" in names:
            raise ConversionError("the EPUB is encrypted")
        container = ElementTree.fromstring(_member(archive, "META-INF/container.xml"))  # noqa: S314  # nosec B314
        rootfile = container.find(f".//{_CONTAINER_NS}rootfile")
        opf_path = rootfile.get("full-path", "") if rootfile is not None else ""
        package = ElementTree.fromstring(_member(archive, opf_path))  # noqa: S314  # nosec B314
        base = posixpath.dirname(opf_path)
        manifest = {
            item.get("id"): posixpath.normpath(posixpath.join(base, item.get("href", "")))
            for item in package.iter(f"{_OPF_NS}item")
        }
        parser = _XhtmlText()
        for ref in package.iter(f"{_OPF_NS}itemref"):
            path = manifest.get(ref.get("idref"))
            if path is None or path.startswith(("../", "/")):
                raise ConversionError("the EPUB spine names a file outside the book")
            parser.feed(_member(archive, path).decode("utf-8", errors="replace"))
            parser.parts.append("\n\n")
    except (zipfile.BadZipFile, ElementTree.ParseError, OSError, RuntimeError) as exc:
        raise ConversionError("the EPUB cannot be read") from exc
    return Converted("".join(parser.parts), parser.hidden)


def _html(file: bytes) -> Converted:
    """A fetched web page (#1028); the fetcher stores it as UTF-8."""
    parser = _XhtmlText()
    parser.feed(file.decode("utf-8", errors="replace"))
    parser.close()
    return Converted("".join(parser.parts), parser.hidden)


_CONVERTERS = {"txt": _text, "md": _text, "pdf": _pdf, "epub": _epub, "html": _html}


def main() -> None:
    format_ = sys.argv[1] if len(sys.argv) > 1 else ""
    file = sys.stdin.buffer.read()
    _sandbox()
    try:
        if format_ not in _CONVERTERS:
            raise ConversionError("the format is not supported")
        converted = _CONVERTERS[format_](file)
        if len(converted.text) > MAX_TEXT_CHARS:
            raise ConversionError("the text is too long")
        output: dict[str, Any] = {"text": converted.text, "hidden_text": converted.hidden_text}
    except ConversionError as exc:
        output = {"error": str(exc)}
    except MemoryError:
        output = {"error": "the conversion ran out of memory"}
    # Any parser failure is a refused file, not a crash.
    except Exception:  # noqa: BLE001
        output = {"error": "the file cannot be converted"}
    sys.stdout.write(json.dumps(output))


if __name__ == "__main__":
    main()
