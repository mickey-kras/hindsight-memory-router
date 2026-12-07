"""Fetch the pages of a web pull source (#1028).

The fetcher contacts only the origins of the configured links and sitemaps. It
follows a redirect only to one of those origins, so the credential never leaves
them. Each response is read up to the size limit of the source. A conditional
request with the stored ETag or Last-Modified value skips an unchanged page.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from urllib.parse import urljoin
from xml.etree import ElementTree  # nosec B405 - expat 2.4+ limits entity expansion

import httpx

from .intake_config import PullSource, origin

MAX_REDIRECTS = 5
MAX_SITEMAP_BYTES = 10 * 1024 * 1024
TIMEOUT = httpx.Timeout(30.0, connect=10.0)
_SITEMAP_NS = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_FORMATS = {
    "text/html": "html",
    "application/xhtml+xml": "html",
    "text/markdown": "md",
    "text/plain": "txt",
    "application/pdf": "pdf",
    "application/epub+zip": "epub",
}
_TEXT_FORMATS = frozenset({"html", "md", "txt"})


class WebFetchError(RuntimeError):
    """A request failed; the message is safe to show and store."""


@dataclass(frozen=True, slots=True)
class Page:
    data: bytes
    format: str
    title: str
    etag: str | None
    last_modified: str | None


class WebFetcher:
    def __init__(self, source: PullSource, credential: str | None, client: httpx.AsyncClient):
        self.source = source
        self.client = client
        self.headers = {"Authorization": credential} if credential else {}

    async def list_items(self) -> list[str]:
        """The configured links and the pages of the sitemaps, on allowed origins only."""
        items = dict.fromkeys(self.source.links)
        pending = list(self.source.sitemaps)
        seen: set[str] = set()
        while pending:
            sitemap = pending.pop(0)
            if sitemap in seen:
                continue
            seen.add(sitemap)
            pages, nested = await self._sitemap(sitemap)
            items.update(dict.fromkeys(pages))
            # One level of sitemap index; a deeper index is not followed.
            pending.extend(nested if sitemap in self.source.sitemaps else [])
            if len(items) > self.source.max_items:
                raise WebFetchError("the listing has more pages than max_items")
        return list(items)

    async def _sitemap(self, url: str) -> tuple[list[str], list[str]]:
        response = await self._get(url, {}, MAX_SITEMAP_BYTES)
        if response is None or response[0] != 200:
            raise WebFetchError("a sitemap cannot be read")
        try:
            root = ElementTree.fromstring(response[1])  # noqa: S314  # nosec B314
        except ElementTree.ParseError as exc:
            raise WebFetchError("a sitemap is not valid XML") from exc
        # An XML error or login page is not an empty sitemap: its pages would be removed.
        if root.tag not in (f"{_SITEMAP_NS}urlset", f"{_SITEMAP_NS}sitemapindex"):
            raise WebFetchError("a sitemap response is not a sitemap")
        pages = [loc.text.strip() for loc in root.iter(f"{_SITEMAP_NS}loc") if loc.text]
        allowed = [page for page in pages if self._allowed(page)]
        if root.tag == f"{_SITEMAP_NS}sitemapindex":
            return [], allowed
        return allowed, []

    async def fetch(self, url: str, etag: str | None, last_modified: str | None) -> Page | None:
        """The page, or None when the server reports it unchanged."""
        conditions = {}
        if etag:
            conditions["If-None-Match"] = etag
        if last_modified:
            conditions["If-Modified-Since"] = last_modified
        result = await self._get(url, conditions, self.source.max_bytes)
        if result is None:
            raise WebFetchError("the page is larger than max_bytes")
        status, body, headers = result
        if status == 304:
            return None
        if status != 200:
            raise WebFetchError(f"the page returned HTTP {status}")
        media, _, parameters = headers.get("content-type", "").partition(";")
        format_ = _FORMATS.get(media.strip().lower())
        if format_ == "txt" and url.lower().endswith((".md", ".markdown")):
            format_ = "md"
        if format_ is None or format_ not in self.source.formats:
            raise WebFetchError("the page has a format that the source does not accept")
        if format_ in _TEXT_FORMATS:
            charset = _charset(parameters)
            body = body.decode(charset, errors="replace").encode("utf-8")
        return Page(
            body,
            format_,
            _title(body, format_) or url,
            headers.get("etag"),
            headers.get("last-modified"),
        )

    def _allowed(self, url: str) -> bool:
        try:
            return origin(url) in self.source.origins
        except ValueError:
            return False

    async def _get(
        self, url: str, conditions: dict[str, str], limit: int
    ) -> tuple[int, bytes, httpx.Headers] | None:
        """Follow redirects within the allowed origins; None when the body is over the limit."""
        for _ in range(MAX_REDIRECTS + 1):
            if not self._allowed(url):
                raise WebFetchError("a redirect leads outside the source origins")
            request_headers = {**self.headers, **conditions}
            try:
                async with self.client.stream(
                    "GET", url, headers=request_headers, timeout=TIMEOUT, follow_redirects=False
                ) as response:
                    if response.is_redirect and "location" in response.headers:
                        url = urljoin(url, response.headers["location"])
                        continue
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        body.extend(chunk)
                        if len(body) > limit:
                            return None
                    return response.status_code, bytes(body), response.headers
            except httpx.HTTPError as exc:
                raise WebFetchError("the request failed") from exc
        raise WebFetchError("too many redirects")


def _charset(parameters: str) -> str:
    for parameter in parameters.split(";"):
        name, _, value = parameter.strip().partition("=")
        if name.lower() == "charset" and value:
            charset = value.strip("\"' ").lower()
            try:
                "".encode(charset)
            except LookupError:
                return "utf-8"
            return charset
    return "utf-8"


def _title(body: bytes, format_: str) -> str | None:
    if format_ != "html":
        return None
    match = _TITLE.search(body[: 64 * 1024])
    if match is None:
        return None
    title = " ".join(html.unescape(match.group(1).decode("utf-8", errors="replace")).split())
    return title[:500] or None
