from __future__ import annotations

import re
from pathlib import Path

ALLOWED_URL_LITERALS = {
    ("memory_router/config.py", "http://hindsight:8888"),
    # Base URL of in-process calls from the public edge to the router app; never resolved.
    ("memory_router/edge_mcp.py", "http://router.internal"),
    # Fixed loopback redirect regex; escaped dots end this match.
    ("memory_router/human_auth.py", "http://127"),
    # EPUB package XML namespace name; it is never fetched.
    # Dublin Core XML namespace name of EPUB metadata; it is never fetched.
    ("memory_router/cli/intake_client.py", "http://purl.org/dc/elements/1.1/}"),
    ("memory_router/intake_convert.py", "http://purl.org/dc/elements/1.1/}"),
    ("memory_router/intake_convert.py", "http://www.idpf.org/2007/opf}"),
    ("memory_router/intake_web.py", "http://www.sitemaps.org/schemas/sitemap/0.9}"),
}
URL_PATTERN = re.compile(r"https?://[^\"'`\s\\]+")


def test_hardcoded_url_allowlist() -> None:
    found: set[tuple[str, str]] = set()
    for path in Path("memory_router").rglob("*.py"):
        content = path.read_text(encoding="utf-8")
        found.update((path.as_posix(), match.group(0)) for match in URL_PATTERN.finditer(content))
    assert found == ALLOWED_URL_LITERALS
