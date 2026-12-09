"""Loopback-only, authenticated review agent for hardware and external unwrap providers."""

from __future__ import annotations

import argparse
import base64
import getpass
import hmac
import json
import os
import re
import sqlite3
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from memory_router.envelope import RecipientKeyMismatchError, parse_envelope
from memory_router.pq_wrap import SHARE_BYTES
from memory_router.review_unwrap import (
    Pkcs11RsaOaepProvider,
    ReviewProviderRegistry,
    load_review_provider,
)

MAX_REQUEST_BYTES = 2 * 1024 * 1024
MAX_AUDIT_ROWS = 1000
MAX_UNAUTHORIZED_AUDIT_ROWS = 100
REVIEWER_RE = re.compile(r"[A-Za-z0-9._@-]{1,128}")
_REQUEST_FIELDS = {"envelope", "pq_share_b64"}


def _validate_credential(credential: str) -> str:
    if len(credential) < 32 or not credential.isascii():
        raise ValueError("review agent credential must be at least 32 ASCII characters")
    return credential


class ReviewAudit:
    def __init__(self, path: Path) -> None:
        # Create with owner-only permissions and refuse existing shared files.
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        if path.stat().st_mode & 0o077:
            raise ValueError("review audit database must be accessible only by its owner")
        self._path = path
        self._lock = threading.Lock()
        with sqlite3.connect(path) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS review_audit ("
                "id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, reviewer TEXT NOT NULL, "
                "quarantine_id TEXT, outcome TEXT NOT NULL)"
            )
            # Recipient key id that decrypted the item; NULL for version 1 envelopes.
            columns = {row[1] for row in db.execute("PRAGMA table_info(review_audit)")}
            if "key_id" not in columns:
                db.execute("ALTER TABLE review_audit ADD COLUMN key_id TEXT")

    def record(
        self,
        reviewer: str,
        quarantine_id: str | None,
        outcome: str,
        key_id: str | None = None,
    ) -> None:
        with self._lock, sqlite3.connect(self._path) as db:
            db.execute(
                "INSERT INTO review_audit(timestamp, reviewer, quarantine_id, outcome, key_id) "
                "VALUES (?, ?, ?, ?, ?)",
                (datetime.now(UTC).isoformat(), reviewer, quarantine_id, outcome, key_id),
            )
            # Untrusted traffic must never evict authenticated review history.
            for unauthorized, limit in (
                (True, MAX_UNAUTHORIZED_AUDIT_ROWS),
                (False, MAX_AUDIT_ROWS - MAX_UNAUTHORIZED_AUDIT_ROWS),
            ):
                db.execute(
                    "DELETE FROM review_audit WHERE (outcome = 'unauthorized') = ? AND id NOT IN "
                    "(SELECT id FROM review_audit WHERE (outcome = 'unauthorized') = ? "
                    "ORDER BY id DESC LIMIT ?)",
                    (unauthorized, unauthorized, limit),
                )


class ReviewAgent(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        port: int,
        origin: str,
        credential: str,
        reviewer: str,
        providers: ReviewProviderRegistry,
        audit: ReviewAudit,
        max_request_bytes: int = MAX_REQUEST_BYTES,
    ) -> None:
        if isinstance(max_request_bytes, bool) or max_request_bytes <= 0:
            raise ValueError("request byte limit must be positive")
        parsed = urlsplit(origin)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("origin must be an exact http(s) origin")
        if not REVIEWER_RE.fullmatch(reviewer):
            raise ValueError("invalid reviewer identity")
        self.origin = origin.rstrip("/")
        self.credential = _validate_credential(credential)
        self.reviewer = reviewer
        self.providers = providers
        self.audit = audit
        self.max_request_bytes = max_request_bytes
        self.unwrap_lock = threading.Lock()
        super().__init__(("127.0.0.1", port), ReviewHandler)


class ReviewHandler(BaseHTTPRequestHandler):
    server: ReviewAgent

    def log_message(self, format: str, *args: object) -> None:
        # HTTP paths, request bodies, credentials and exception text are not logged.
        pass

    def _trusted_origin(self) -> bool:
        return (
            self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"
            and self.headers.get("Origin") == self.server.origin
        )

    def _respond(self, status: int, body: dict[str, Any]) -> None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        if self._trusted_origin():
            self.send_header("Access-Control-Allow-Origin", self.server.origin)
            self.send_header("Vary", "Origin")
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self) -> None:
        if self.path != "/decrypt" or not self._trusted_origin():
            self._respond(403, {"error": "unauthorized"})
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", self.server.origin)
        self.send_header("Access-Control-Allow-Methods", "POST")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Access-Control-Max-Age", "0")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self) -> None:
        token = self.headers.get("Authorization", "")
        if (
            self.path != "/decrypt"
            or not self._trusted_origin()
            or not token.isascii()
            or not hmac.compare_digest(token, f"Bearer {self.server.credential}")
        ):
            self.server.audit.record(self.server.reviewer, None, "unauthorized")
            self._respond(403, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 < length <= self.server.max_request_bytes:
                raise ValueError("invalid request size")
            if self.headers.get("Content-Type") != "application/json":
                raise ValueError("invalid content type")
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict) or not {"envelope"} <= set(body) <= _REQUEST_FIELDS:
                raise ValueError("invalid request")
            envelope = parse_envelope(body["envelope"])
            pq_share = _pq_share(body.get("pq_share_b64"))
        except (ValueError, TypeError, KeyError):
            self.server.audit.record(self.server.reviewer, None, "failed")
            self._respond(400, {"error": "invalid_envelope"})
            return

        quarantine_id = envelope["quarantine_id"]
        try:
            # Serialize hardware operations to honor token session/PIN/touch policies.
            with self.server.unwrap_lock:
                decrypted, key_id = self.server.providers.decrypt_with_key_id(envelope, pq_share)
            self.server.audit.record(self.server.reviewer, quarantine_id, "verified", key_id)
        except RecipientKeyMismatchError:
            # The held key is not a recipient of this multi-recipient envelope.
            self.server.audit.record(self.server.reviewer, quarantine_id, "failed")
            self._respond(422, {"error": "review_key_not_recipient"})
            return
        except Exception:
            self.server.audit.record(self.server.reviewer, quarantine_id, "failed")
            self._respond(422, {"error": "review_decrypt_failed"})
            return
        # key_id names the recipient wrap of a version 2 envelope; the console reports it.
        self._respond(200, {"decrypted": decrypted, **({"key_id": key_id} if key_id else {})})


def _pq_share(value: object) -> bytes | None:
    """The share that the console opened with the ML-KEM key of a security key."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("invalid ML-KEM share")
    share = base64.b64decode(value, validate=True)
    if len(share) != SHARE_BYTES:
        raise ValueError("invalid ML-KEM share")
    return share


def _read_credential(path: Path) -> str:
    if path.stat().st_mode & 0o077:
        raise ValueError("review agent credential file must be owner-only")
    return _validate_credential(path.read_text(encoding="utf-8").strip())


def _request_byte_limit(value: str) -> int:
    try:
        limit = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("request byte limit must be an integer") from exc
    if limit <= 0:
        raise argparse.ArgumentTypeError("request byte limit must be positive")
    return limit


def main() -> None:
    parser = argparse.ArgumentParser(prog="memory-router-review-agent")
    parser.add_argument("--origin", required=True, help="Exact, trusted review console origin")
    parser.add_argument("--reviewer", required=True, help="Identity recorded in the local audit")
    parser.add_argument("--credential-file", type=Path, required=True)
    parser.add_argument("--audit-db", type=Path, required=True)
    parser.add_argument(
        "--max-request-bytes",
        type=_request_byte_limit,
        default=MAX_REQUEST_BYTES,
        help="Maximum JSON request bytes (positive integer; default: 2097152)",
    )
    parser.add_argument("--pkcs11-module", help="Path to local PKCS#11 driver")
    parser.add_argument("--pkcs11-token", help="Hardware token label")
    parser.add_argument("--pkcs11-key", help="Private-key object label")
    parser.add_argument("--external-provider", action="append", default=[], metavar="ENTRY_POINT")
    args = parser.parse_args()
    providers = [load_review_provider(name) for name in args.external_provider]
    if any((args.pkcs11_module, args.pkcs11_token, args.pkcs11_key)):
        if not all((args.pkcs11_module, args.pkcs11_token, args.pkcs11_key)):
            parser.error("all PKCS#11 options are required together")
        providers.append(
            Pkcs11RsaOaepProvider(
                args.pkcs11_module,
                args.pkcs11_token,
                args.pkcs11_key,
                getpass.getpass("Token PIN: "),
            )
        )
    if not providers:
        parser.error("configure a PKCS#11 key or an external review provider")
    agent = ReviewAgent(
        8765,
        args.origin,
        _read_credential(args.credential_file),
        args.reviewer,
        ReviewProviderRegistry(providers),
        ReviewAudit(args.audit_db),
        max_request_bytes=args.max_request_bytes,
    )
    print(f"Review agent listening on loopback 127.0.0.1:{agent.server_port}")
    try:
        # HTTP stays on the fixed loopback socket of a trusted reviewer workstation.
        # See docs/operations/quarantine-review.md for this transport's trust boundary.
        agent.serve_forever()
    except KeyboardInterrupt as exc:
        raise SystemExit(130) from exc
    finally:
        agent.server_close()


if __name__ == "__main__":
    main()
