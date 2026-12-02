"""The review agent reports and audits the recipient key id that decrypted an item."""

from __future__ import annotations

import json
import sqlite3
import threading
from http.client import HTTPConnection
from pathlib import Path
from typing import Any

from memory_router.cli.review_agent import ReviewAgent, ReviewAudit
from memory_router.envelope import create_envelope
from memory_router.review_unwrap import ReviewProviderRegistry
from tests.key_material import rsa_keypair
from tests.test_multi_recipient_wrap import ITEM, _key_id, _multi_envelope, _NativeRecipient

ORIGIN = "http://localhost:5173"
CREDENTIAL = "t" * 32


async def test_registry_returns_the_selected_key_id() -> None:
    envelope = await _multi_envelope("primary", "second")
    second = rsa_keypair(identity="second")
    registry = ReviewProviderRegistry([_NativeRecipient(*second)])
    assert registry.decrypt_with_key_id(envelope) == (ITEM, _key_id(second[0]))

    primary = rsa_keypair(identity="primary")
    legacy = create_envelope(ITEM, primary[0])
    assert ReviewProviderRegistry([_NativeRecipient(*primary)]).decrypt_with_key_id(legacy) == (
        ITEM,
        None,
    )


def _decrypt(agent: ReviewAgent, envelope: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    connection = HTTPConnection("127.0.0.1", agent.server_port)
    try:
        connection.request(
            "POST",
            "/decrypt",
            json.dumps({"envelope": envelope}),
            headers={
                "Origin": ORIGIN,
                "Authorization": f"Bearer {CREDENTIAL}",
                "Content-Type": "application/json",
            },
        )
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


async def test_review_agent_returns_and_audits_the_key_id(tmp_path: Path) -> None:
    envelope = await _multi_envelope("primary", "second")
    second = rsa_keypair(identity="second")
    primary = rsa_keypair(identity="primary")
    legacy = create_envelope(ITEM, primary[0])
    audit_path = tmp_path / "audit.sqlite3"
    agent = ReviewAgent(
        0,
        ORIGIN,
        CREDENTIAL,
        "reviewer",
        ReviewProviderRegistry([_NativeRecipient(*second)]),
        ReviewAudit(audit_path),
    )
    thread = threading.Thread(target=agent.serve_forever)
    thread.start()
    try:
        assert _decrypt(agent, envelope) == (
            200,
            {"decrypted": ITEM, "key_id": _key_id(second[0])},
        )
        legacy_agent_status, _ = _decrypt(agent, legacy)
        assert legacy_agent_status == 422
    finally:
        agent.shutdown()
        agent.server_close()
        thread.join()
    with sqlite3.connect(audit_path) as db:
        rows = db.execute("SELECT outcome, key_id FROM review_audit ORDER BY id").fetchall()
    assert rows == [("verified", _key_id(second[0])), ("failed", None)]


def test_review_audit_adds_the_key_id_column_to_an_existing_database(tmp_path: Path) -> None:
    path = tmp_path / "audit.sqlite3"
    path.touch(mode=0o600)
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE review_audit (id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, "
            "reviewer TEXT NOT NULL, quarantine_id TEXT, outcome TEXT NOT NULL)"
        )
        db.execute(
            "INSERT INTO review_audit(timestamp, reviewer, quarantine_id, outcome) "
            "VALUES ('2026-01-01T00:00:00+00:00', 'reviewer', NULL, 'unauthorized')"
        )
    audit = ReviewAudit(path)
    audit.record("reviewer", "q_20260808_0123456789abcdef", "verified", "a" * 64)
    ReviewAudit(path)  # a second start keeps the migrated column
    with sqlite3.connect(path) as db:
        rows = db.execute("SELECT outcome, key_id FROM review_audit ORDER BY id").fetchall()
    assert rows == [("unauthorized", None), ("verified", "a" * 64)]
