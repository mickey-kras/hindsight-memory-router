from __future__ import annotations

import json
import traceback
from collections.abc import Callable
from ipaddress import IPv4Address
from pathlib import Path
from secrets import token_urlsafe
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from memory_router import auth, config, dedupe, rate_limit, validation
from memory_router.canonical import canonical_json
from memory_router.errors import HttpError
from memory_router.limits import HindsightLimitConfig, HindsightLimits
from memory_router.models import WriterRegistry
from memory_router.principals import Authentication
from memory_router.rate_limit import (
    Bucket,
    Distinct,
    InMemoryRateLimiter,
    PostgresRateLimiter,
    _PostgresSession,
)
from memory_router.validation import parse_recall_body, parse_reflect_body, parse_retain_body
from tests.fakes import (
    FakeDatabase,
)

WILDCARD_HOST = str(IPv4Address(0))


def test_auth_helpers_and_scopes() -> None:
    assert auth.bearer_matches("Bearer secret", "secret")
    assert not auth.bearer_matches(None, "secret")
    assert not auth.bearer_matches("Bearer nope", "secret")
    assert auth.router_authorized(None, None, True)
    assert not auth.router_authorized(None, None, False)
    tokens = {"legacy": "legacy", "read": "read", "review": "review", "cleanup": "clean"}
    assert auth.admin_authorized("Bearer legacy", "read", tokens)
    assert auth.admin_authorized("Bearer review", "read", tokens)
    assert auth.admin_authorized("Bearer review", "review", tokens)
    assert auth.admin_authorized("Bearer clean", "cleanup", tokens)
    assert not auth.admin_authorized("Bearer read", "review", tokens)
    assert not auth.admin_authorized("Bearer x", "unknown", tokens)
    assert auth.admin_token_scope("Bearer legacy", "read", tokens) == "legacy"
    assert auth.admin_token_scope("Bearer read", "read", tokens) == "read"
    assert auth.admin_token_scope("Bearer review", "read", tokens) == "review"
    assert auth.admin_token_scope("Bearer review", "review", tokens) == "review"
    assert auth.admin_token_scope("Bearer clean", "cleanup", tokens) == "cleanup"
    assert auth.admin_token_scope("Bearer read", "review", tokens) is None
    assert auth.admin_token_scope("Bearer x", "unknown", tokens) is None
    assert auth.admin_token_scope(None, "read", tokens) is None


@pytest.mark.asyncio
async def test_auth_failure_auditor_records_and_survives_store_failure(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = SimpleNamespace(put=AsyncMock())
    auditor = auth.AuthFailureAuditor(store)
    auditor.log_failure()
    await auditor.persist("router")
    auditor.log_failure()
    await auditor.persist("router")
    assert store.put.await_count == 2
    assert caplog.text.count("authentication_failed") == 1
    anonymous = store.put.await_args.args[0]
    assert anonymous["dedupeKey"] == "auth_failed:router"
    assert anonymous["payload"] == {"action": "auth_failed", "route_group": "router"}

    # A token that names a registered key gets its own record with the key and its state.
    await auditor.persist(
        "router", presented=Authentication("revoked", principal_id="agent", key_id="key1")
    )
    known = store.put.await_args.args[0]
    assert known["dedupeKey"] == "auth_failed:router:key1"
    assert known["payload"] == {
        "action": "auth_failed",
        "route_group": "router",
        "token_key_id": "key1",
        "principal": "agent",
        "token_status": "revoked",
    }
    await auditor.persist("router", presented=Authentication("unknown-key"))
    assert store.put.await_args.args[0]["dedupeKey"] == "auth_failed:router"

    caplog.clear()
    store.put.side_effect = RuntimeError("down")
    await auditor.persist("admin")
    await auditor.persist("admin")
    assert caplog.text.count("authentication_audit_failed") == 1


ADMIN_SECRET = "a" * 40


def test_settings_read_secret_files(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("MEMORY_ROUTER_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("MEMORY_ROUTER_PORT", raising=False)
    monkeypatch.setattr(config, "SECRETS_DIR", tmp_path / "missing")
    assert config.load_settings().memory_router_admin_token is None

    monkeypatch.setattr(config, "SECRETS_DIR", tmp_path)
    (tmp_path / "MEMORY_ROUTER_ADMIN_TOKEN").write_text(ADMIN_SECRET + "\n", encoding="utf-8")
    (tmp_path / "MEMORY_ROUTER_PORT").write_text("9001", encoding="utf-8")
    settings = config.load_settings()
    assert config.secret_value(settings.memory_router_admin_token) == ADMIN_SECRET
    assert settings.memory_router_port == 9001

    monkeypatch.setenv("MEMORY_ROUTER_ADMIN_TOKEN", "from-env")
    with pytest.raises(RuntimeError, match="MEMORY_ROUTER_ADMIN_TOKEN as an environment"):
        config.load_settings()


def test_typed_settings_preserve_strict_environment_parsing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MEMORY_ROUTER_PORT", raising=False)
    assert config.load_settings().memory_router_port == 8890
    monkeypatch.setenv("MEMORY_ROUTER_PORT", "9")
    assert config.load_settings().memory_router_port == 9
    monkeypatch.setenv("MEMORY_ROUTER_PORT", "bad")
    with pytest.raises(RuntimeError, match="must be an integer"):
        config.load_settings()
    monkeypatch.setenv("MEMORY_ROUTER_PORT", "0")
    with pytest.raises(RuntimeError, match="must be >= 1"):
        config.load_settings()

    monkeypatch.setenv("MEMORY_ROUTER_PORT", "")
    assert config.load_settings().memory_router_port == 8890

    monkeypatch.delenv("MEMORY_ROUTER_HOST", raising=False)
    assert config.load_settings().memory_router_host == "127.0.0.1"
    monkeypatch.setenv("MEMORY_ROUTER_HOST", WILDCARD_HOST)
    assert config.load_settings().memory_router_host == WILDCARD_HOST
    monkeypatch.setenv("MEMORY_ROUTER_HOST", "")
    assert config.load_settings().memory_router_host == "127.0.0.1"
    monkeypatch.delenv("MEMORY_ROUTER_HOST")
    for raw, expected in (("true", True), ("false", False)):
        monkeypatch.setenv("MEMORY_ROUTER_ALLOW_ANONYMOUS", raw)
        assert config.load_settings().memory_router_allow_anonymous is expected
    monkeypatch.setenv("MEMORY_ROUTER_ALLOW_ANONYMOUS", "1")
    with pytest.raises(RuntimeError, match="true or false"):
        config.load_settings()

    monkeypatch.setenv("MEMORY_ROUTER_ALLOW_ANONYMOUS", "")
    assert config.load_settings().memory_router_allow_anonymous is False

    secrets = {
        "MEMORY_ROUTER_TOKEN": token_urlsafe(24),
        "MEMORY_ROUTER_ADMIN_TOKEN": token_urlsafe(24),
        "MEMORY_ROUTER_ADMIN_READ_TOKEN": token_urlsafe(24),
        "MEMORY_ROUTER_ADMIN_REVIEW_TOKEN": token_urlsafe(24),
        "MEMORY_ROUTER_ADMIN_CLEANUP_TOKEN": token_urlsafe(24),
        "HINDSIGHT_API_KEY": "hindsight-secret",
    }
    for name, value in secrets.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("QUARANTINE_DATABASE_URL", "postgresql://user:database-secret@db/router")
    settings = config.load_settings()
    rendered = (repr(settings), str(settings), repr(settings.model_dump()))
    for secret in (*secrets.values(), "database-secret"):
        assert all(secret not in value for value in rendered)
    assert config.secret_value(settings.memory_router_token) == secrets["MEMORY_ROUTER_TOKEN"]


@pytest.mark.parametrize(
    "name",
    [
        "MEMORY_ROUTER_TOKEN",
        "MEMORY_ROUTER_ADMIN_TOKEN",
        "MEMORY_ROUTER_ADMIN_READ_TOKEN",
        "MEMORY_ROUTER_ADMIN_REVIEW_TOKEN",
        "MEMORY_ROUTER_ADMIN_CLEANUP_TOKEN",
    ],
)
def test_configured_router_tokens_require_at_least_32_characters(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setenv(name, "short-token")

    with pytest.raises(RuntimeError, match=f"{name} must contain at least 32 characters"):
        config.load_settings()


def test_typed_settings_ignore_lowercase_environment_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MEMORY_ROUTER_PORT", raising=False)
    monkeypatch.setenv("memory_router_port", "9001")

    assert config.load_settings().memory_router_port == 8890


def test_typed_settings_suppress_secret_validation_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secrets = (
        token_urlsafe(24),
        token_urlsafe(24),
        "hindsight-secret",
        "database-secret",
    )
    monkeypatch.setenv("MEMORY_ROUTER_TOKEN", secrets[0])
    monkeypatch.setenv("MEMORY_ROUTER_ADMIN_TOKEN", secrets[1])
    monkeypatch.setenv("HINDSIGHT_API_KEY", secrets[2])
    monkeypatch.setenv("QUARANTINE_DATABASE_URL", f"postgresql://user:{secrets[3]}@db/router")
    monkeypatch.setenv("MEMORY_ROUTER_DEPLOYMENT_MODE", "cluster")
    monkeypatch.setenv("MEMORY_ROUTER_EXTERNAL_ADMIN_RATE_LIMIT", "false")

    with pytest.raises(RuntimeError) as raised:
        config.load_settings()

    rendered = "".join(traceback.format_exception(raised.value))
    assert all(secret not in rendered for secret in secrets)
    assert "ValidationError" not in rendered


def test_registry_loading_and_validation(tmp_path: Path) -> None:
    default = config.load_registry()
    assert set(default.writers) == {"main"}
    default.writers["main"].role = "changed"
    assert config.load_registry().writers["main"].role == "default"

    valid = tmp_path / "registry.json"
    valid.write_text(
        json.dumps(
            {
                "writers": {
                    "dev": {
                        "role": "dev",
                        "source": "application",
                        "write_bank": "dev",
                        "read_banks": ["dev"],
                    }
                },
                "defaults": {
                    "unknown_writer_action": "review_queue",
                    "suspicious_content_action": "review_queue",
                },
            }
        )
    )
    assert "dev" in config.load_registry(str(valid)).writers

    invalid = tmp_path / "invalid.json"
    invalid.write_text("{}")
    str_value = str(invalid)
    with pytest.raises(RuntimeError, match="invalid writer registry"):
        config.load_registry(str_value)

    blank = tmp_path / "blank.json"
    blank.write_text(
        json.dumps(
            {
                "writers": {
                    " ": {"role": "x", "source": "x", "write_bank": "main", "read_banks": ["main"]}
                },
                "defaults": {
                    "unknown_writer_action": "review_queue",
                    "suspicious_content_action": "review_queue",
                },
            }
        )
    )
    str_value_2 = str(blank)
    with pytest.raises(RuntimeError, match="writer id must match"):
        config.load_registry(str_value_2)

    invalid_writer = json.loads(valid.read_text())
    for writer_id in ("my writer", "agent-ü", "w" * 129, ".", ".."):
        invalid_writer["writers"] = {
            writer_id: {
                "role": "dev",
                "source": "application",
                "write_bank": "dev",
                "read_banks": ["dev"],
            }
        }
        invalid.write_text(json.dumps(invalid_writer))
        str_value_3 = str(invalid)
        with pytest.raises(RuntimeError, match="writer id must match"):
            config.load_registry(str_value_3)

    cross = tmp_path / "cross.json"
    cross.write_text(
        json.dumps(
            {
                "writers": {
                    "main": {
                        "role": "x",
                        "source": "x",
                        "write_bank": "main",
                        "read_banks": ["main", "research"],
                    }
                },
                "defaults": {
                    "unknown_writer_action": "review_queue",
                    "suspicious_content_action": "review_queue",
                },
            }
        )
    )
    custom = config.load_registry(str(cross))
    assert custom.writers["main"].read_banks == ["main", "research"]


def test_environment_assertions(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    for name in list(config.os.environ):
        if name.startswith("QUARANTINE_PRIVATE_KEY") or name.startswith("MEMORY_ROUTER_"):
            monkeypatch.delenv(name, raising=False)
    config.assert_no_private_key_environment()
    monkeypatch.setenv("QUARANTINE_PRIVATE_KEY", "nope")
    with pytest.raises(RuntimeError, match="must not be available"):
        config.assert_no_private_key_environment()
    monkeypatch.delenv("QUARANTINE_PRIVATE_KEY")

    config.assert_auth_environment(config.load_settings())
    assert {
        record.reason  # type: ignore[attr-defined]
        for record in caplog.records
        if record.msg == "configuration_warning"
    } == {
        "router-token-missing",
        "admin-read-token-missing",
        "admin-review-token-missing",
        "admin-cleanup-token-missing",
        "insecure-hindsight-transport",
    }
    caplog.clear()
    monkeypatch.setenv("MEMORY_ROUTER_ALLOW_ANONYMOUS", "true")
    monkeypatch.setenv("MEMORY_ROUTER_ADMIN_TOKEN", token_urlsafe(24))
    config.assert_auth_environment(config.load_settings())
    assert {
        record.reason  # type: ignore[attr-defined]
        for record in caplog.records
        if record.msg == "configuration_warning"
    } == {"anonymous-mode", "legacy-admin-token", "insecure-hindsight-transport"}

    caplog.clear()
    settings = config.load_settings()
    settings.hindsight_base_url = "http://127.0.0.1:8888"
    config.assert_auth_environment(settings)
    assert all(
        getattr(record, "reason", None) != "insecure-hindsight-transport"
        for record in caplog.records
    )


def test_legacy_router_token_emits_single_deprecation_warning(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    for name in list(config.os.environ):
        if name.startswith("MEMORY_ROUTER_"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("MEMORY_ROUTER_TOKEN", token_urlsafe(24))
    config.assert_auth_environment(config.load_settings())
    assert [
        record.reason  # type: ignore[attr-defined]
        for record in caplog.records
        if record.msg == "configuration_warning"
    ].count("legacy-router-token") == 1

    monkeypatch.delenv("MEMORY_ROUTER_TOKEN")
    monkeypatch.setenv("MEMORY_ROUTER_PRINCIPALS", "principals.json")
    caplog.clear()
    config.assert_auth_environment(config.load_settings())
    assert all(
        getattr(record, "reason", None) != "legacy-router-token" for record in caplog.records
    )


def test_anonymous_mode_requires_loopback_bind(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MEMORY_ROUTER_ALLOW_ANONYMOUS", "true")
    for host in (WILDCARD_HOST, "::", "192.0.2.10", "router.lan"):
        monkeypatch.setenv("MEMORY_ROUTER_HOST", host)
        with pytest.raises(RuntimeError, match="requires a loopback MEMORY_ROUTER_HOST"):
            config.load_settings()

    for host in ("127.0.0.1", "127.0.0.2", "::1", "localhost"):
        monkeypatch.setenv("MEMORY_ROUTER_HOST", host)
        assert config.load_settings().memory_router_allow_anonymous is True

    settings = config.load_settings()
    settings.memory_router_host = WILDCARD_HOST
    with pytest.raises(RuntimeError, match="requires a loopback MEMORY_ROUTER_HOST"):
        config.validate_settings(settings)


def test_deployment_mode_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MEMORY_ROUTER_DEPLOYMENT_MODE", "bad")
    with pytest.raises(RuntimeError, match="single or cluster"):
        config.load_settings()
    monkeypatch.setenv("MEMORY_ROUTER_DEPLOYMENT_MODE", "cluster")
    monkeypatch.setenv("MEMORY_ROUTER_EXTERNAL_ADMIN_RATE_LIMIT", "false")
    monkeypatch.setenv("QUARANTINE_DATABASE_URL", "sqlite:///x")
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        config.load_settings()
    monkeypatch.setenv("QUARANTINE_DATABASE_URL", "postgresql://db")
    with pytest.raises(RuntimeError, match="EXTERNAL_ADMIN"):
        config.load_settings()
    monkeypatch.setenv("MEMORY_ROUTER_EXTERNAL_ADMIN_RATE_LIMIT", "true")
    assert config.load_settings().quarantine_database_url == "postgresql://db"
    monkeypatch.setenv("MEMORY_ROUTER_DEPLOYMENT_MODE", "single")
    monkeypatch.setenv("QUARANTINE_DATABASE_URL", "sqlite:///x")
    assert config.load_settings().quarantine_database_url == "sqlite:///x"


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (None, "retain body must be an object"),
        ({"items": []}, "requires at least one"),
        ({"items": [1]}, "memory item 0 must be an object"),
        ({"items": [{"content": ""}]}, "content must be a non-empty string"),
        ({"items": [{"content": "x", "context": 1}]}, "context must be a string or null"),
        ({"items": [{"content": "x", "document_id": 1}]}, "document_id must be a string or null"),
        ({"items": [{"content": "x", "timestamp": 1}]}, "timestamp must be a string or null"),
        ({"items": [{"content": "x", "tags": [1]}]}, "tags must contain strings"),
        (
            {"items": [{"content": "x", "metadata": {"a": 1}}]},
            "metadata must map strings to strings",
        ),
        (
            {"items": [{"content": "x", "update_mode": "bad"}]},
            "update_mode must be replace or append",
        ),
        ({"items": [{"content": "x"}], "async": "x"}, "async must be a boolean"),
        ({"items": [{"content": "x"}], "document_tags": [1]}, "document_tags must contain strings"),
    ],
)
def test_retain_validation_errors(value: object, message: str) -> None:
    with pytest.raises(HttpError, match=message):
        validation.parse_retain_body(value)


def test_retain_validation_success_and_passthrough() -> None:
    parsed = validation.parse_retain_body(
        {"items": [{"content": "x", "extra": 1}], "async": True, "extra": "ok"}
    )
    assert parsed["async"] is True
    assert parsed["items"][0]["extra"] == 1
    assert parsed["extra"] == "ok"


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (None, "recall body must be an object"),
        ({}, "recall query must be a non-empty string"),
        ({"query": ""}, "recall query must be a non-empty string"),
        ({"query": "x", "max_tokens": 0}, "max_tokens must be a positive integer"),
        ({"query": "x", "budget": "huge"}, "budget must be low, mid, or high"),
        ({"query": "x", "types": [1]}, "types must contain strings"),
        ({"query": "x", "tags": [1]}, "tags must contain strings"),
        ({"query": "x", "tags_match": 1}, "tags_match must be a string"),
        ({"query": "x", "trace": "yes"}, "trace must be a boolean"),
    ],
)
def test_recall_validation_errors(value: object, message: str) -> None:
    with pytest.raises(HttpError, match=message):
        validation.parse_recall_body(value)


def test_recall_validation_success() -> None:
    assert validation.parse_recall_body({"query": "hello", "max_tokens": 5, "trace": True}) == {
        "query": "hello",
        "max_tokens": 5,
        "trace": True,
    }


@pytest.mark.parametrize(
    ("parse", "body", "code"),
    [
        (parse_retain_body, {"items": [{"content": "x"}]}, "invalid_retain_body"),
        (parse_recall_body, {"query": "x"}, "invalid_recall_body"),
        (parse_reflect_body, {"query": "x"}, "invalid_reflect_body"),
    ],
)
@pytest.mark.parametrize("key", ["bankId", "bank_id", "bank_ids"])
def test_parse_rejects_routing_keys(
    parse: Callable[[Any], dict[str, Any]], body: dict[str, Any], code: str, key: str
) -> None:
    with pytest.raises(HttpError, match="must not include routing keys") as raised:
        parse({**body, key: "other-bank"})
    assert raised.value.status == 400
    assert raised.value.code == code


def test_dedupe_helpers_and_shapes() -> None:
    key = dedupe.request_dedupe_key("retain", "main", "x", {"a": 1})
    assert key == dedupe.request_dedupe_key("retain", "main", "x", {"a": 1})
    assert dedupe.security_event_dedupe_key("GET", "/X/") != dedupe.security_event_dedupe_key(
        "GET", "/x"
    )
    assert dedupe.request_family_identity("other", "x", None, {}) is None
    a = dedupe.request_family_identity(
        "retain_request", "unknown_writer", "x", {"tags": ["B", "a"], "content": "  HELLO   world "}
    )
    b = dedupe.request_family_identity(
        "retain_request", "unknown_writer", "y", {"tags": ["a", "b"], "content": "hello world"}
    )
    assert a == b
    assert (
        dedupe.request_family_identity(
            "recall_request", "suspicious", None, {"query": None, "trace": True, "n": 1}
        )
        is not None
    )


def test_hindsight_bounds() -> None:
    cfg = HindsightLimitConfig(
        max_retain_items=1,
        max_retain_content_bytes=4,
        max_recall_query_bytes=3,
        max_recall_max_tokens=2,
    )
    limits = HindsightLimits(cfg, InMemoryRateLimiter())
    limits.assert_retain_bounds({"items": [{"content": "1234"}]})
    with pytest.raises(HttpError) as too_many:
        limits.assert_retain_bounds({"items": [{"content": "a"}, {"content": "b"}]})
    assert too_many.value.code == "retain_item_limit_exceeded"
    with pytest.raises(HttpError) as too_large:
        limits.assert_retain_bounds({"items": [{"content": "12345"}]})
    assert too_large.value.code == "retain_content_too_large"
    limits.assert_recall_bounds({"query": "123", "max_tokens": 2})
    with pytest.raises(HttpError) as query:
        limits.assert_recall_bounds({"query": "1234"})
    assert query.value.code == "recall_query_too_large"
    with pytest.raises(HttpError) as tokens:
        limits.assert_recall_bounds({"query": "x", "max_tokens": 3})
    assert tokens.value.code == "recall_max_tokens_exceeded"


@pytest.mark.asyncio
async def test_hindsight_quota_buckets_and_mapping() -> None:
    limiter = InMemoryRateLimiter()
    cfg = HindsightLimitConfig(
        retain_writer_max=1,
        retain_global_max=2,
        recall_writer_max=1,
        recall_global_max=2,
        rate_limit_window_ms=1500,
    )
    limits = HindsightLimits(cfg, limiter)
    await limits.consume_retain("a")
    with pytest.raises(HttpError) as exc:
        await limits.consume_retain("a")
    assert exc.value.code == "hindsight_rate_limited"
    assert exc.value.headers == {"retry-after": "2"}
    await limits.consume_recall("a")

    class Broken:
        async def consume_many(self, buckets: object) -> None:
            raise HttpError(500, "x", "x")

    hindsight_limits = HindsightLimits(cfg, Broken())
    with pytest.raises(HttpError) as raw:
        await hindsight_limits.consume_retain("a")
    assert raw.value.status == 500


@pytest.mark.asyncio
async def test_in_memory_sliding_window_expiry_and_disabled_buckets() -> None:
    limiter = InMemoryRateLimiter()
    await limiter.consume_many([Bucket("off", 0, 1), Bucket("x", 1, 10)], at_ms=10)
    value_2 = [Bucket("x", 1, 10)]
    with pytest.raises(HttpError):
        await limiter.consume_many(value_2, at_ms=10)
    await limiter.consume_many([Bucket("x", 1, 10)], at_ms=20)


@pytest.mark.asyncio
async def test_in_memory_rate_limiter_count_distinct_expiry_and_lock() -> None:
    limiter = InMemoryRateLimiter()
    await limiter.consume_many_distinct(
        [Bucket("b", 1, 10), Bucket("off", 0, 1)],
        [Distinct("s", "a", 1, 10), Distinct("off", "x", 1, 10)],
        at_ms=10,
    )
    value_3 = [Bucket("b", 1, 10)]
    with pytest.raises(HttpError):
        await limiter.consume_many(value_3, at_ms=10)
    value_4 = [Distinct("s", "b", 1, 10)]
    with pytest.raises(HttpError):
        await limiter.consume_many_distinct([], value_4, at_ms=10)
    await limiter.consume_many_distinct([Bucket("b", 1, 10)], [Distinct("s", "b", 1, 10)], at_ms=20)

    async def operation(session: InMemoryRateLimiter) -> str:
        assert session is limiter
        return "ok"

    assert await limiter.with_identity_lock("id", operation) == "ok"


class FakeTx:
    audit_outbox = False

    def __init__(self, rows: list[dict[str, object] | None] | None = None) -> None:
        self.rows = list(rows or [])
        self.executed: list[tuple[str, tuple[object, ...] | None]] = []

    async def execute(self, sql: str, params: tuple[object, ...] | None = None) -> None:
        self.executed.append((sql, params))

    async def fetchone(
        self, sql: str, params: tuple[object, ...] | None = None
    ) -> dict[str, object] | None:
        self.executed.append((sql, params))
        return self.rows.pop(0) if self.rows else None

    async def fetchall(
        self, sql: str, params: tuple[object, ...] | None = None
    ) -> list[dict[str, object]]:
        row = await self.fetchone(sql, params)
        return [row] if row else []


@pytest.mark.asyncio
async def test_postgres_rate_limiter_paths() -> None:
    tx = FakeTx([{"bucket": "b", "count": 0}, {"count": 0}, None, {"now_ms": 100}])
    session = _PostgresSession(tx)
    await session.consume_many_distinct(
        [Bucket("b", 2, 10), Bucket("b", 2, 10), Bucket("off", 0, 1)],
        [Distinct("s", "a", 2, 10)],
        at_ms=50,
    )
    assert any("advisory_xact_lock" in sql for sql, _ in tx.executed)

    assert await rate_limit._database_now_ms(FakeTx([{"now_ms": 123}])) == 123
    await _PostgresSession(FakeTx()).consume_many_distinct([], [])

    postgres_session_value = _PostgresSession(FakeTx([{"bucket": "b", "count": 1}]))
    value_5 = [Bucket("b", 1, 10)]
    with pytest.raises(HttpError):
        await postgres_session_value.consume_many_distinct(value_5, [], at_ms=20)
    postgres_session_value_2 = _PostgresSession(FakeTx([{"count": 1}, None]))
    value_6 = [Distinct("s", "new", 1, 10)]
    with pytest.raises(HttpError):
        await postgres_session_value_2.consume_many_distinct([], value_6, at_ms=20)

    tx2 = FakeTx()
    limiter = PostgresRateLimiter(FakeDatabase(tx2))
    await limiter.initialize()
    await limiter.consume_many([], at_ms=1)

    async def op(session2: object) -> str:
        assert isinstance(session2, _PostgresSession)
        return "locked"

    assert await limiter.with_identity_lock("id", op) == "locked"


def test_plaintext_upstream_transport_fails_closed_outside_private_hosts(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    for url in (
        "http://8.8.8.8:8888",
        "http://hindsight.example.com",
        "http://134744072:8888",
        "http://0x08080808:8888",
    ):
        settings = config.RouterSettings(HINDSIGHT_BASE_URL=url)
        with pytest.raises(RuntimeError, match="must use https"):
            config.assert_auth_environment(settings)

    monkeypatch.setenv("HINDSIGHT_REQUIRE_SECURE_TRANSPORT", "true")
    settings = config.load_settings()
    assert settings.hindsight_require_secure_transport is True
    with pytest.raises(RuntimeError, match="requires an https HINDSIGHT_BASE_URL"):
        config.assert_auth_environment(settings)
    monkeypatch.delenv("HINDSIGHT_REQUIRE_SECURE_TRANSPORT")

    caplog.clear()
    for url in (
        "http://hindsight:8888",
        "http://10.0.0.5:8888",
        "http://192.168.1.20:8888",
        "http://169.254.1.1:8888",
        "http://[fd00::1]:8888",
        "http://hindsight.internal:8888",
        "https://hindsight.example.com",
    ):
        config.assert_auth_environment(config.RouterSettings(HINDSIGHT_BASE_URL=url))
    warned = {
        getattr(record, "reason", None)
        for record in caplog.records
        if record.msg == "configuration_warning"
    }
    assert "insecure-hindsight-transport" in warned


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "127.0.0.2", "[::1]"])
def test_loopback_http_transport_does_not_warn(host: str, caplog: pytest.LogCaptureFixture) -> None:
    settings = config.RouterSettings(HINDSIGHT_BASE_URL=f"http://{host}:8888")
    config.assert_auth_environment(settings)
    assert all(
        getattr(record, "reason", None) != "insecure-hindsight-transport"
        for record in caplog.records
    )


def test_empty_operator_tokens_remain_fail_closed() -> None:
    settings = config.RouterSettings(
        MEMORY_ROUTER_TOKEN="",
        MEMORY_ROUTER_ADMIN_TOKEN="",
        MEMORY_ROUTER_ADMIN_READ_TOKEN="",
        MEMORY_ROUTER_ADMIN_REVIEW_TOKEN="",
        MEMORY_ROUTER_ADMIN_CLEANUP_TOKEN="",
    )
    assert not auth.router_authorized(
        "Bearer ", config.secret_value(settings.memory_router_token), False
    )
    tokens = {
        "legacy": config.secret_value(settings.memory_router_admin_token),
        "read": config.secret_value(settings.memory_router_admin_read_token),
        "review": config.secret_value(settings.memory_router_admin_review_token),
        "cleanup": config.secret_value(settings.memory_router_admin_cleanup_token),
    }
    for scope in ("read", "review", "cleanup"):
        assert not auth.admin_authorized("Bearer ", scope, tokens)


def test_facade_writer_must_be_able_to_read_its_write_bank() -> None:
    with pytest.raises(ValueError, match="write_bank must be present in read_banks"):
        WriterRegistry.model_validate(
            {
                "writers": {
                    "write_only": {
                        "role": "writer",
                        "source": "application",
                        "write_bank": "custom",
                        "read_banks": [],
                    },
                    "main": {
                        "role": "default",
                        "source": "application",
                        "write_bank": "main",
                        "read_banks": ["research"],
                    },
                },
                "defaults": {
                    "unknown_writer_action": "review_queue",
                    "suspicious_content_action": "review_queue",
                },
            }
        )


@pytest.mark.parametrize("field", ["async", "document_tags"])
def test_retain_optional_fields_reject_explicit_null(field: str) -> None:
    with pytest.raises(HttpError):
        parse_retain_body({"items": [{"content": "x"}], field: None})


@pytest.mark.parametrize("field", ["max_tokens", "budget", "tags_match", "trace"])
def test_recall_optional_fields_reject_explicit_null(field: str) -> None:
    with pytest.raises(HttpError):
        parse_recall_body({"query": "x", field: None})


def test_recall_types_and_tags_remain_nullable() -> None:
    parsed = parse_recall_body({"query": "x", "types": None, "tags": None})
    assert parsed["types"] is None
    assert parsed["tags"] is None


def test_canonicalization_rejects_lossy_values() -> None:
    for value in (2**53, -(2**53), float("inf"), float("-inf"), float("nan"), "\ud800"):
        with pytest.raises(ValueError, match="JSON values only"):
            canonical_json(value)


@pytest.mark.parametrize("secure", [False, True])
@pytest.mark.parametrize(
    "url",
    [
        "ftp://hindsight:8888",
        "hindsight:8888",
        "//hindsight:8888",
        "https:///api",
        "https://",
        "https://hindsight:invalid",
        "https://hindsight:70000",
        "https://[::1",
        "https://hindsight/api?tenant=a",
        "https://hindsight/api?",
        "https://hindsight/api#fragment",
        "https://hindsight/api#",
        "https://user:secret@hindsight",
        "https://hind sight",
        "https://hindsight\x00",
        "https://hindsight\x7f",
        "https://[v1.foo]",
        "https://\ud800.test",
        "\nhttps://hindsight",
        "https://hindsight\\other",
    ],
)
def test_invalid_upstream_base_urls_fail_at_startup(url: str, secure: bool) -> None:
    settings = config.RouterSettings(
        HINDSIGHT_BASE_URL=url, HINDSIGHT_REQUIRE_SECURE_TRANSPORT=secure
    )
    with pytest.raises(RuntimeError, match=r"absolute http\(s\) URL"):
        config.assert_auth_environment(settings)


def test_secure_upstream_keeps_the_exact_configured_path() -> None:
    url = "https://hindsight.example.com:9443/tenant/CaseSensitive/"
    settings = config.RouterSettings(
        HINDSIGHT_BASE_URL=url, HINDSIGHT_REQUIRE_SECURE_TRANSPORT=True
    )
    config.assert_auth_environment(settings)
    assert settings.hindsight_base_url == url


@pytest.mark.parametrize("value", [0, -1])
def test_quarantine_item_size_must_be_positive(value: int) -> None:
    with pytest.raises(ValueError, match="QUARANTINE_MAX_ITEM_BYTES"):
        config.RouterSettings(QUARANTINE_MAX_ITEM_BYTES=value)


def test_other_quarantine_zero_limits_remain_supported() -> None:
    settings = config.RouterSettings(
        QUARANTINE_MAX_ITEM_BYTES=1,
        QUARANTINE_MAX_PENDING_ITEMS=0,
        QUARANTINE_MAX_PENDING_ITEMS_PER_WRITER=0,
        QUARANTINE_MAX_PENDING_ITEMS_PER_BANK=0,
        QUARANTINE_MAX_ENCRYPTED_BYTES=0,
    )
    assert settings.quarantine_max_item_bytes == 1
    assert settings.quarantine_max_pending_items == 0
    assert settings.quarantine_max_pending_items_per_writer == 0
    assert settings.quarantine_max_pending_items_per_bank == 0
    assert settings.quarantine_max_encrypted_bytes == 0
