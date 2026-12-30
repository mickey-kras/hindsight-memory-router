from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Iterable
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import httpx
from pydantic import (
    BeforeValidator,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticUseDefault
from pydantic_settings import BaseSettings, SettingsConfigDict

from .envelope import KEY_WRAP_TOKEN_RE
from .hardware_key_settings import (
    DEFAULT_SESSION_TTL_SECONDS,
    MAX_SESSION_TTL_SECONDS,
    MIN_SESSION_TTL_SECONDS,
    RecipientAttestation,
    WebAuthnSettings,
    parse_webauthn_origins,
    validate_rp_id,
)
from .key_wrap import (
    ADDITIONAL_PUBLIC_KEYS_SETTING,
    DEFAULT_SIDECAR_NAME,
    DEFAULT_SIDECAR_TIMEOUT_MS,
    DEFAULT_SIDECAR_WRAPPED_KEY_BYTES,
    MAX_SIDECAR_TIMEOUT_MS,
    assert_sidecar_url,
    decode_recipient_public_keys,
    split_public_key_list,
)
from .logging import log_event
from .logging_contract import WRITER_ID_PATTERN
from .models import WriterRegistry
from .pq_wrap import PqWrapMode
from .principals import PrincipalRegistry, load_principal_registry, parse_principal_registry
from .public_edge import (
    PublicEdgeSettings,
    connector_principals,
    consent_origin,
    issuer_origin,
    metadata_hosts,
)
from .recipient_attestation import (
    ATTESTATIONS_SETTING,
    RecipientCheck,
    check_recipients,
    require_attested,
)
from .request_client import NETWORK_LABELS_SETTING, parse_network_labels
from .scan_executor import DEFAULT_SCAN_CONCURRENCY, MAX_SCAN_CONCURRENCY

logger = logging.getLogger(__name__)
DEFAULT_DATABASE_URL = "sqlite:./data/quarantine.db"
# Docker and Compose mount secrets here; each file is named after its setting.
SECRETS_DIR = Path("/run/secrets")
_INTEGER_ERROR = "must be an integer"

DEFAULT_REGISTRY = WriterRegistry.model_validate(
    {
        "writers": {
            "main": {
                "role": "default",
                "source": "application",
                "write_bank": "main",
                "read_banks": ["main"],
            }
        },
        "defaults": {
            "unknown_writer_action": "review_queue",
            "suspicious_content_action": "review_queue",
        },
    }
)


def _exact_integer(value: Any) -> int:
    if value == "":
        raise PydanticUseDefault()
    if isinstance(value, bool):
        raise ValueError(_INTEGER_ERROR)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 10)
        except ValueError as exc:
            raise ValueError(_INTEGER_ERROR) from exc
    raise ValueError(_INTEGER_ERROR)


def _exact_boolean(value: Any) -> bool:
    if value == "":
        raise PydanticUseDefault()
    if isinstance(value, bool):
        return value
    if value == "true":
        return True
    if value == "false":
        return False
    raise ValueError("must be true or false")


def _bind_host(value: Any) -> str:
    if value == "":
        raise PydanticUseDefault()
    if not isinstance(value, str):
        raise ValueError("must be a string")
    return value


NonNegativeInt = Annotated[int, BeforeValidator(_exact_integer), Field(ge=0)]
PositiveInt = Annotated[int, BeforeValidator(_exact_integer), Field(ge=1)]
ExactBool = Annotated[bool, BeforeValidator(_exact_boolean)]
ScannerConcurrency = Annotated[
    int,
    BeforeValidator(_exact_integer),
    Field(ge=1, le=MAX_SCAN_CONCURRENCY),
]


class RouterSettings(BaseSettings):
    model_config = SettingsConfigDict(
        case_sensitive=True,
        extra="ignore",
    )

    memory_router_host: Annotated[str, BeforeValidator(_bind_host)] = Field(
        "127.0.0.1", validation_alias="MEMORY_ROUTER_HOST"
    )
    memory_router_port: PositiveInt = Field(8890, validation_alias="MEMORY_ROUTER_PORT")
    memory_router_network_labels: str = Field("", validation_alias=NETWORK_LABELS_SETTING)
    memory_router_max_body_bytes: PositiveInt = Field(
        1_048_576, validation_alias="MEMORY_ROUTER_MAX_BODY_BYTES"
    )
    memory_router_scanner_concurrency: ScannerConcurrency = Field(
        DEFAULT_SCAN_CONCURRENCY, validation_alias="MEMORY_ROUTER_SCANNER_CONCURRENCY"
    )
    memory_router_extended_response_shapes: ExactBool = Field(
        False, validation_alias="MEMORY_ROUTER_EXTENDED_RESPONSE_SHAPES"
    )
    memory_router_token: SecretStr | None = Field(None, validation_alias="MEMORY_ROUTER_TOKEN")
    memory_router_allow_anonymous: ExactBool = Field(
        False, validation_alias="MEMORY_ROUTER_ALLOW_ANONYMOUS"
    )
    memory_router_admin_token: SecretStr | None = Field(
        None, validation_alias="MEMORY_ROUTER_ADMIN_TOKEN"
    )
    memory_router_admin_read_token: SecretStr | None = Field(
        None, validation_alias="MEMORY_ROUTER_ADMIN_READ_TOKEN"
    )
    memory_router_admin_review_token: SecretStr | None = Field(
        None, validation_alias="MEMORY_ROUTER_ADMIN_REVIEW_TOKEN"
    )
    memory_router_admin_cleanup_token: SecretStr | None = Field(
        None, validation_alias="MEMORY_ROUTER_ADMIN_CLEANUP_TOKEN"
    )
    memory_router_admin_principals_token: SecretStr | None = Field(
        None, validation_alias="MEMORY_ROUTER_ADMIN_PRINCIPALS_TOKEN"
    )
    memory_router_admin_rate_limit_read_max: PositiveInt = Field(
        120, validation_alias="MEMORY_ROUTER_ADMIN_RATE_LIMIT_READ_MAX"
    )
    memory_router_admin_rate_limit_write_max: PositiveInt = Field(
        30, validation_alias="MEMORY_ROUTER_ADMIN_RATE_LIMIT_WRITE_MAX"
    )
    memory_router_admin_rate_limit_window_ms: PositiveInt = Field(
        60_000, validation_alias="MEMORY_ROUTER_ADMIN_RATE_LIMIT_WINDOW_MS"
    )
    memory_router_auth_failure_rate_limit_max: PositiveInt = Field(
        120, validation_alias="MEMORY_ROUTER_AUTH_FAILURE_RATE_LIMIT_MAX"
    )
    memory_router_auth_failure_rate_limit_window_ms: PositiveInt = Field(
        60_000, validation_alias="MEMORY_ROUTER_AUTH_FAILURE_RATE_LIMIT_WINDOW_MS"
    )
    memory_router_registry: str | None = Field(None, validation_alias="MEMORY_ROUTER_REGISTRY")
    memory_router_principals: str | None = Field(None, validation_alias="MEMORY_ROUTER_PRINCIPALS")
    memory_router_intake_sources: str | None = Field(
        None, validation_alias="MEMORY_ROUTER_INTAKE_SOURCES"
    )
    memory_router_intake_key_file: str | None = Field(
        None, validation_alias="MEMORY_ROUTER_INTAKE_KEY_FILE"
    )
    memory_router_intake_url: str | None = Field(None, validation_alias="MEMORY_ROUTER_INTAKE_URL")
    memory_router_intake_translate_url: str | None = Field(
        None, validation_alias="MEMORY_ROUTER_INTAKE_TRANSLATE_URL"
    )
    memory_router_intake_translate_model: str | None = Field(
        None, validation_alias="MEMORY_ROUTER_INTAKE_TRANSLATE_MODEL"
    )
    memory_router_intake_translate_language: str = Field(
        "en", validation_alias="MEMORY_ROUTER_INTAKE_TRANSLATE_LANGUAGE"
    )
    memory_router_intake_translate_key_file: str | None = Field(
        None, validation_alias="MEMORY_ROUTER_INTAKE_TRANSLATE_KEY_FILE"
    )
    memory_router_intake_shelf_url: str | None = Field(
        None, validation_alias="MEMORY_ROUTER_INTAKE_SHELF_URL"
    )
    memory_router_intake_shelf_model: str | None = Field(
        None, validation_alias="MEMORY_ROUTER_INTAKE_SHELF_MODEL"
    )
    memory_router_intake_shelf_key_file: str | None = Field(
        None, validation_alias="MEMORY_ROUTER_INTAKE_SHELF_KEY_FILE"
    )
    memory_router_intake_retain_concurrency: int = Field(
        0, ge=0, le=64, validation_alias="MEMORY_ROUTER_INTAKE_RETAIN_CONCURRENCY"
    )
    memory_router_intake_key_days: int = Field(
        90, ge=1, le=3650, validation_alias="MEMORY_ROUTER_INTAKE_KEY_DAYS"
    )
    memory_router_principals_json: SecretStr | None = Field(
        None, validation_alias="MEMORY_ROUTER_PRINCIPALS_JSON"
    )
    memory_router_human_auth: str | None = Field(None, validation_alias="MEMORY_ROUTER_HUMAN_AUTH")
    memory_router_deployment_mode: Literal["single", "cluster"] = Field(
        "single", validation_alias="MEMORY_ROUTER_DEPLOYMENT_MODE"
    )
    memory_router_external_admin_rate_limit: ExactBool = Field(
        False, validation_alias="MEMORY_ROUTER_EXTERNAL_ADMIN_RATE_LIMIT"
    )
    memory_router_metrics_enabled: ExactBool = Field(
        False, validation_alias="MEMORY_ROUTER_METRICS_ENABLED"
    )

    quarantine_database_url: str = Field(
        DEFAULT_DATABASE_URL,
        validation_alias="QUARANTINE_DATABASE_URL",
        exclude=True,
        repr=False,
    )
    quarantine_public_key: str = Field("", validation_alias="QUARANTINE_PUBLIC_KEY")
    quarantine_additional_public_keys: str = Field(
        "", validation_alias=ADDITIONAL_PUBLIC_KEYS_SETTING
    )
    quarantine_recipient_attestations: str = Field("", validation_alias=ATTESTATIONS_SETTING)
    quarantine_max_item_bytes: PositiveInt = Field(
        1_048_576, validation_alias="QUARANTINE_MAX_ITEM_BYTES"
    )
    quarantine_max_pending_items: NonNegativeInt = Field(
        1_000, validation_alias="QUARANTINE_MAX_PENDING_ITEMS"
    )
    # Unset splits QUARANTINE_MAX_PENDING_ITEMS across principals that can retain.
    quarantine_max_pending_items_per_writer: NonNegativeInt | None = Field(
        None, validation_alias="QUARANTINE_MAX_PENDING_ITEMS_PER_WRITER"
    )
    quarantine_max_pending_items_per_bank: NonNegativeInt = Field(
        0, validation_alias="QUARANTINE_MAX_PENDING_ITEMS_PER_BANK"
    )
    quarantine_max_encrypted_bytes: NonNegativeInt = Field(
        104_857_600, validation_alias="QUARANTINE_MAX_ENCRYPTED_BYTES"
    )
    quarantine_rate_limit_max: NonNegativeInt = Field(
        30, validation_alias="QUARANTINE_RATE_LIMIT_MAX"
    )
    quarantine_rate_limit_window_ms: NonNegativeInt = Field(
        60_000, validation_alias="QUARANTINE_RATE_LIMIT_WINDOW_MS"
    )
    quarantine_rate_limit_global_max: NonNegativeInt = Field(
        300, validation_alias="QUARANTINE_RATE_LIMIT_GLOBAL_MAX"
    )
    quarantine_distinct_family_limit_max: NonNegativeInt = Field(
        10, validation_alias="QUARANTINE_DISTINCT_FAMILY_LIMIT_MAX"
    )
    quarantine_requarantine_ops_max: NonNegativeInt = Field(
        1_000, validation_alias="QUARANTINE_REQUARANTINE_OPS_MAX"
    )
    quarantine_item_ttl_days: NonNegativeInt = Field(
        30, validation_alias="QUARANTINE_ITEM_TTL_DAYS"
    )
    # Security events stay this long. With 0, they use QUARANTINE_ITEM_TTL_DAYS.
    quarantine_security_event_ttl_days: NonNegativeInt = Field(
        90, validation_alias="QUARANTINE_SECURITY_EVENT_TTL_DAYS"
    )
    # At this count, a new security event removes the oldest one. With 0, there is no limit.
    quarantine_max_security_events: NonNegativeInt = Field(
        10_000, validation_alias="QUARANTINE_MAX_SECURITY_EVENTS"
    )
    quarantine_expiry_warning_days: NonNegativeInt = Field(
        7, validation_alias="QUARANTINE_EXPIRY_WARNING_DAYS"
    )
    quarantine_warning_webhook_url: str = Field(
        "", validation_alias="QUARANTINE_WARNING_WEBHOOK_URL"
    )
    quarantine_max_postpones: NonNegativeInt = Field(3, validation_alias="QUARANTINE_MAX_POSTPONES")
    quarantine_sweep_interval_seconds: NonNegativeInt = Field(
        3_600, validation_alias="QUARANTINE_SWEEP_INTERVAL_SECONDS"
    )
    quarantine_event_retention_days: NonNegativeInt = Field(
        90, validation_alias="QUARANTINE_EVENT_RETENTION_DAYS"
    )
    quarantine_event_export_path: str = Field("", validation_alias="QUARANTINE_EVENT_EXPORT_PATH")
    audit_sink_url: str = Field("", validation_alias="MEMORY_ROUTER_AUDIT_SINK_URL")
    audit_sink_token: SecretStr | None = Field(
        None, validation_alias="MEMORY_ROUTER_AUDIT_SINK_TOKEN", exclude=True, repr=False
    )
    quarantine_wrap_provider: Literal["rsa-oaep", "https-sidecar"] = Field(
        "rsa-oaep", validation_alias="QUARANTINE_WRAP_PROVIDER"
    )
    quarantine_wrap_sidecar_url: str = Field("", validation_alias="QUARANTINE_WRAP_SIDECAR_URL")
    quarantine_wrap_sidecar_token: SecretStr | None = Field(
        None, validation_alias="QUARANTINE_WRAP_SIDECAR_TOKEN", exclude=True, repr=False
    )
    quarantine_wrap_sidecar_timeout_ms: Annotated[
        int, BeforeValidator(_exact_integer), Field(ge=1, le=MAX_SIDECAR_TIMEOUT_MS)
    ] = Field(5_000, validation_alias="QUARANTINE_WRAP_SIDECAR_TIMEOUT_MS")
    quarantine_wrap_sidecar_name: str = Field(
        DEFAULT_SIDECAR_NAME, validation_alias="QUARANTINE_WRAP_SIDECAR_NAME"
    )
    quarantine_wrap_sidecar_version: PositiveInt = Field(
        1, validation_alias="QUARANTINE_WRAP_SIDECAR_VERSION"
    )
    quarantine_wrap_sidecar_wrapped_key_bytes: PositiveInt = Field(
        512, validation_alias="QUARANTINE_WRAP_SIDECAR_WRAPPED_KEY_BYTES"
    )
    quarantine_hardware_key_mode: ExactBool = Field(
        False, validation_alias="QUARANTINE_HARDWARE_KEY_MODE"
    )
    quarantine_pq_wrap: PqWrapMode = Field("off", validation_alias="QUARANTINE_PQ_WRAP")
    quarantine_hardware_key_session_ttl_seconds: Annotated[
        int,
        BeforeValidator(_exact_integer),
        Field(ge=MIN_SESSION_TTL_SECONDS, le=MAX_SESSION_TTL_SECONDS),
    ] = Field(
        DEFAULT_SESSION_TTL_SECONDS, validation_alias="QUARANTINE_HARDWARE_KEY_SESSION_TTL_SECONDS"
    )
    quarantine_hardware_key_postpone_step_up: ExactBool = Field(
        False, validation_alias="QUARANTINE_HARDWARE_KEY_POSTPONE_STEP_UP"
    )
    webauthn_rp_id: str = Field("", validation_alias="WEBAUTHN_RP_ID")
    webauthn_origins: str = Field("", validation_alias="WEBAUTHN_ORIGINS")
    public_edge_enabled: ExactBool = Field(
        False, validation_alias="MEMORY_ROUTER_PUBLIC_EDGE_ENABLED"
    )
    public_edge_url: str = Field("", validation_alias="MEMORY_ROUTER_PUBLIC_EDGE_URL")
    public_edge_host: Annotated[str, BeforeValidator(_bind_host)] = Field(
        "127.0.0.1", validation_alias="MEMORY_ROUTER_PUBLIC_EDGE_HOST"
    )
    public_edge_port: PositiveInt = Field(8891, validation_alias="MEMORY_ROUTER_PUBLIC_EDGE_PORT")
    public_edge_consent_origin: str = Field(
        "", validation_alias="MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN"
    )
    public_edge_cimd_hosts: str = Field("", validation_alias="MEMORY_ROUTER_PUBLIC_EDGE_CIMD_HOSTS")
    public_edge_principals: str = Field("", validation_alias="MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS")
    public_edge_webhook_url: str = Field(
        "", validation_alias="MEMORY_ROUTER_PUBLIC_EDGE_WEBHOOK_URL"
    )

    hindsight_base_url: str = Field("http://hindsight:8888", validation_alias="HINDSIGHT_BASE_URL")
    hindsight_api_key: SecretStr | None = Field(None, validation_alias="HINDSIGHT_API_KEY")
    hindsight_require_secure_transport: ExactBool = Field(
        False, validation_alias="HINDSIGHT_REQUIRE_SECURE_TRANSPORT"
    )
    hindsight_timeout_ms: PositiveInt = Field(10_000, validation_alias="HINDSIGHT_TIMEOUT_MS")
    hindsight_max_response_bytes: PositiveInt = Field(
        4 * 1024 * 1024, validation_alias="HINDSIGHT_MAX_RESPONSE_BYTES"
    )
    hindsight_retain_rate_limit_writer_max: PositiveInt = Field(
        30, validation_alias="HINDSIGHT_RETAIN_RATE_LIMIT_WRITER_MAX"
    )
    hindsight_retain_rate_limit_global_max: PositiveInt = Field(
        300, validation_alias="HINDSIGHT_RETAIN_RATE_LIMIT_GLOBAL_MAX"
    )
    hindsight_recall_rate_limit_writer_max: PositiveInt = Field(
        120, validation_alias="HINDSIGHT_RECALL_RATE_LIMIT_WRITER_MAX"
    )
    hindsight_recall_rate_limit_global_max: PositiveInt = Field(
        1_200, validation_alias="HINDSIGHT_RECALL_RATE_LIMIT_GLOBAL_MAX"
    )
    hindsight_rate_limit_window_ms: PositiveInt = Field(
        60_000, validation_alias="HINDSIGHT_RATE_LIMIT_WINDOW_MS"
    )
    hindsight_retain_max_items: PositiveInt = Field(
        100, validation_alias="HINDSIGHT_RETAIN_MAX_ITEMS"
    )
    hindsight_retain_max_content_bytes: PositiveInt = Field(
        524_288, validation_alias="HINDSIGHT_RETAIN_MAX_CONTENT_BYTES"
    )
    hindsight_recall_max_query_bytes: PositiveInt = Field(
        32_768, validation_alias="HINDSIGHT_RECALL_MAX_QUERY_BYTES"
    )
    hindsight_recall_max_tokens: PositiveInt = Field(
        8_192, validation_alias="HINDSIGHT_RECALL_MAX_TOKENS"
    )

    @field_validator(
        "memory_router_token",
        "memory_router_admin_token",
        "memory_router_admin_read_token",
        "memory_router_admin_review_token",
        "memory_router_admin_cleanup_token",
        "memory_router_admin_principals_token",
    )
    @classmethod
    def validate_token_length(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and 0 < len(value.get_secret_value()) < 32:
            raise ValueError("must contain at least 32 characters")
        return value

    @field_validator("memory_router_network_labels")
    @classmethod
    def validate_network_labels(cls, value: str) -> str:
        parse_network_labels(value)
        return value

    @model_validator(mode="after")
    def validate_deployment(self) -> RouterSettings:
        if self.memory_router_principals and secret_value(self.memory_router_principals_json):
            raise ValueError(
                "MEMORY_ROUTER_PRINCIPALS and MEMORY_ROUTER_PRINCIPALS_JSON are mutually exclusive"
            )
        if self.memory_router_allow_anonymous and not is_loopback_host(self.memory_router_host):
            raise ValueError(
                "MEMORY_ROUTER_ALLOW_ANONYMOUS=true requires a loopback MEMORY_ROUTER_HOST"
            )
        if (
            self.memory_router_deployment_mode == "cluster"
            and not self.quarantine_database_url.startswith(("postgres://", "postgresql://"))
        ):
            raise ValueError("cluster deployment requires PostgreSQL quarantine storage")
        if (
            self.memory_router_deployment_mode == "cluster"
            and not self.memory_router_external_admin_rate_limit
        ):
            raise ValueError(
                "cluster deployment requires MEMORY_ROUTER_EXTERNAL_ADMIN_RATE_LIMIT=true"
            )
        _validate_hardware_key_settings(self)
        public_edge_settings(self)
        if self.quarantine_wrap_provider == "https-sidecar":
            _validate_sidecar_settings(self)
        else:
            _validate_rsa_oaep_settings(self)
        return self


def _validate_hardware_key_settings(settings: RouterSettings) -> None:
    rp_id, origins = settings.webauthn_rp_id, settings.webauthn_origins
    if settings.quarantine_hardware_key_mode and not (rp_id and origins.strip()):
        raise ValueError(
            "QUARANTINE_HARDWARE_KEY_MODE=true requires WEBAUTHN_RP_ID and WEBAUTHN_ORIGINS"
        )
    if bool(rp_id) != bool(origins.strip()):
        raise ValueError("WEBAUTHN_RP_ID and WEBAUTHN_ORIGINS must be set together")
    if rp_id:
        parse_webauthn_origins(validate_rp_id(rp_id), origins)
    if settings.quarantine_pq_wrap != "off" and not (
        settings.quarantine_hardware_key_mode and settings.quarantine_wrap_provider == "rsa-oaep"
    ):
        # The ML-KEM keys are on security keys, which only the mode enrolls as recipients.
        raise ValueError(
            "QUARANTINE_PQ_WRAP requires QUARANTINE_HARDWARE_KEY_MODE=true and "
            "QUARANTINE_WRAP_PROVIDER=rsa-oaep"
        )


def public_edge_settings(settings: RouterSettings) -> PublicEdgeSettings | None:
    """Public OAuth edge settings; None keeps the edge server absent."""
    if not settings.public_edge_enabled:
        return None
    if not settings.webauthn_rp_id:
        raise ValueError(
            "MEMORY_ROUTER_PUBLIC_EDGE_ENABLED=true requires WEBAUTHN_RP_ID and WEBAUTHN_ORIGINS"
        )
    if settings.memory_router_allow_anonymous:
        raise ValueError(
            "MEMORY_ROUTER_PUBLIC_EDGE_ENABLED=true requires MEMORY_ROUTER_ALLOW_ANONYMOUS=false"
        )
    if settings.public_edge_port == settings.memory_router_port:
        raise ValueError("MEMORY_ROUTER_PUBLIC_EDGE_PORT must differ from MEMORY_ROUTER_PORT")
    rp_id = settings.webauthn_rp_id
    issuer = issuer_origin(settings.public_edge_url)
    consent = consent_origin(
        rp_id,
        settings.public_edge_consent_origin,
        parse_webauthn_origins(rp_id, settings.webauthn_origins),
    )
    if consent == issuer:
        raise ValueError(
            "MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN must be a tailnet-only origin, "
            "not MEMORY_ROUTER_PUBLIC_EDGE_URL"
        )
    return PublicEdgeSettings(
        issuer,
        settings.public_edge_host,
        settings.public_edge_port,
        consent,
        connector_principals(settings.public_edge_principals),
        metadata_hosts(settings.public_edge_cimd_hosts),
        _webhook_url(settings.public_edge_webhook_url, "MEMORY_ROUTER_PUBLIC_EDGE_WEBHOOK_URL"),
    )


def webauthn_settings(settings: RouterSettings) -> WebAuthnSettings | None:
    """WebAuthn relying-party settings; None keeps the console enrollment routes absent."""
    if not settings.webauthn_rp_id:
        return None
    return WebAuthnSettings(
        rp_id=settings.webauthn_rp_id,
        origins=parse_webauthn_origins(settings.webauthn_rp_id, settings.webauthn_origins),
        mode=settings.quarantine_hardware_key_mode,
        session_ttl_seconds=settings.quarantine_hardware_key_session_ttl_seconds,
        postpone_step_up=settings.quarantine_hardware_key_postpone_step_up,
        pq_wrap=settings.quarantine_pq_wrap,
        recipients=tuple(
            RecipientAttestation(check.key_id, check.attested)
            for check in _recipient_checks(settings)
        ),
    )


def additional_public_keys(settings: RouterSettings) -> tuple[str, ...]:
    """Additional rsa-oaep recipients; empty keeps today's single-key envelopes."""
    return split_public_key_list(settings.quarantine_additional_public_keys)


def _recipient_checks(settings: RouterSettings) -> tuple[RecipientCheck, ...]:
    """Attestation checks of the rsa-oaep recipients; empty outside hardware-key mode."""
    if not settings.quarantine_hardware_key_mode or settings.quarantine_wrap_provider != "rsa-oaep":
        return ()
    keys = decode_recipient_public_keys(
        settings.quarantine_public_key, additional_public_keys(settings)
    )
    return check_recipients(keys, settings.quarantine_recipient_attestations)


def _validate_rsa_oaep_settings(settings: RouterSettings) -> None:
    sidecar_overrides = {
        "QUARANTINE_WRAP_SIDECAR_URL": settings.quarantine_wrap_sidecar_url,
        "QUARANTINE_WRAP_SIDECAR_TOKEN": secret_value(settings.quarantine_wrap_sidecar_token),
        "QUARANTINE_WRAP_SIDECAR_TIMEOUT_MS": (
            None
            if settings.quarantine_wrap_sidecar_timeout_ms == DEFAULT_SIDECAR_TIMEOUT_MS
            else settings.quarantine_wrap_sidecar_timeout_ms
        ),
        "QUARANTINE_WRAP_SIDECAR_NAME": (
            None
            if settings.quarantine_wrap_sidecar_name == DEFAULT_SIDECAR_NAME
            else settings.quarantine_wrap_sidecar_name
        ),
        "QUARANTINE_WRAP_SIDECAR_VERSION": (
            None
            if settings.quarantine_wrap_sidecar_version == 1
            else settings.quarantine_wrap_sidecar_version
        ),
        "QUARANTINE_WRAP_SIDECAR_WRAPPED_KEY_BYTES": (
            None
            if settings.quarantine_wrap_sidecar_wrapped_key_bytes
            == DEFAULT_SIDECAR_WRAPPED_KEY_BYTES
            else settings.quarantine_wrap_sidecar_wrapped_key_bytes
        ),
    }
    injected = next((name for name, value in sidecar_overrides.items() if value), None)
    if injected:
        raise ValueError(f"{injected} requires QUARANTINE_WRAP_PROVIDER=https-sidecar")
    additional = additional_public_keys(settings)
    if additional:
        # Fail closed at startup: every recipient must parse, be RSA >= 2048 and distinct.
        decode_recipient_public_keys(settings.quarantine_public_key, additional)
    elif settings.quarantine_hardware_key_mode:
        # https-sidecar owns its keys, so only rsa-oaep needs a second recipient here.
        raise ValueError(
            "QUARANTINE_HARDWARE_KEY_MODE=true with QUARANTINE_WRAP_PROVIDER=rsa-oaep "
            f"requires at least 2 decrypt recipients; set {ADDITIONAL_PUBLIC_KEYS_SETTING}"
        )
    require_attested(_recipient_checks(settings))


def _validate_sidecar_settings(settings: RouterSettings) -> None:
    if not settings.quarantine_wrap_sidecar_url:
        raise ValueError(
            "QUARANTINE_WRAP_SIDECAR_URL is required when QUARANTINE_WRAP_PROVIDER=https-sidecar"
        )
    try:
        assert_sidecar_url(settings.quarantine_wrap_sidecar_url)
    except RuntimeError as exc:
        raise ValueError(str(exc)) from None
    if settings.quarantine_additional_public_keys.strip():
        raise ValueError(
            f"{ADDITIONAL_PUBLIC_KEYS_SETTING} requires QUARANTINE_WRAP_PROVIDER=rsa-oaep"
        )
    if settings.quarantine_recipient_attestations.strip():
        raise ValueError(f"{ATTESTATIONS_SETTING} requires QUARANTINE_WRAP_PROVIDER=rsa-oaep")
    if not KEY_WRAP_TOKEN_RE.fullmatch(settings.quarantine_wrap_sidecar_name):
        raise ValueError("QUARANTINE_WRAP_SIDECAR_NAME must match [A-Za-z0-9._-]{1,64}")


def _settings_error_message(exc: ValidationError) -> str:
    error = exc.errors()[0]
    location = error.get("loc", ())
    name = str(location[0]) if location else "memory-router settings"
    error_type = error.get("type")
    context = error.get("ctx")
    if error_type == "greater_than_equal" and isinstance(context, dict):
        return f"{name} must be >= {context['ge']}"
    if error_type == "less_than_equal" and isinstance(context, dict):
        return f"{name} must be <= {context['le']}"
    if name == "MEMORY_ROUTER_DEPLOYMENT_MODE" and error_type == "literal_error":
        return "MEMORY_ROUTER_DEPLOYMENT_MODE must be single or cluster"
    if isinstance(context, dict) and isinstance(context.get("error"), ValueError):
        detail = str(context["error"])
        return detail if not location else f"{name} {detail}"
    return f"invalid {name}"


def _validated_settings(values: dict[str, Any]) -> RouterSettings:
    try:
        return RouterSettings(**values)
    except ValidationError as exc:
        raise RuntimeError(_settings_error_message(exc)) from None


def load_settings(*, quarantine_database_url: str | None = None) -> RouterSettings:
    values: dict[str, Any] = {}
    if quarantine_database_url is not None:
        values["QUARANTINE_DATABASE_URL"] = quarantine_database_url
    if SECRETS_DIR.is_dir():
        _refuse_duplicate_secrets(SECRETS_DIR)
        values["_secrets_dir"] = SECRETS_DIR
    return _validated_settings(values)


def _refuse_duplicate_secrets(directory: Path) -> None:
    for field in RouterSettings.model_fields.values():
        name = field.validation_alias
        if isinstance(name, str) and name in os.environ and (directory / name).exists():
            raise RuntimeError(f"set {name} as an environment variable or a secret file, not both")


def validate_settings(settings: RouterSettings) -> RouterSettings:
    values = {
        alias: getattr(settings, name)
        for name, field in RouterSettings.model_fields.items()
        if isinstance(alias := field.validation_alias, str)
    }
    return _validated_settings(values)


def secret_value(value: SecretStr | None) -> str | None:
    return value.get_secret_value() if value is not None else None


def principal_mode(settings: RouterSettings) -> bool:
    return bool(settings.memory_router_principals) or bool(
        secret_value(settings.memory_router_principals_json)
    )


def load_configured_principal_registry(settings: RouterSettings) -> PrincipalRegistry | None:
    if settings.memory_router_principals:
        return load_principal_registry(settings.memory_router_principals)
    document = secret_value(settings.memory_router_principals_json)
    return parse_principal_registry(document) if document else None


def load_registry(path: str | None = None) -> WriterRegistry:
    if not path:
        return DEFAULT_REGISTRY.model_copy(deep=True)
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    try:
        registry = WriterRegistry.model_validate(value)
    except ValidationError as exc:
        raise RuntimeError("invalid writer registry") from exc
    for writer_id in registry.writers:
        if writer_id in {".", ".."} or not WRITER_ID_PATTERN.fullmatch(writer_id):
            raise RuntimeError("writer id must match [A-Za-z0-9._:-]{1,128} and cannot be . or ..")
    return registry


def assert_no_private_key_environment() -> None:
    injected = next((name for name in os.environ if _forbidden_quarantine_variable(name)), None)
    if injected:
        raise RuntimeError(f"{injected} must not be available to the memory-router process")


def _forbidden_quarantine_variable(name: str) -> bool:
    if name.startswith("QUARANTINE_PRIVATE_KEY"):
        return True
    return name.startswith("QUARANTINE") and "UNWRAP" in name


def is_loopback_host(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host or "").is_loopback
    except ValueError:
        return False


_OBFUSCATED_IPV4_HOST_RE = re.compile(r"\d+|0[xX][0-9a-fA-F]+")


def is_private_upstream_host(host: str | None) -> bool:
    if is_loopback_host(host):
        return True
    if not host:
        return False
    try:
        return ip_address(host).is_private
    except ValueError:
        # host is a DNS name rather than an IP literal; apply hostname rules.
        pass
    if _OBFUSCATED_IPV4_HOST_RE.fullmatch(host):
        return False
    return host.endswith(".internal") or "." not in host


def _warn_configuration(conditions: Iterable[tuple[bool, str]]) -> None:
    for condition, reason in conditions:
        if condition:
            log_event(
                logger,
                "warning",
                "configuration_warning",
                operation="configuration",
                outcome="degraded",
                reason=reason,
            )


def _webhook_url(url: str, name: str) -> str:
    """An empty URL, or an absolute one without credentials that is https off private networks."""
    if not url:
        return url
    try:
        httpx.URL(url)
        parts = urlsplit(url)
        valid = (
            parts.scheme in {"http", "https"}
            and bool(parts.hostname)
            and parts.username is None
            and parts.password is None
            and not any(character.isspace() or ord(character) < 32 for character in url)
            and (parts.scheme == "https" or is_private_upstream_host(parts.hostname))
        )
    except (ValueError, httpx.InvalidURL):
        valid = False
    if not valid:
        raise ValueError(
            f"{name} must be an absolute URL without credentials,"
            " and must use https outside private networks"
        )
    return url


def _assert_warning_webhook(settings: RouterSettings) -> None:
    try:
        _webhook_url(settings.quarantine_warning_webhook_url, "QUARANTINE_WARNING_WEBHOOK_URL")
        _webhook_url(settings.audit_sink_url, "MEMORY_ROUTER_AUDIT_SINK_URL")
    except ValueError as exc:
        raise RuntimeError(str(exc)) from None


def _assert_hindsight_transport(settings: RouterSettings) -> None:
    base_url = settings.hindsight_base_url
    try:
        httpx.URL(base_url)
        hindsight_url = urlsplit(base_url)
        valid = (
            hindsight_url.scheme in {"http", "https"}
            and bool(hindsight_url.hostname)
            and hindsight_url.port != 0
            and hindsight_url.username is None
            and hindsight_url.password is None
            and not any(character.isspace() or ord(character) < 32 for character in base_url)
            and not any(character in base_url for character in ("?", "#", "\\"))
        )
    except (ValueError, httpx.InvalidURL):
        valid = False
    if not valid:
        raise RuntimeError(
            "HINDSIGHT_BASE_URL must be an absolute http(s) URL without credentials, query, or fragment"
        )
    if hindsight_url.scheme == "http":
        if settings.hindsight_require_secure_transport:
            raise RuntimeError(
                "HINDSIGHT_REQUIRE_SECURE_TRANSPORT=true requires an https HINDSIGHT_BASE_URL"
            )
        if not is_private_upstream_host(hindsight_url.hostname):
            raise RuntimeError(
                "HINDSIGHT_BASE_URL must use https outside private networks"
                " and docker service names"
            )
    _warn_configuration(
        [
            (
                hindsight_url.scheme == "http" and not is_loopback_host(hindsight_url.hostname),
                "insecure-hindsight-transport",
            )
        ]
    )


def assert_auth_environment(settings: RouterSettings) -> None:
    principals = principal_mode(settings)
    if settings.memory_router_human_auth and not principals:
        raise RuntimeError(
            "MEMORY_ROUTER_HUMAN_AUTH requires MEMORY_ROUTER_PRINCIPALS"
            " or MEMORY_ROUTER_PRINCIPALS_JSON"
        )
    _assert_hindsight_transport(settings)
    _assert_warning_webhook(settings)
    if principals:
        if secret_value(settings.memory_router_token):
            raise RuntimeError(
                "MEMORY_ROUTER_TOKEN must be unset when a principal registry is configured"
            )
        if settings.memory_router_allow_anonymous:
            raise RuntimeError(
                "MEMORY_ROUTER_ALLOW_ANONYMOUS must be false "
                "when a principal registry is configured"
            )
    router_missing = not principals and not secret_value(settings.memory_router_token)
    legacy = bool(secret_value(settings.memory_router_admin_token))
    read = bool(secret_value(settings.memory_router_admin_read_token))
    review = bool(secret_value(settings.memory_router_admin_review_token))
    cleanup = bool(secret_value(settings.memory_router_admin_cleanup_token))
    _warn_configuration(
        [
            (router_missing and settings.memory_router_allow_anonymous, "anonymous-mode"),
            (router_missing and not settings.memory_router_allow_anonymous, "router-token-missing"),
            (bool(secret_value(settings.memory_router_token)), "legacy-router-token"),
            (legacy, "legacy-admin-token"),
            (not legacy and not (read or review), "admin-read-token-missing"),
            (not legacy and not review, "admin-review-token-missing"),
            (not legacy and not cleanup, "admin-cleanup-token-missing"),
        ]
    )
