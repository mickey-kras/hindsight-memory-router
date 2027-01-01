# Application logs

[Documentation](../README.md) | [Repository](../../README.md)

The logger writes one bounded JSON object to stdout per event.
The mandatory fields are `event`, `level`, `logger`, and `timestamp`.

Optional fields include `request_id`, `operation`, `maintenance_phase`, `request_method`, `upstream_method`, `error_kind`, `error_code`, `error_fingerprint`, `exception_type`, `body_bytes`, `upstream_status`, `http_status`, `outcome`, `request_duration_ms`, `operation_duration_ms`, `route_class`, `principal`, `bank`, `writer_id`, `reason`, `detector`, `timeout_ms`, `suppressed`, `credential_ref`, `decrypt_key_id`, `limit_check`, `response_bytes`, and `response_limit`.

Text caps are 128 for request IDs, writer IDs, and logger names, 64 for operation names, and 16 for methods.
`request_id` accepts `[A-Za-z0-9._:-]` from the client.
Clients must not put secrets in request IDs.
The router replaces invalid request IDs with generated IDs.
Writer registry IDs must match `[A-Za-z0-9._:-]{1,128}` and cannot be `.` or `..`.
Invalid registries fail startup.

The logger fingerprints other invalid writer IDs and logger names.
`error_fingerprint` is an allowlisted exception class or opaque raise-site hash.

Recall degradation events record the exception class name in `error_fingerprint`.
When an exception causes an `unexpected` event, `exception_type` contains the bounded class name.
Security audit failures use a fixed category in `reason` and can include an allowlisted `detector`.
For a quarantine write failure, `error_kind` and `http_status` come from the error code.
Two `error_kind` values of `blocked_content_capture_unavailable` show that the router did not try to store the blocked content:

- `scan-limit`: the scan stopped at a limit. `detector` gives the limit.
- `provider-credentials`: the content or its context can contain a credential.

The content stays blocked in the two cases.

For a `response-too-large` error, `limit_check` identifies the check that failed.
`response_limit` is the limit.
If the router measured the size, `response_bytes` contains it.

Each rejected request from an authenticated principal emits one unthrottled `request_rejected` event.
For a request without a principal, the router throttles `request_rejected` by route class, HTTP status, and error identifier.

Unhandled exceptions use `request_failed`.
`request_rejected` and `request_failed` record the route class, HTTP status, and a fixed error identifier.
For legacy text responses, the log uses a diagnostic identifier such as `denied_endpoint` or `internal_error`.
The record includes an authenticated principal and a bank from trusted configuration when available.
The router includes `body_bytes` only when it receives the complete request body during normal processing, including for invalid JSON.

`quarantine_capacity_rejected` records the limiting scope in `reason`, the projected usage in `capacity_requested`, and the limit in `capacity_limit`.
`quarantine_security_events_evicted` records the same two counts when a new security event removes the oldest ones.
The record includes the writer and bank when available.

`admin_action` records `credential_ref` when a security key confirmed the action.
`credential_ref` is the SHA-256 of the WebAuthn credential ID.
`decrypt_key_id` is the SHA-256 key ID of the recipient key that decrypted the approved item.
The logger accepts only 64 lowercase hex characters for both fields.
Logs never contain WebAuthn challenges, assertions, public keys, or console session tokens.

For an action on an enrolled principal (`principal_create`, `principal_code`, `principal_suspend`, `principal_resume`, `principal_revoke`), `principal` is that principal.
`principal_enrolled` records the principal and the ID of its new key when an agent host uses an enrolment code.
`enrolled_principal_unusable` records a principal whose role, owner or ID conflicts with the registry.
`owner_action` records a change that a person made to their own agent or bank. `principal` is the agent or the bank.
Logs never contain enrolment codes or tokens.

The logger drops unknown fields and invalid numbers.
Invalid enums use their safe fallback.
The logger drops records that it cannot safely format.
Logging never stops application flow.
If the pipeline cannot emit a record, it writes a bounded `{"event":"logging_write_failed","count":N}` marker to stderr.
The marker has a monotonic per-process count and no event fields.

## Values

- `error_kind`: `capacity`, `conflict`, `http`, `invalid-credentials`, `invalid-response`, `network`, `payload-too-large`, `provider-credentials`, `rate-limit`, `response-too-large`, `scan-limit`, `shutdown`, `storage`, `timeout`, `unexpected`, `worker-crash`
- `outcome`: `failed`, `degraded`, `healthy`, `unhealthy`
- `route_class`: `readiness`, `liveness`, `version`, `admin`, `metrics`, `memory`, `openclaw`, `unmatched`
- `operation`: values in `memory_router/logging_contract.py`, plus `facade_scan` and `openclaw_<allowlist operation>`
- `maintenance_phase`: `session-prune`, `review-recovery`, `expiry`, `event-retention`, `warning-webhook`. The logger drops other values.
- `reason`: `admin-cleanup-token-missing`, `admin-read-token-missing`, `admin-review-token-missing`, `anonymous-mode`, `application-shutdown`, `application-startup`, `asgi-application-error`, `direct-stdlib-log`, `hardware-key-assertion-invalid`, `hardware-key-binding-mismatch`, `hardware-key-mode-off-with-credentials`, `pq-wrap-without-ml-kem-key`, `hardware-key-registration-invalid`, `hardware-key-session-required`, `hardware-key-sign-count-conflict`, `hardware-key-unknown-credential`, `http-protocol-error`, `legacy-admin-token`, `legacy-router-token`, `suspicious-provider-response`, `suspicious-request`, `unknown-api-writer`, `reserved-field`, `router-token-missing`, `runtime-other`, `server-finished`, `server-running`, `server-started`, `server-stopping`, `unregistered-event`. Blocked recall aggregates also use the scanner finding reasons: `confusable-unicode`, `encoded-payload`, `excessive-autonomy`, `invisible-unicode`, `permission-rewrite`, `prompt-injection`, `secret-like`, `span-limit`, `split-instruction`, `tool-abuse`
- `limit_check`: the check that found a response too large. The values are:
  - `content-length`: the `Content-Length` header of the Hindsight response.
  - `response-body`: the bytes that the router read.
  - `bounded-graph`: the size of a graph after the router removed edges.
  - `scan-fields`: the field limit of the response scan. `response_limit` is in fields.
  - `scan-split-base64`: the work limit of the split Base64 scan. The log record has no `response_limit`.
- `detector`: the scanner detector or fixed limit label. Values are in `memory_router/logging_contract.py`. The logger drops other values, so matched content never goes into the log.

The `REASONS` set in `memory_router/logging_contract.py` also lists the fixed audit and capacity categories.

## Events

- Level `info`: `application_started`, `hindsight_readiness_recovered`, `intake_sync_completed`, `storage_readiness_recovered`
- Level `warning`: `authentication_failed`, `bank_unavailable`, `configuration_warning`, `edge_webhook_failed`, `audit_sink_failed`, `facade_scan_failed`, `reference_scan_failed`, `hardware_key_mode_disabled`, `hardware_key_rejected`, `hindsight_readiness_failed`, `hindsight_request_failed`, `intake_pipeline_failed`, `intake_progress_failed`, `intake_removal_failed`, `intake_removal_without_source`, `intake_result_withheld`, `intake_shelf_failed`, `intake_sync_failed`, `intake_translation_failed`, `principal_throttled`, `blocked_content_capture_unavailable`, `recall_aggregate_blocked`, `quarantine_capacity_rejected`, `quarantine_security_events_evicted`, `quarantine_placeholder_unavailable`, `quarantine_write_unavailable`, `readiness_orchestration_failed`, `request_rejected`, `storage_readiness_failed`
- Level `error`: `application_start_failed`, `application_stop_failed`, `authentication_audit_failed`, `human_auth_unavailable`, `logging_contract_violation`, `openclaw_security_audit_failed`, `principal_concurrency_release_failed`, `principal_concurrency_unavailable`, `principal_rate_unavailable`, `quarantine_sweeper_failed`, `recall_aggregate_audit_unavailable`, `recall_supplemental_audit_unavailable`, `request_failed`
- Uvicorn: `runtime_message` with a bounded `reason`. The logger drops the original text.

## Safety

The logger never records credentials, headers, URLs, paths, bodies, memory or query text, decrypted quarantine data, exception messages, or stack traces. It suppresses `httpx` and `httpcore` logs below the `warning` level. Uvicorn access logs are off.

Use `python -m memory_router` or the `memory-router` script.
If you start the Uvicorn CLI directly, it skips `RequestIdMiddleware`.
Programmatic Uvicorn defaults can replace safe handlers.
For embedded deployments, call `configure_logging()` after logging setup.
Use `log_config=None` and `access_log=False`.

Deployers are responsible for pre-attached `uvicorn.error` handlers.
These handlers must use the safe JSON format.

## Throttling and probe cache

- High-volume events: one per `(event, route_class, error_kind)` per minute. The next record includes `suppressed=N`.
- `quarantine_sweeper_failed` adds its allowlisted `maintenance_phase` to that throttle key.
  Each failed phase stays visible with its own suppressed count. Session pruning and event retention continue independently after failures. Expiry runs only after a successful review recovery. The sweeper failure metric counts failed iterations once, even if several phases fail. Cancellation adds no failure count or event.
- `recall_aggregate_blocked` and `intake_result_withheld` add their `reason` and `detector` to that throttle key. Each finding type stays visible.
- `quarantine_capacity_rejected` adds its `reason` to that throttle key. Each capacity scope stays visible.
- Uvicorn noise at the `warning` and `error` levels: one per `reason` per minute. The logger never throttles critical records.
- The log records a change of dependency readiness only after two equal observations. An unexpected failure of the readiness orchestration emits `readiness_orchestration_failed` immediately. The per-category minute throttle above applies to the next records. HTTP readiness responses use each probe result immediately.
- Readiness and anonymous `/version` cache success and failure for one second.
  They serve stale data for at most five seconds during one bounded refresh.
  Concurrent callers without a cached result get 503.
- The logger writes each authentication failure before the in-memory failure gate of the process.
  The router stores only admitted invalid-token attempts.
- Each worker keeps its own cache and throttle state.

The logger never throttles `logging_contract_violation`.
This keeps developer contract errors visible.

Use [production metrics](production-readiness.md) to track aged `review_side_effect_started` items.

`structlog==26.1.0` and all runtime packages are hash-pinned.

