# Environment variables

[Documentation](../README.md) | [Repository](../../README.md)

All tuning and deployment values below have built-in defaults.
Authentication credentials are optional. If you do not set them, authentication fails closed.
Startup validation rejects explicit invalid values.
You can also set each variable as a file in `/run/secrets`. See [secrets as files](../security/host-hardening.md#secrets-as-files).

`QUARANTINE_PUBLIC_KEY` has no default.
Only the default wrap provider, `rsa-oaep`, uses it.
`https-sidecar` uses its own provider settings.

| Variable                                   |              Built-in default | Purpose                                                         |
| ------------------------------------------ | ----------------------------: | --------------------------------------------------------------- |
| `MEMORY_ROUTER_HOST`                       |                   `127.0.0.1` | Bind address of the HTTP listener                               |
| `MEMORY_ROUTER_PORT`                       |                        `8890` | HTTP listener port                                              |
| `MEMORY_ROUTER_NETWORK_LABELS`             |                         empty | `<label>=<CIDR network>` entries that name peer networks in security events |
| `MEMORY_ROUTER_DEPLOYMENT_MODE`            |                      `single` | `single` or `cluster`                                           |
| `MEMORY_ROUTER_EXTERNAL_ADMIN_RATE_LIMIT`  |                       `false` | Confirms external shared admin limiting in cluster mode         |
| `MEMORY_ROUTER_METRICS_ENABLED`            |                       `false` | Expose `/metrics` (Prometheus text) behind admin read auth      |
| `MEMORY_ROUTER_TOKEN`                      |                          none | Deprecated router bearer token. The next major release removes it |
| `MEMORY_ROUTER_ADMIN_READ_TOKEN`           |                          none | Admin read scope                                                |
| `MEMORY_ROUTER_ADMIN_REVIEW_TOKEN`         |                          none | Admin review scope                                              |
| `MEMORY_ROUTER_ADMIN_CLEANUP_TOKEN`        |                          none | Admin cleanup scope                                             |
| `MEMORY_ROUTER_ADMIN_PRINCIPALS_TOKEN`     |                          none | Admin scope for enrolled principals                             |
| `MEMORY_ROUTER_ADMIN_TOKEN`                |                          none | Deprecated all-admin token. The next major release removes it   |
| `MEMORY_ROUTER_ALLOW_ANONYMOUS`            |                       `false` | Development-only anonymous router access. Only for loopback binds |
| `MEMORY_ROUTER_AUTH_FAILURE_RATE_LIMIT_MAX` |                         `120` | Authentication failures per route group (`router` or `admin`) in each window |
| `MEMORY_ROUTER_AUTH_FAILURE_RATE_LIMIT_WINDOW_MS` |                   `60000` | Authentication-failure rate-limit window in milliseconds        |
| `MEMORY_ROUTER_ADMIN_RATE_LIMIT_READ_MAX`  |                         `120` | Admin read requests in each window                              |
| `MEMORY_ROUTER_ADMIN_RATE_LIMIT_WRITE_MAX` |                          `30` | Admin write requests in each window                             |
| `MEMORY_ROUTER_ADMIN_RATE_LIMIT_WINDOW_MS` |                       `60000` | Admin rate-limit window                                         |
| `MEMORY_ROUTER_MAX_BODY_BYTES`             |                     `1048576` | Maximum size of a JSON request body                             |
| `MEMORY_ROUTER_SCANNER_CONCURRENCY`        |                           `4` | Safety scan worker processes and concurrent scans for each router process. Range: `1` to `16`. See [scanner concurrency](../operations/production-readiness.md#scanner-concurrency) |
| `MEMORY_ROUTER_EXTENDED_RESPONSE_SHAPES`  |                       `false` | Applies response shapes to four more lists. See [extended response shapes](../operations/production-readiness.md#extended-response-shapes) |
| `MEMORY_ROUTER_REGISTRY`                   |     `main` -> `main` registry | Optional registry JSON path                                     |
| `MEMORY_ROUTER_PRINCIPALS`                 |                          none | Path of the principal registry JSON. Sets per-agent mode        |
| `MEMORY_ROUTER_PRINCIPALS_JSON`            |                          none | Principal registry as a JSON string. Sets per-agent mode. Do not set it together with `MEMORY_ROUTER_PRINCIPALS` |
| `MEMORY_ROUTER_HUMAN_AUTH`                 |                          none | Optional JSON with the OIDC settings for human login. Only for principal mode |
| `MEMORY_ROUTER_INTAKE_SOURCES`             |                          none | Optional YAML with the knowledge intake sources. See [knowledge intake](../security/knowledge-intake.md) |
| `MEMORY_ROUTER_INTAKE_KEY_FILE`            |                          none | PEM file with the X25519 private key of the intake sources. See [knowledge intake](../security/knowledge-intake.md) |
| `MEMORY_ROUTER_INTAKE_KEY_DAYS`            |                          `90` | Lifetime in days of a contributor key that the admin API enrolls. See [knowledge intake](../security/knowledge-intake.md) |
| `MEMORY_ROUTER_INTAKE_RETAIN_CONCURRENCY`  |                           `0` | Most intake retain operations that Hindsight works on at one time, for each replica. `0` means no limit. See [knowledge intake](../security/knowledge-intake.md) |
| `MEMORY_ROUTER_INTAKE_SHELF_URL`           |                          none | Base URL of an OpenAI-compatible API that selects the shelf of intake documents. Without it, the operator selects the shelf. See [knowledge intake](../security/knowledge-intake.md) |
| `MEMORY_ROUTER_INTAKE_SHELF_MODEL`         |                          none | Model name for the shelf. Necessary with the URL |
| `MEMORY_ROUTER_INTAKE_SHELF_KEY_FILE`      |                          none | Path of a file with the API key of the shelf endpoint. Optional |
| `MEMORY_ROUTER_INTAKE_TRANSLATE_URL`       |                          none | Base URL of an OpenAI-compatible API that finds the language of intake documents and translates them. Without it, the router does not translate. See [knowledge intake](../security/knowledge-intake.md) |
| `MEMORY_ROUTER_INTAKE_TRANSLATE_MODEL`     |                          none | Model name for the translation. Necessary with the URL |
| `MEMORY_ROUTER_INTAKE_TRANSLATE_LANGUAGE`  |                          `en` | ISO 639-1 code of the language that the router translates to |
| `MEMORY_ROUTER_INTAKE_TRANSLATE_KEY_FILE`  |                          none | Path of a file with the API key of the translation endpoint. Optional |
| `MEMORY_ROUTER_INTAKE_URL`                 |                          none | Base URL of the intake routes for contributors. An invite contains it. HTTPS, or HTTP for `localhost` and a private IP address. See [knowledge intake](../security/knowledge-intake.md) |
| `HINDSIGHT_BASE_URL`                       |       `http://hindsight:8888` | Hindsight endpoint                                              |
| `HINDSIGHT_API_KEY`                        |                          none | Optional Hindsight API key                                      |
| `HINDSIGHT_REQUIRE_SECURE_TRANSPORT`       |                       `false` | Make HTTPS mandatory for all Hindsight upstreams and private hosts |
| `HINDSIGHT_TIMEOUT_MS`                     |                       `10000` | Hindsight request timeout                                       |
| `HINDSIGHT_MAX_RESPONSE_BYTES`             |                     `4194304` | Maximum upstream response bytes. Facade responses also have a 256 KiB limit (1 MiB for graphs, memory lists, LLM request lists and one document). Native retain acknowledgments have a 256 KiB scan limit |
| `HINDSIGHT_RETAIN_RATE_LIMIT_WRITER_MAX`   |                          `30` | Retain requests for each writer in each window                  |
| `HINDSIGHT_RETAIN_RATE_LIMIT_GLOBAL_MAX`   |                         `300` | Global retain requests in each window                           |
| `HINDSIGHT_RECALL_RATE_LIMIT_WRITER_MAX`   |                         `120` | Recall requests for each writer in each window                  |
| `HINDSIGHT_RECALL_RATE_LIMIT_GLOBAL_MAX`   |                        `1200` | Global recall requests in each window                           |
| `HINDSIGHT_RATE_LIMIT_WINDOW_MS`           |                       `60000` | Quota window for retain and recall                              |
| `HINDSIGHT_RETAIN_MAX_ITEMS`               |                         `100` | Maximum number of items in one retain                           |
| `HINDSIGHT_RETAIN_MAX_CONTENT_BYTES`       |                      `524288` | Aggregate retain string-content bound                           |
| `HINDSIGHT_RECALL_MAX_QUERY_BYTES`         |                       `32768` | Recall query bound                                              |
| `HINDSIGHT_RECALL_MAX_TOKENS`              |                        `8192` | Recall `max_tokens` ceiling                                     |
| `QUARANTINE_PUBLIC_KEY`                    |                          none | Necessary for `rsa-oaep` only. The private key must stay off the router host |
| `QUARANTINE_ADDITIONAL_PUBLIC_KEYS`        |                        unset | Optional extra `rsa-oaep` recipients. When set, new items use `version: 2` envelopes. See [multiple recipient keys](../security/quarantine.md#multiple-recipient-keys) |
| `QUARANTINE_RECIPIENT_ATTESTATIONS`        |                        unset | PIV attestation of each `rsa-oaep` recipient. Necessary with `QUARANTINE_HARDWARE_KEY_MODE=true`. See [attested decrypt recipients](../security/hardware-key-console.md#attested-decrypt-recipients) |
| `QUARANTINE_DATABASE_URL`                  | `sqlite:./data/quarantine.db` | SQLite or PostgreSQL quarantine database                        |
| `QUARANTINE_MAX_POSTPONES`                 |                           `3` | Maximum review postpones                                        |
| `QUARANTINE_MAX_ITEM_BYTES`                |                     `1048576` | Maximum encrypted item size. Must be positive                   |
| `QUARANTINE_MAX_PENDING_ITEMS`             |                        `1000` | Pending-item capacity of each bucket: blocked writes, blocked reads, and security events |
| `QUARANTINE_MAX_PENDING_ITEMS_PER_WRITER`  |                     automatic | Pending blocked writes of each writer. Without a value, the router splits `QUARANTINE_MAX_PENDING_ITEMS` across principals with a retain grant. `0` disables it |
| `QUARANTINE_MAX_PENDING_ITEMS_PER_BANK`    |                           `0` | Capacity of each bank for pending and postponed bank-scoped items. `0` disables it |
| `QUARANTINE_MAX_ENCRYPTED_BYTES`           |                   `104857600` | Encrypted-byte capacity of each bucket                          |
| `QUARANTINE_RATE_LIMIT_MAX`                |                          `30` | Quarantine writes for each scope in each window                 |
| `QUARANTINE_RATE_LIMIT_GLOBAL_MAX`         |                         `300` | Global quarantine writes in each window                         |
| `QUARANTINE_DISTINCT_FAMILY_LIMIT_MAX`     |                          `10` | Distinct request families for each writer in each window        |
| `QUARANTINE_REQUARANTINE_OPS_MAX`          |                        `1000` | Requarantine operations in each window                          |
| `QUARANTINE_RATE_LIMIT_WINDOW_MS`           |                       `60000` | Quarantine rate-limit window                                    |
| `QUARANTINE_ITEM_TTL_DAYS`                 |                          `30` | TTL of pending and postponed items. `0` disables it             |
| `QUARANTINE_SECURITY_EVENT_TTL_DAYS`       |                          `90` | TTL of security events. `0` uses the item TTL                   |
| `QUARANTINE_MAX_SECURITY_EVENTS`           |                       `10000` | Stored security events. A new one removes the oldest            |
| `QUARANTINE_EXPIRY_WARNING_DAYS`           |                           `7` | Days before expiry that an item counts as a warning. `0` disables it |
| `QUARANTINE_SWEEP_INTERVAL_SECONDS`        |                        `3600` | Sweep cadence. `0` disables the sweeper                         |
| `QUARANTINE_EVENT_RETENTION_DAYS`          |                          `90` | Audit-event retention. `0` keeps events forever                 |
| `QUARANTINE_EVENT_EXPORT_PATH`             |                        unset | JSONL file that gets audit events before retention pruning      |
| `MEMORY_ROUTER_AUDIT_SINK_URL`             |                        unset | Receives a copy of each audit event, off the router host        |
| `MEMORY_ROUTER_AUDIT_SINK_TOKEN`           |                        unset | Bearer token for the audit sink. Give it as a secret file        |
| `QUARANTINE_WARNING_WEBHOOK_URL`           |                        unset | URL that gets the queue warnings. Needs the sweeper             |
| `QUARANTINE_WRAP_PROVIDER`                 |                    `rsa-oaep` | DEK wrap provider: `rsa-oaep` or `https-sidecar`                |
| `QUARANTINE_WRAP_SIDECAR_URL`              |                       unset | Base URL of the wrap sidecar. HTTPS only, or HTTP on loopback   |
| `QUARANTINE_WRAP_SIDECAR_TOKEN`            |                       unset | Optional bearer token for the wrap sidecar                      |
| `QUARANTINE_WRAP_SIDECAR_TIMEOUT_MS`       |                        `5000` | Timeout of the single wrap call. Maximum `60000`                |
| `QUARANTINE_WRAP_SIDECAR_NAME`             |               `https-sidecar` | Provider name in envelope metadata. Format: `[A-Za-z0-9._-]{1,64}` |
| `QUARANTINE_WRAP_SIDECAR_VERSION`          |                           `1` | Provider version recorded in envelope metadata                  |
| `QUARANTINE_WRAP_SIDECAR_WRAPPED_KEY_BYTES` |                        `512` | Maximum wrapped-DEK size. It sets the 413 size charge           |
| `QUARANTINE_HARDWARE_KEY_MODE`             |                       `false` | When `true`, admin quarantine routes need a security key session. See [hardware-key console mode](../security/hardware-key-console.md) |
| `QUARANTINE_HARDWARE_KEY_SESSION_TTL_SECONDS` |                       `900` | Lifetime of a console session. Range: `60` to `3600`           |
| `QUARANTINE_HARDWARE_KEY_POSTPONE_STEP_UP` |                       `false` | When `true`, postpone also needs a new security key touch       |
| `QUARANTINE_PQ_WRAP`                       |                         `off` | `hybrid` or `pq-only` adds an ML-KEM-768 key wrap to new items. Needs `QUARANTINE_HARDWARE_KEY_MODE=true` and `rsa-oaep`. See [post-quantum key wrap](../security/hardware-key-console.md#post-quantum-key-wrap) |
| `WEBAUTHN_RP_ID`                           |                       unset | WebAuthn relying party ID: the console host name, without a port |
| `WEBAUTHN_ORIGINS`                         |                       unset | Comma-separated exact console origins, with the port            |
| `MEMORY_ROUTER_PUBLIC_EDGE_ENABLED`        |                       `false` | When `true`, the router starts the public OAuth edge. See [public OAuth edge](../security/public-edge.md) |
| `MEMORY_ROUTER_PUBLIC_EDGE_URL`            |                       unset | Public HTTPS origin of the edge. It is also the OAuth issuer    |
| `MEMORY_ROUTER_PUBLIC_EDGE_HOST`           |                   `127.0.0.1` | Bind address of the edge                                         |
| `MEMORY_ROUTER_PUBLIC_EDGE_PORT`           |                        `8891` | Bind port of the edge. It must not be `MEMORY_ROUTER_PORT`       |
| `MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN` |                       unset | Tailnet origin of the consent page. It must be in `WEBAUTHN_ORIGINS` |
| `MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS`     |                       unset | `host=principal` pairs: the connector principal of each redirect host |
| `MEMORY_ROUTER_PUBLIC_EDGE_CIMD_HOSTS`     |                       unset | Host names that can serve the metadata documents of clients     |
| `MEMORY_ROUTER_PUBLIC_EDGE_WEBHOOK_URL`    |                       unset | Receives a JSON event for each connector approval and its first token use |

The router binds `127.0.0.1` by default.
Set `MEMORY_ROUTER_HOST` to expose it on other interfaces. `MEMORY_ROUTER_ALLOW_ANONYMOUS=true` fails startup when the bind address is not loopback.

Boolean overrides accept only `true` or `false`. The router validates integer settings as non-negative or positive, as each setting specifies.

With `QUARANTINE_WRAP_PROVIDER=rsa-oaep` (the default), startup must have `QUARANTINE_PUBLIC_KEY`.
The value can be PEM or base64-encoded PEM.
`QUARANTINE_WRAP_PROVIDER=https-sidecar` does not use this value.
For `.env`/Compose, use base64-encoded PEM.
Use raw multi-line PEM only for direct injection into a non-Compose process environment.

Generate the matching private key on a trusted admin machine.
Never copy that private key to the router host.

`QUARANTINE_ADDITIONAL_PUBLIC_KEYS` lists more `rsa-oaep` recipient public keys.
For `.env`/Compose, use base64-encoded PEM entries separated by commas or whitespace.
Startup fails when an entry is not an RSA public key of at least 2048 bits. It also fails when keys repeat or when there are more than 8 recipients in total.
It also fails when you use the setting with `QUARANTINE_WRAP_PROVIDER=https-sidecar`.
New recipients apply to new items only.

`WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGINS` add the console security key routes under `/auth/console/`.
Set both values or neither.
Each origin must use HTTPS, with an exception for `http://localhost`.
The host of each origin must be the RP ID or a subdomain of the RP ID.
`QUARANTINE_HARDWARE_KEY_MODE=true` needs both values.
With `rsa-oaep`, the mode also needs `QUARANTINE_ADDITIONAL_PUBLIC_KEYS` and `QUARANTINE_RECIPIENT_ATTESTATIONS`.

`QUARANTINE_RECIPIENT_ATTESTATIONS` lists one PIV attestation for each `rsa-oaep` recipient.
Each entry is `<key_id>:<base64-pem-certificates>`. Put a comma or whitespace between the entries.
With the mode on, startup fails when a recipient has no valid attestation of YubiKey slot 9d.
While the mode is off, the router does not read the setting.
Startup fails when you use the setting with `QUARANTINE_WRAP_PROVIDER=https-sidecar`.

With the mode on, startup fails when the router has fewer than 2 enrolled security keys.
See [hardware-key console mode](../security/hardware-key-console.md) for enrollment and recovery.

The public OAuth edge is off by default.
With `MEMORY_ROUTER_PUBLIC_EDGE_ENABLED=true`, startup needs `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGINS`, `MEMORY_ROUTER_PUBLIC_EDGE_URL`, `MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN`, and `MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS`.
Startup also fails when the router has no enrolled security key, or when `MEMORY_ROUTER_ALLOW_ANONYMOUS=true`.
See [public OAuth edge](../security/public-edge.md).

Any environment variable beginning with `QUARANTINE_PRIVATE_KEY` causes router startup to fail.
Any `QUARANTINE*` variable containing `UNWRAP` also causes startup to fail.
Do not set these variables in the running router.
Unwrap endpoints and private-key material must never reach the router process.
Unwrap occurs only in the offline review tool.

