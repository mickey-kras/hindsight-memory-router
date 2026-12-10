# Production readiness

[Documentation](../README.md) | [Repository](../../README.md)

[Application log schema and safety rules](logging.md).

This document tracks unresolved production-readiness findings.
Before you use this acceptance checklist, compare their status with the deployed version.

See [Architecture and runtime diagrams](../architecture/README.md) for the as-built workflows.

## Current status

| Area | Status | Note |
| --- | --- | --- |
| Request parsing and bounds | Ready | Strict JSON, size and depth bounds, schema validation |
| Authentication | Ready | Router and scoped admin auth fail closed |
| Retain security boundary | Ready | Full scan of strings and keys before the provider call |
| Recall security boundary | Ready | Scan of requests and results, and suppression during quarantine degradation |
| Quarantine encryption | Ready | Public-key-only router, AES-256-GCM payload encryption |
| Quarantine capacity, dedupe and rate limits | Ready | Atomic storage limits and request-family controls |
| Multi-bank recall degradation | Ready | Typed per-bank failure isolation |
| Provider response validation | Ready | Size, JSON, depth, finite-number and response-shape checks |
| Health and readiness contract | Ready | `/health/live` is router liveness. `/health` and `/health/ready` report healthy only with healthy router storage + Hindsight |
| Review concurrency | Ready | Snapshot checks and review claims |
| Protection against repeated review side effects | Ready | Explicit side-effect checkpoint states prevent blind replay |
| Ambiguous review side-effect reconciliation | Implemented | Reconciliation after an operator examination finalizes applied effects or postpones unapplied effects |
| Router provenance source | Implemented | Known writers use their registry source unless explicitly overridden |
| Build and publish artifact identity | Examine for the selected release | The workflow builds one time, scans that image, pushes it to both registries, asserts equal digests, and signs and attests the image |
| SonarQube Community gate | Examine for the selected release | `main` must pass the quality gate before publication. Each release tag must have a successful `main` publish run for the same commit |
| Structured logging and centralized logs | Deployment setup necessary | The router writes JSON logs. Configure a logging backend and retention |
| Production metrics and alerts | Partial | The opt-in `/metrics` endpoint covers the minimum counter set. Latency metrics, capacity-use metrics and alert rules are pending |

## Reconcile ambiguous review outcomes

An uncertain provider result leaves the item in `review_side_effect_started`.
This state prevents automatic replay.
Inspect Hindsight.
Follow the [review reconciliation procedure](quarantine-review.md#concurrency-and-interruption-recovery) with the expected snapshot and `confirmed_applied` or `confirmed_not_applied`.
Reconciliation records an audit event.
Never infer that a timeout means the write did not occur.

## Build and publish artifact identity

The publish workflow does these steps:

```text
source commit
-> build once
-> scan exact local image
-> push the same image to GHCR and Docker Hub
-> assert registry digest equality
-> sign/attest exact published digests
```

For the selected release, examine publication success, matching registry digests, signatures and attestations. See [releasing](../RELEASING.md).

## Provenance source

Known writers use their registry `source` unless the caller explicitly supplies a source. Unknown-writer quarantine retains the `openclaw` fallback. Preserve configured sources when upgrading if audit filters depend on them.

## SonarQube Community

SonarQube Community is one more `main` gate for maintainability and code quality. A failed gate prevents publication and creates or updates the technical-debt issue for the `main` pipeline. A release tag publishes only a commit that completed this workflow successfully on `main`.

## Structured logging and centralized logs

The router writes structured JSON logs. Configure a logging backend, retention, dashboards and alerts for your deployment. Grafana Loki and Grafana are one option.

Logging must expose stable fields that support machine queries.
These include request ID, event, operation, status or error code, duration, and the writer and bank identity where this is safe.
Logs must never contain request bodies, recalled memory content, credentials, secrets, or decrypted quarantine payloads.

Use Loki and Grafana for searchable retention and dashboards.
Configure alerts for authentication failures, Hindsight degradation, quarantine admission and capacity failures, rate limiting, sweeper failures, and unresolved review side effects.

Metrics and tracing are separate follow-up items. They are not part of the logging implementation.

## Health and operational telemetry

Health endpoints:

```text
/health/live  -> router process/event-loop liveness only
/health/ready -> router quarantine storage + Hindsight /health
/health       -> exact alias of /health/ready
/ready        -> deprecated alias of /health/ready
```

Readiness checks run router storage and Hindsight health checks concurrently.
Unauthenticated callers get only `{"status":"healthy"}` or `{"status":"unhealthy"}`.
A recognized router token or principal can get the validated, supported health fields of Hindsight.
The response omits unknown fields.
Failure of either dependency returns `503 {"status":"unhealthy"}`.
Health probes accept unauthenticated requests.

Operational telemetry is partially complete.
With `MEMORY_ROUTER_METRICS_ENABLED=true`, `GET /metrics` exposes the following metrics in Prometheus text format.
It must have admin read scope or a principal with a `quarantine.review` grant.

- Authentication failures by route class.
- HTTP 429 responses by route class.
- Quarantine 507 admission rejections by route class.
- Quarantine capacity rejections by limiting scope, including best-effort captures that return a degraded response.
- Failed or degraded Hindsight recall bank calls.
- Maintenance and sweeper failures.
- Review items in `review_side_effect_started` (a gauge that the router refreshes at scrape time).
- Principals at or above 80 percent of their pending limit, by capacity bucket (`memory_router_quarantine_principals_near_pending_cap`, a gauge).
- Pending items that expire in the warning period, by capacity bucket (`memory_router_quarantine_items_expiring_soon`, a gauge).
- Sync runs of the pull sources, by source and outcome (`memory_router_intake_sync_runs_total`).
- Items of the pull sources, by source and change (`memory_router_intake_sync_items_total`).
- Safety scans by kind, with the time that they waited for a scanner slot and the time that they ran (`memory_router_scans_total`, `memory_router_scan_wait_milliseconds_total`, `memory_router_scan_run_milliseconds_total`).
- The clean facade responses that the router did not scan again (`memory_router_clean_response_hits_total`).
- Requests to Hindsight and their time, by HTTP method (`memory_router_hindsight_requests_total`, `memory_router_hindsight_milliseconds_total`).

Divide a time total by its count to get a mean. A long wait shows too few scanner slots. A long Hindsight time shows a slow upstream query, which no scanner setting changes.

The two warning gauges have a `bucket` label only. They do not have a writer or principal label, because the number of principals has no fixed limit.
To find the principals, read `warnings` in `GET /admin/quarantine/stats`.

Still recommended on top of that minimum set:

- Hindsight availability and latency.
- Use of quarantine capacity.
- Request count, latency, and status by route class.

Alert on sustained `review_side_effect_started` items so an operator can investigate and reconcile them.

Use metrics for quarantine 413/429/507 responses, general 429 responses, and aged `review_side_effect_started` items.
Capacity rejections also emit throttled warnings with the limiting scope, projected usage, and configured limit.

## Scanner concurrency

`MEMORY_ROUTER_SCANNER_CONCURRENCY` sets the safety scan capacity of one router process.
The supported range is `1` to `16`. The default is `4`.
The router rejects a value outside this range at startup.

The value sets the number of scanner worker processes.
It also sets the number of concurrent scans that the router admits.
The two limits always have the same value, also after a shutdown and a restart of the scanner.

When all slots are in use, the router queues up to 32 scans from authenticated principal `GET` requests.
Each scan can wait for a slot for up to two seconds.
The router returns `503` with `Retry-After: 1` when this queue fills or the wait expires.
Other scans return the same error immediately when all slots are in use.

The router scans a facade response of 16 KiB or more in up to eight segments, one in each free slot.
The first segment uses a slot as one scan does. The other segments use only free slots, and the router keeps one slot free for other requests.
The segments give the same findings as one scan.
With a value of `1` or `2`, the router scans each response in one part.

A higher value lets one response use more segments. Do not set the value above the number of CPU cores that the router can use.
Each worker process uses about 60 MiB of memory.

The router keeps the digests of up to 2048 facade responses that had no finding.
The router does not scan a response again when its bytes, scan options and exceptions are the same.
The router scans a response with a finding each time. The digests stay in memory and a restart removes them.

## Extended response shapes

A response shape names the positions of a response that have a generated form: timestamps, generated identifiers and content hashes.
A value in such a position that has the generated form does not join other fields in the cross-field scan.
A value that does not have the form keeps the full scan. Free text always keeps the full scan.

The memory list, the entity list, the two graphs, the summary and the operations always use a shape.
`MEMORY_ROUTER_EXTENDED_RESPONSE_SHAPES=true` adds a shape for four more lists: documents, mental models, directives and audit logs.
The default is `false`. With the default, the router scans every key and value of these four lists as text.

The setting makes these lists faster to scan. An audit log page scans about 18 times faster and a mental model page about 11 times faster.
A document page gains less, because most of its fields are client text.
Client identifiers, names, content, tags and metadata keep the full scan with either value.

The value applies to each router process.
A host that runs three router processes with the value `4` can run twelve scanner workers.

Each worker is a separate Python process that keeps its memory until shutdown.
A small value keeps CPU and memory for other services.
It also causes more `503` responses when many requests arrive together.

To select a value, compare the results on the target host:

```sh
python scripts/scanner-benchmark.py --concurrency 1
python scripts/scanner-benchmark.py --concurrency 4
```

To measure the memory graph scan at the router limit of 50 memories, add `--payload graph --scans 8`.
The output then also has `graph_nodes`, `graph_edges`, and `response_kib`.

Run the commands on Linux from a checkout of this repository, with the router installed (`pip install -e .`) and no other load.
Each command starts the scanner with that value and runs 200 retain scans at full capacity.
It prints one JSON line with these fields:

| Field | Meaning |
| --- | --- |
| `scans_per_second` | Completed scans for each second |
| `latency_ms_p50`, `latency_ms_p95` | Scan latency in milliseconds |
| `peak_scanner_rss_mib` | Largest resident memory of all scanner processes together |

Use the smallest value that gives enough `scans_per_second` for your peak request rate.
Make sure that `peak_scanner_rss_mib` for each router process fits in the memory of the host.

## Review order

Work through unresolved items in this order:

1. Examine the publication digests, the signatures and the SonarQube gate for the selected release.
2. Configure a logging backend, retention and dashboards for the JSON log stream.
3. Configure production metrics and alerts.
   The minimum counter set is available through the opt-in `/metrics`.
   Latency metrics and capacity-use metrics are pending.

Update this checklist after you resolve each item.
Keep the runtime diagrams in the architecture document consistent with the implemented behavior.


