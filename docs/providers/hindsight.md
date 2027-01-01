# Hindsight upstream

[Documentation](../README.md) | [Repository](../../README.md)

Hindsight is the only memory backend implemented by Memory Router today.

Current topology:

```text
OpenClaw (Hindsight plugin) -> Memory Router -> Hindsight
```

Default endpoint:

```text
http://hindsight:8888
```

Override the endpoint with `HINDSIGHT_BASE_URL`.
The value must be an absolute HTTP(S) URL without credentials, query, or fragment.
Invalid URLs fail startup.
Path prefixes do not change.
Set `HINDSIGHT_API_KEY` when the Hindsight deployment uses authentication.

Upstream requests send `Accept-Encoding: identity`. Responses must omit `Content-Encoding` or use `identity`. The router rejects other encodings before it decodes the body. Thus, decompression cannot bypass the response-size limits.

The default HTTP endpoint is for an isolated Docker network shared only by Memory Router and Hindsight.
Plaintext `http` upstream URLs fail startup unless the host is private.
Private hosts include RFC1918/link-local addresses, loopback, `*.internal`, and single-label Docker service names.
Exempt hosts keep the `insecure-hindsight-transport` startup warning.
Set `HINDSIGHT_REQUIRE_SECURE_TRANSPORT=true` to make HTTPS mandatory for every upstream. This is important when you send `HINDSIGHT_API_KEY`.

## Facade policy

- `memory_router/facade_routes.py` holds the route allowlist. `openapi/openclaw.json` is the contract.
- In legacy shared-token mode (`MEMORY_ROUTER_TOKEN`), `{bank_id}` is a writer ID resolved to its configured write bank. In principal mode (`MEMORY_ROUTER_PRINCIPALS`), it is the literal target bank, and the bearer token must grant the requested operation on that bank.
- All GET operations use recall quotas. This includes `stats?refresh=true`. Reflect, dry-run extract, and dry-run refresh also use recall quotas. Other writes use retain quotas.
- Bodies use `MEMORY_ROUTER_MAX_BODY_BYTES` (default: 1 MiB). Retain, recall, and dry-run extract have stricter limits.
- Request bodies, queries, native recall results and supplemental fields, and facade responses share the process worker slots that `MEMORY_ROUTER_SCANNER_CONCURRENCY` sets (default: four). The queue has a limit.

  | Scan | Budget |
  | --- | --- |
  | Request body | 5 seconds |
  | Native recall result | 128 fields, 5 seconds |
  | Combined native recall response | 8,192 content fields, 30 seconds |
  | Query | 256 pairs, 10 seconds |
  | Response | 256 KiB (1 MiB for `graph`, `entities/graph`, `memories/list`, `llm-requests`, and `documents/{document_id}`), 8,192 fields, 30 seconds |

  A worker stops one second after its budget ends. A caller waits a maximum of one more second.

  The combined native recall response uses the batches and budgets of the facade response scan.
  The fixed Hindsight key names, generated identifiers, and certified scores use no content field.
  If the combined response exceeds a budget, the router blocks it with a `span-limit` finding.
  Each batch of the combined response starts with up to 512 bytes of each field group of the previous batch. Thus, the scan finds text that crosses a batch boundary.
  The facade response scan uses the same carry between its batches.
- The facade response scan knows the fixed structure of `graph`, `memories/list`, `entities`, `entities/graph`, `operations`, `operations/{operation_id}`, and `stats/summary`.
  In these responses, the Hindsight key names, generated identifiers, timestamps, and status values stay out of the text that the scan joins across fields.
  The scan examines each generated identifier alone. Free text, such as error messages, document IDs, and a task payload, keeps the full scan.
  A finding that crosses fields keeps a redacted excerpt of the value for the reviewer.
- The router sets the `limit` of `GET /graph` to a maximum of 50. If the request has no `limit`, the router adds `limit=50`. A larger memory graph exceeds the response scan budgets on a typical bank. Use `scripts/scanner-benchmark.py --payload graph` to measure the scan on your host.
- The number of graph edges increases about as the square of the number of memories. Thus, the node limit does not limit the edges. The router reads a graph response of up to 4 MiB from Hindsight. Then it keeps a maximum of 200 edges before the scan. First, each memory keeps its edge with the largest `weight`. Then each memory keeps its edge with the second largest `weight`. This continues until the router has 200 edges.
- If the router removes edges, the response gets `total_edges`, the number of edges from Hindsight. `total_units` does not change. If the graph is larger than 1 MiB after the router removes edges, the router sends `422 hindsight_response_too_large`. Use `--graph-edges-per-node 20` with the benchmark to measure a dense graph.
- The router sets the `limit` of `GET /entities/graph` to a maximum of 200. If the request has no `limit`, the router adds `limit=200`. The router reads an entity graph of up to 4 MiB from Hindsight. Then it keeps a maximum of 300 edges, with the same selection as for the memory graph. The entity graph keeps the `total_edges` value from Hindsight.
- The router sets the `limit` of `GET /memories/list` to a maximum of 100. A list of 200 memories exceeds the field limit of the scan.
- The router sets the `limit` of `GET /llm-requests` to a maximum of 100 calls. With `group`, the maximum is 20 operation runs, because Hindsight returns each run complete. Runs with many calls can still exceed a limit and return `422 hindsight_response_too_large`.
- If a request to `GET /llm-requests` with `group` has no `limit`, the router adds `limit=20`. For the two lists, the response gives the applied `limit` and the `total`. To get the next page, add the applied `limit` to `offset`.
- A request worker, capacity, hard timeout, or shutdown failure returns `503 request_scan_unavailable`. If a read-response worker or capacity fails, or the scan stops at its time limit, the router sends `503 facade_scan_unavailable`. Both include `Retry-After: 1`. If a read response is larger than its byte limit or the field limit of the scan, the router sends `422 hindsight_response_too_large` without `Retry-After`. The error message and the `hindsight_request_failed` log record identify the limit. To prevent this error, request fewer items. After a successful upstream facade write, a response-scan failure returns `502 hindsight_response_scan_unavailable` without `Retry-After`. Operational scanner failures and scan limits do not quarantine content. Request scanner findings keep their existing behavior: block or quarantine.
- The split Base64 scan also has a work limit. A read response that uses all of it gets `422 hindsight_response_too_large`. Ordinary names and prose do not use it. The scan follows a possible encoded prefix across later fields and does not stop at it. See [Base64](../../SECURITY.md#base64). If the scan also finds encoded content, the router quarantines the response.
- Native retain acknowledgments must be JSON objects and pass the same bounded full-response scan, including numeric leaf spellings. The router keeps safe synchronous and asynchronous acknowledgments, operation IDs, usage, and additive fields.
- The router removes unknown query parameters before scanning.
- Recall scans do not use the digits after the decimal point of a number as a card number. Hindsight scores and trace values are fractions. The scan examines the integer part of each number.
- Recall scans also mask the digits of UUID identifiers before the card-number check. Other text in the same field stays in the scan.
- These two rules apply only to recall results and supplemental fields. Retain content and facade responses use the full numeric and identifier scan.

The router denies and quarantines these routes: webhooks, file transfer, import, export, metrics, provider-credential LLM health probes, cross-writer listings, and deprecated upstream routes.

## Failure mapping

`HINDSIGHT_TIMEOUT_MS` must be positive.

| Hindsight result | Router response |
| --- | --- |
| Timeout | `504 hindsight_timeout` |
| Facade 4xx except 401/403 | Same status, sanitized `hindsight_http_error` |
| Facade read response over its byte limit, the scan field limit, or the work limit of the split Base64 scan | `422 hindsight_response_too_large` |
| Facade write response over 256 KiB | `502 hindsight_response_too_large` |
| Native retain acknowledgment that is not a JSON object | `502 hindsight_invalid_response` |
| Native retain acknowledgment or post-write facade response scanner unavailable or more than the scan limit | `502 hindsight_response_scan_unavailable` |
| Unsafe native retain acknowledgment or facade response | `502 hindsight_unsafe_response` |
| Unexpected 2xx status or disallowed empty success body | `502 hindsight_invalid_response` |
| Failure of a request scanner worker, busy capacity, hard timeout, or shutdown | `503 request_scan_unavailable` |
| Native recall-result or supplemental scanner worker failure, busy capacity, hard timeout, or shutdown | `503 recall_scan_unavailable` |
| Failure of a read-response facade scanner worker, busy capacity, or the time limit | `503 facade_scan_unavailable` |
| Redirect, 401/403, 5xx, network, or malformed response | Typed 502 |

The router never returns upstream error response bodies.

A failed native retain acknowledgment check does not show if the write completed.
Definite upstream HTTP 4xx rejection does not carry this warning.
These post-write errors tell callers to examine the status before a retry.
They omit `Retry-After` and never retry or queue the retain for replay.
Scanner findings are not a new retain request.

A facade response-scan outage after a successful upstream write carries the same uncertainty warning.
It also has no `Retry-After` or replay.
Request-scan failures occur before the upstream write and keep their existing `503` behavior.

Optional bodies treat no body and JSON `null` the same. Mandatory bodies must be JSON objects. Bodyless upstream requests omit `Content-Type`.

A typed recall failure affects only the Hindsight read bank that failed.
If all configured read banks fail, recall returns empty results.
Unexpected application or database failures still propagate.
The router does not show them as Hindsight degradation.

## Consumption limits

Retain and recall have separate per-writer and global sliding-window budgets. Request bounds return `413`. Quota exhaustion returns `429 hindsight_rate_limited` with `Retry-After`.

All router replicas share the PostgreSQL-backed limits. Authenticated requests use quota before the content scan. Thus, blocked or quarantined scans, upstream failures, and response-scan failures count. Unknown writers and cheap structural failures do not.

The router supports no other memory backends.


