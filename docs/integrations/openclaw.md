# OpenClaw integration

[Documentation](../README.md) | [Repository](../../README.md)

Use the [integrations package](../../integrations/README.md) for per-agent credentials, assigned write and read banks, and HTTPS transport. Follow its [OpenClaw setup](../../integrations/docs/OPENCLAW.md) after creating matching [principal grants](../security/authentication.md).

## Hindsight 1.3.2 compatibility

The router forwards the new `tag_groups` and `cursor` query parameters on `GET /documents`.
The router scans the `next_cursor` value in the response as content.

The router does not forward the new `GET /mental-models/search` and `POST /memories/get` endpoints.

## Hindsight 1.3.1 compatibility

The router forwards the new `detail` query parameter on `GET /pages/tree`. The `basic` value does not calculate `is_stale`, so the response is faster.
Mental-model reads also accept `detail=basic`.

The router forwards the new `operation_id` and `otel_trace_id` filters on `GET /llm-requests`.

The router forwards `GET /stats/summary` with the required `start_date` and `end_date` parameters.
The response quotes memory text, so principals must have `memory.recall` for this read.

## Hindsight 1.3.0 compatibility

Hindsight 1.3.0 adds the knowledge-bank API below `/v1/default/knowledge-banks`. The router does not forward these endpoints.
A knowledge bank uses the same identifiers as a memory bank, but the router has no grants for knowledge banks.

Hindsight 1.3.0 also adds the `mcp_server_instructions` key to the bank configuration.
Hindsight sends this text to MCP clients that connect directly to its single-bank MCP endpoint.
The router does not expose that endpoint. It scans the key as part of each `PATCH /config` request.

List endpoints now decrease a `limit` that is too large instead of rejecting it. The forwarded routes, their query parameters and their response statuses do not change.

## Hindsight 1.2.3 compatibility

Hindsight 1.2.3 adds the `knowledge_banks` key to the bank configuration. With this key, reflect can search other banks.
The router rejects `PATCH /config` requests that set `knowledge_banks` with `403 cross_bank_config_denied`. This rule also applies to the `HINDSIGHT_API_KNOWLEDGE_BANKS` form.
The router does not forward the new `/observations/tree` endpoint.

## Hindsight 1.2.1 compatibility

Page requests use `/pages` instead of the deprecated `/knowledge-base` paths. Update clients that call the old paths directly.

The router accepts `exclude_pages` for mental-model lists and retains the `exclude_knowledge_pages` query alias. Page creation responses retain identifier validation and content scanning.

## Legacy upstream Hindsight plugin

The configuration below is for the upstream Hindsight plugin with the deprecated shared router-token mode. It is not the configuration of the per-agent plugin.

Configure the OpenClaw Hindsight plugin to connect to Memory Router:

```text
hindsightApiUrl = http://memory-router:8890
hindsightApiToken = MEMORY_ROUTER_TOKEN
dynamicBankId = false
bankId = <writer_id>
bankIdPrefix = unset
autoRecall = true
autoRetain = true
```

Writer IDs must exist in the configured Memory Router registry or their requests follow the unknown-writer quarantine policy.

Compatible clients in legacy token mode use the same values: router URL, router token, and writer ID as bank ID.

Denied: webhooks, file transfer, import, export, upstream metrics, LLM health, cross-writer listings and deprecated endpoints. The router's own opt-in metrics endpoint has separate [admin authorization](../reference/api.md).

Compatibility review covers Hindsight v1.2.0, including native memory-provider search and get.
The router still supports legacy mental-model routes.
CI and the daily upstream compatibility workflow check the latest stable release.
Review source changes before you update inventory hashes.

