# Quarantine security

[Documentation](../README.md) | [Repository](../../README.md)

The router can send unknown writers, suspicious requests, suspicious recalled memories, denied endpoints, and selected security events to encrypted quarantine.

The default encryption boundary with RSA:

```text
payload -> canonical SHA-256 -> AES-256-GCM -> RSA-wrapped data key -> SQLite/PostgreSQL
```

With the default `rsa-oaep` provider, the running router gets only the RSA public key. Any environment variable whose name begins with `QUARANTINE_PRIVATE_KEY` causes configured router startup to fail.

For the default `rsa-oaep` provider, generate the quarantine RSA keypair on a trusted admin machine.
Keep the private key in a password manager, secret manager, or encrypted offline storage.
Give only the public key to the router deployment.
The default deployment with Docker Compose never creates, mounts, or stores private review material.

Example key generation on the trusted admin machine:

```bash
umask 077
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out quarantine-private.pem
openssl pkey -in quarantine-private.pem -pubout -out quarantine-public.pem
```

There is no shared or default private key. Initial setup does not weaken quarantine encryption.

## Pluggable DEK wrap providers

The data-encryption key (DEK) wrap is pluggable behind one provider interface with two transports:

- `rsa-oaep` (default): the current in-process RSA-OAEP-SHA256 wrap. Envelopes do not change, and existing review tools can always decrypt them (`version: 1`, no `provider` block). Optional [extra recipients](#multiple-recipient-keys) produce `version: 2` envelopes.
- `https-sidecar`: the router POSTs the freshly generated DEK to a configured wrap sidecar. It uses `POST {url}/wrap` with request `{"dek_b64": ...}` and response `{"wrapped_key_b64": ...}`. The router stores the returned wrapped key.

Provider envelopes keep `version: 1` and add an `encryption.provider` block (`{name, version}`).
AES-GCM AAD binds that block together with `key_wrap`. The offline review tool selects its unwrap method from that block.
The router never unwraps keys.

The PEM decryption routine for legacy envelopes rejects provider metadata without RSA fallback.
The separate authenticated [review agent](../operations/quarantine-review.md#provider-wrapped-and-hardware-key-review) selects a provider by exact `key_wrap` and `encryption.provider` identity.
It verifies the complete envelope before it returns the decrypted object to the console.
The envelope parser rejects malformed provider blocks and names that cannot pass the provider's own validation after serialization.

Sidecar behavior fails closed. The router calls the sidecar one time for each wrap, with no retry. This prevents ambiguous duplicate wraps.
`QUARANTINE_WRAP_SIDECAR_TIMEOUT_MS` sets the time limit of each call (maximum 60000). The router stops the response stream at 64 KiB. The router strictly validates responses.

The router rejects wrapped keys larger than `QUARANTINE_WRAP_SIDECAR_WRAPPED_KEY_BYTES`. The size count is never too low.
Transport, HTTP, and validation failures return `502`/`504`. Logs exclude DEKs, payloads, tokens, and response bodies.
The sidecar URL must use `https`. The router accepts `http` only for loopback.

`QUARANTINE_WRAP_SIDECAR_TOKEN` supplies an optional bearer token for authentication.
Startup rejects sidecar settings unless `QUARANTINE_WRAP_PROVIDER=https-sidecar`.
Wrap requests send `Accept-Encoding: identity`. Responses must omit `Content-Encoding` or use `identity`.
The router rejects other encodings before body decoding.

Each quarantine store permits up to five active asynchronous wrap attempts. Attempts consume quota before they wait for a wrap slot.
The wrap step holds no database identity transaction or limiter connection. After the wrap, the router examines the review state, deduplication, and capacity again. It uses a short identity lock and an atomic storage transaction.
Failed or canceled admissions keep their quota charge.

Cancellation releases the local wrap slot. RSA work that runs in another thread can continue to completion. Remote sidecar work can also continue to completion.
For this reason, the slot limit is not a hard limit on that work.

Before wrapping, admission reads the row by its actual deduplication identity. It captures a fingerprint of the complete stored row.
The fingerprint includes the encrypted envelope, counters, review state, and metadata.
Existing identities use their stored quarantine ID during encryption and in the returned result. This includes legacy IDs.

After wrapping, the storage transaction locks the current row and compares it with the snapshot.
If an existing row changed, conflicting evidence returns `409 quarantine_write_stale`. The failure changes neither the item nor its events.
The same evidence with the same routing and security metadata can still refresh the item and increase `requarantine_count`.
For a `security_event` or `blocked_content` item, see [Deduplication](#deduplication).
This applies even when concurrent attempts have different server admission timestamps.

Under the row lock, this exception compares the incoming plaintext with one substitution. The incoming plaintext cannot change.
It replaces only incoming `created_at` with the current encrypted envelope’s valid `created_at`.
Every other plaintext field must match the stored SHA-256.
The transaction then stores and returns the incoming envelope and its actual SHA-256 normally.
A deduplication key alone never proves that two items of evidence are the same.

To retry after a conflict, start a new, complete admission. Include a new read and wrap.
Sequential changes succeed when the snapshot does not change. This applies even with equal timestamps or a replica clock that is behind.
Timestamps do not set the write order. Review-state conflicts have priority.

Rejected attempts keep their quota charge.

If cleanup or expiry removed the row, admission can insert it again if the row is not there at storage time.
The snapshot check protects changed existing evidence. It does not give a deletion tombstone.
The router suppresses recalled evidence that loses an admission race. It preserves unrelated safe recalled results.
Query and placeholder audit conflicts follow the existing degradation behavior.

Any environment variable whose name begins with `QUARANTINE_PRIVATE_KEY` causes router startup to fail.
Any `QUARANTINE*` variable containing `UNWRAP` also causes startup to fail.
Unwrap endpoints and private-key material must never reach the router process.

## Multiple recipient keys

Multi-recipient wrapping is off by default.
With only `QUARANTINE_PUBLIC_KEY`, envelopes do not change: `version: 1` with one `wrapped_key_b64`.

Set `QUARANTINE_ADDITIONAL_PUBLIC_KEYS` to add independent recipients to the `rsa-oaep` provider.
Generate each keypair separately, for example on its own hardware token. Never copy a private key between keys.
The private key of any one recipient decrypts an item.

The value is a list of public keys:

- For `.env`/Compose, use base64-encoded PEM entries separated by commas or whitespace.
- For direct injection into a non-Compose process environment, raw concatenated PEM blocks also work.

Startup fails closed when an entry does not parse as an RSA public key or has fewer than 2048 bits.
It also fails closed when a key repeats `QUARANTINE_PUBLIC_KEY` or another entry.
The total, including `QUARANTINE_PUBLIC_KEY`, is at most 8 recipients.
The setting requires `QUARANTINE_WRAP_PROVIDER=rsa-oaep`. If you also set `https-sidecar`, startup fails.
Error messages name the entry, never the key material.

With more recipients, the router writes `version: 2` envelopes.
It wraps the item DEK once for each recipient, `QUARANTINE_PUBLIC_KEY` first, then the other keys in order.
`encryption.wrapped_keys` replaces `wrapped_key_b64`:

```json
{
  "version": 2,
  "quarantine_id": "q_20261201T090000000Z_0123456789abcdef",
  "created_at": "2026-12-01T09:00:00.000Z",
  "reason": "suspicious_content",
  "writer_id": "main",
  "sha256": "<64 hex>",
  "encryption": {
    "algorithm": "AES-256-GCM",
    "key_wrap": "RSA-OAEP-SHA256",
    "aad": "metadata-v1",
    "wrapped_keys": [
      {"key_id": "<64 hex, primary key>", "wrapped_key_b64": "<base64>"},
      {"key_id": "<64 hex, second key>", "wrapped_key_b64": "<base64>"}
    ],
    "iv_b64": "<base64>",
    "tag_b64": "<base64>"
  },
  "ciphertext_b64": "<base64>"
}
```

Each `key_id` is the lowercase hex SHA-256 of the recipient's DER SubjectPublicKeyInfo.
Compute it for a public key on the admin machine:

```bash
openssl pkey -pubin -in recipient-public.pem -outform DER | openssl dgst -sha256
```

AES-GCM AAD binds the complete `wrapped_keys` list in order.
Version 2 envelopes are native RSA-OAEP-SHA256 only and never have a `provider` block.
The envelope parser rejects duplicate or malformed key IDs, empty lists, more than 8 entries, and a `wrapped_key_b64` field next to `wrapped_keys`.

Review tools select the wrap with the key ID of the key that they hold. They never try other wraps:

- The PEM decryption routine, the offline `memory-router-decrypt-quarantine` CLI, and the console's imported-key path derive the key ID from the private key.
- The PKCS#11 provider of the review agent derives the key ID from the public modulus and exponent of the token-held key. This lookup does not need a touch.
- An external native RSA provider must supply `recipient_key_id()`.

A key without a matching wrap fails with a clear "not a recipient" error.
Review tools released before this change reject `version: 2` with `unsupported quarantine envelope version`.
Upgrade the review agent, the console, and the offline CLI before you set `QUARANTINE_ADDITIONAL_PUBLIC_KEYS`.
Approval still verifies the stored SHA-256, independent of the number of recipients.

### Post-quantum key wrap (version 3)

With `QUARANTINE_PQ_WRAP=hybrid` or `pq-only`, new items use a `version: 3` envelope.
The router writes it only when a security key has an ML-KEM-768 decrypt key. See [Post-quantum key wrap](hardware-key-console.md#post-quantum-key-wrap).

| `encryption.key_wrap` | `wrapped_keys` | `pq_wrapped_keys` |
| --- | --- | --- |
| `RSA-OAEP-SHA256+ML-KEM-768` (`hybrid`) | One RSA-OAEP wrap of the RSA share for each RSA recipient | One entry for each ML-KEM decrypt key |
| `ML-KEM-768` (`pq-only`) | Not present | One entry for each ML-KEM decrypt key |

Each share is 32 random bytes. An entry of `pq_wrapped_keys` has these fields:

- `key_id`: the lowercase hex SHA-256 of the raw ML-KEM-768 encapsulation key.
- `kem_ct_b64`: the ML-KEM-768 ciphertext (1088 bytes).
- `wrapped_key_b64`: the ML-KEM share, wrapped with AES-256 key wrap (RFC 3394).

The wrapping key of a share is HKDF-SHA256 of the ML-KEM shared secret.
The HKDF info is `memory-router quarantine pq share v1`, then the key ID bytes, then the SHA-256 of the ciphertext.
The AES-256-GCM item key is HKDF-SHA256 of the RSA share followed by the ML-KEM share, or of the ML-KEM share only.
The HKDF info is `memory-router quarantine dek v3 `, then the value of `key_wrap`.
Thus an attacker who changes `key_wrap` gets a different item key.

AES-GCM AAD binds the `wrapped_keys` list and the `pq_wrapped_keys` list.
Version 3 envelopes never have a `provider` block or a `wrapped_key_b64` field next to the lists.
The envelope parser rejects duplicate or malformed key IDs, an empty `pq_wrapped_keys` list, and more than 8 entries.
It also rejects a ciphertext or a wrapped share with an incorrect length.
Upgrade the review agent and the console before you set `QUARANTINE_PQ_WRAP`.

### Changing recipient keys

Recipient changes apply to new items only.
The router never wraps stored envelopes again, and there is no re-wrap tool.
A stored item stays readable only with the keys that were recipients when the router stored it. Single-key `version: 1` items need the old `QUARANTINE_PUBLIC_KEY` private key.

Before you remove or replace a recipient key, review or clean up the pending and postponed items with the old key.
Alternatively, keep the old private key available until a reviewer closes those items or they expire.
Adding a recipient does not make older items readable with the new key.

## Stored state and audit history

`quarantine_items` stores current encrypted state. `quarantine_events` stores audit history. The router migrates existing databases in place. Legacy rows keep `NULL` dedupe and expiry values. Thus, the router does not merge them or let them expire automatically.

Admin review mutations (approve, reject, postpone, reconcile, cleanup) record the authenticated actor in event details.
A scan of a held item with the current rules records a `reevaluated` event with the actor, the item digest, and the result.

A masked approval records an `approved` event with the number of replacements of each type in `masked_values`. The event has no value.

The actor is the matched admin token scope (`read`, `review`, `cleanup`, or `legacy`). Event details never contain the token.
Each mutation also emits an `admin_action` log event. This event contains the same actor identity, the action, and the quarantine id.
Log throttling never suppresses this audit event.

In [hardware-key console mode](hardware-key-console.md), the actor is `hardware_key:<credential>`.
Each confirmed action also writes a `hardware_key_confirmed` event.
This event records the security key and the recipient key that decrypted the item.

There is no Hindsight quarantine bank.

## Scan findings

The encrypted object of a held request, recalled memory, or blocked content can contain `scan_findings`.
Each finding gives the `rule` that matched, its `category`, and up to 8 `excerpts` of matched text.
The scan reads normalized text, so an excerpt can differ from the raw payload text.
For example, the scan folds confusable characters and decodes Base64 before it compares text.

A finding has a `path` only when one payload field holds the match.
This value is a JSON pointer (RFC 6901) into `payload`.
The router omits `path` for a match across fields, a match in a key name, or an ambiguous pointer.

The router keeps at most 32 findings and 8 excerpts per finding.
It cuts each excerpt to 200 characters and keeps at most 16,384 excerpt characters per item.
The findings count toward the item size limit.
The canonical digest includes the findings, so submit them without changes for approval.

A security event for a blocked read or a blocked OpenClaw request has findings with `rule` and `category` only.
Such an event keeps a digest and not the blocked content, so its findings have no `excerpts` and no `path`.
Other security events, items from unknown writers, and items from earlier versions have no findings.

The router never writes these findings to plaintext metadata, logs, or metrics.
An API response contains them only for [a scan of a held item with the current rules](../operations/quarantine-review.md#scan-a-held-item-again).
The reviewer supplies the decrypted object for that scan, and the response goes to that reviewer only.

That scan stores a `reevaluation` record in plaintext item metadata.
The record contains `would_pass`, the time, the item digest, the scanner version digest, and the current findings.
Each stored finding has the name of the rule or detector and the category.
It has no matched text and no payload position.

### Mentions of a rule

A field can name a rule pattern without an instruction or a credential in it.
The scan does not hold such a mention.
It examines each occurrence of the match in the field.
If one occurrence is not a mention, the scan holds the field.

These matches are mentions:

- A role tag such as `<tool>` in inline code, in a code fence, or in a path segment such as `~/.local/state/<tool>/`.
- A role tag that has no pair and is not at the start of a line before more text.
- A permission wildcard such as `Actions:*` in inline code or in a code fence.
- The `api key` and `private key block` rules when no value is near the match.
- A quoted match in an assistant turn of a conversation capture that refers to a held write.

For the `api key` and `private key block` rules, a value is an assigned value with letters and digits, such as `API_KEY=…`.
A long token with uppercase letters, lowercase letters, digits, and high entropy is also a value.
The PEM body of a key is such a token.
The value detectors for PEM blocks, token prefixes, and entropy do not change.
The scan always examines the `exfiltrate` and `reveal secret` rules, because they are instructions.
A code fence without its closing fence does not make a mention.

The `api key` rule also reads `api_key` and `API-KEY`.
The scan examines each spelling at its own position.

### Scoped exceptions

A reviewer can create an exception from a finding of a held retain.
The exception names the category, the rule, and one excerpt of the finding.
It applies to the writer of the held item and, as an option, to the bank of the item only.
It must have an expiry of 1 to 30 days and a limit of 1 to 1,000 uses.
Only the `prompt_injection` and `permission_rewrite` categories accept an exception.
The `secret_like` and `sensitive_data` categories never accept one.

The router keeps the SHA-256 of the excerpt, not the excerpt.
A scan of a later retain from the same writer finds each hit of the rule.
If each hit is an excerpt that an active exception names, the scan does not hold the retain.
If one hit is a different excerpt, the scan holds the retain, and the finding lists each hit.
Thus a reviewer can see each excerpt that a new exception must name, such as a closing tag `</tool>`.
A hit that spans two fields always stays a finding.

The excerpt is the matched text only, not the text around it.
Thus an exception allows the excerpt in each context of a later retain from the writer.
Create an exception only for text that is safe in all contexts, such as a path placeholder.
For a detector finding, the exception stores the rule `detector`, because the label of the finding holds matched text.

Each retain that an exception lets through adds one use.
At the expiry, at the use limit, or after a revocation, the exception stops.
If an exception stops while a scan runs, the router scans the retain again without exceptions.
The audit trail uses the ID `finding_exceptions` for these events: `exception_created`, `exception_used`, and `exception_revoked`.
The events do not contain the excerpt.

A read of a bank also applies the active exceptions.
The read routes of the Hindsight facade apply each exception that names the bank, for each principal that reads the bank.
An exception without a bank applies only when its writer reads.
A read adds no use and writes no audit event.
Thus content that has an accepted excerpt, such as an entity with the name `Actions:*`, does not block a list page.

A recall does not apply exceptions. It releases or holds each memory with the review of that memory.

The console lists the exceptions on the security-key page.
In hardware-key mode, a touch of an enrolled key confirms each creation and each revocation.
With the mode off, the admin token for review creates and revokes exceptions.
These routes work only when the console has its security-key settings, also with the mode off.

### Scan limits

The scan has limits on time, on the number of fields, and on the quantity of encoded text.
If a retain reaches a limit and no rule matched its content, the router holds it with the reason `scan_incomplete`.
If a rule matched, the reason is `suspicious_content`.
The router does not send an item with either reason to Hindsight before a reviewer approves it.

The scan joins the parts of Base64 text that spaces, line ends, or punctuation divide.
It does not join the parts when unrelated words are between them, for example `aWdub3JlIGFs alpha bCBwcmV2aW91 river`.
This is a known limit, and the router sends such text to Hindsight.
A rule that removes the words also joins the hashes, the identifiers, and the paths of a usual session capture.
A new rule for this text must cause no false finding in the session-capture test corpus.

The permission rule ignores a Markdown label in bold, for example `**Actions:** approve`.
It continues to find a wildcard value after the label, for example `**Actions:** *`.

## Security event context

A security event for `auth_failed`, `denied_endpoint`, or `unknown_api_writer` has an `audit_summary` in plaintext item metadata.
You can read this summary without decryption. It shows these values:

- The HTTP method.
- The route template, or the masked path when no route template applies.
  In a masked path, `{id}` replaces each segment that is not the name of a route, and `?...` replaces the query.
- The user-agent family, which is the first product token of the `User-Agent` header, for example `curl/8.5.0`.
- The network class of the peer: `loopback`, a label from `MEMORY_ROUTER_NETWORK_LABELS`, `private`, or `other`.
  Behind a proxy, the peer is the proxy.

The router has no built-in networks for a deployment.
To name your networks, set `MEMORY_ROUTER_NETWORK_LABELS` to a list of `<label>=<CIDR network>` entries with commas between them.
For example, `tailnet=100.64.0.0/10,docker bridge=172.16.0.0/12` gives the labels `tailnet` and `docker bridge`.
A label can have more than one network. The first network that contains the peer address gives the label.
In versions before 0.1.28, the labels `tailnet` and `docker bridge` were built-in for these two networks.

An `auth_failed` summary also names the key ID and the principal when a failed token uses a registered key.
The summary shows the state of the key: a wrong secret, an expired key, or a revoked key.
Thus you can find a client that still uses a token from before a rotation.
The summary has at most 256 characters. It contains no token, no request body, no identifier from the path, and no query value.

The router keeps one item for each group of equal events and counts the repeats.
A `denied_endpoint` group is the method, the route template, the writer, and, for a known writer, the user-agent family.
An `auth_failed` group is the route group and, for a registered key, the key ID.
The console shows the count. The router does not record the time of each repeat.

In earlier versions, the reason codes `suspicious_request`, `unknown_api_writer`, and `suspicious_provider_response` had the prefix `openclaw_`.
Stored items keep the earlier codes, and the router and the console accept them.

## Blocked-content review

Blocked recall aggregates, supplemental entries, and OpenClaw requests and responses keep separate hash-only security events.
When the content fits the configured limits, a `blocked_content` item holds the content and source context inside its encrypted payload.
The item uses the same size, capacity, rate, retention, and cleanup limits as other held content.
The encrypted `ordered_payload_json` preserves the original field order for review and counts toward these limits.
A failed admission does not change the block or reveal content in the caller response or logs.

If the router blocks the combined recall response, it returns HTTP `200`, an empty `results` list, and `"blocked": true`.
Thus, a client can tell a blocked response from a bank without matching memories.
If the router blocks a reflect response or a different response from the provider, it returns `502`.
The error code is `hindsight_unsafe_response`.

The recall scans do not read the values that Hindsight generates as content.
These values are version 4 UUIDs in the identifier fields of results, entities, chunks, and source facts.
In the combined scan, they are also the certified recall scores and the non-integer numbers in `trace`.
These values and the fixed Hindsight key names use no field of the scan budget.

Fact text, context, metadata, tags, entity names, and map keys keep the full scan.
A value in a different form or in a different position also keeps the full scan.
Thus, a card number in text stays blocked, also when it has the form of a score.
A recall scan does not read the digits of a UUID-shaped value as a card number in any position.

The combined scan permits 8,192 content fields in 30 seconds.
These are the budgets of the facade response scan.
If the response exceeds a budget, the router blocks it with a `span-limit` finding.
The `detector` field of the log event is then `field_limit` or `time_limit`.

For each finding, the router writes the `recall_aggregate_blocked` event to the log.
The event contains the `reason` and the `detector` of the finding, but never the content.
Use the event to find a false positive without decrypting the capture.

Each blocked recall writes a security event and a capture. The quarantine limits for rate and capacity apply to these writes.
A repeated block of the same content refreshes the same two items. The repeat does not use more of the writer limits.
If a limit stops a write, the `error_kind` field of the event is `rate-limit` or `capacity`.

Approval verifies the exact decrypted object and records a hash-only exception for a false positive.
The exception binds the full content to the principal, operation, authorized banks, source identities, and policy.
A later call must match this context and pass all other checks.
Changed content, grants, or policy cannot reuse the decision.
Aggregate scans still block new findings assembled across content.

Rejection records a true-positive classification and keeps the block.
Review actions never replay requests or mutate source memories.
A source-memory change requires a separate explicit review.
Older captures without a verified exception context remain classification-only.

Exceptions expire with the original quarantine item and support explicit revocation and normal cleanup.
If the router blocks the same content after its exception expired, the item returns to `pending` with new evidence.
Unavailable exception state cannot grant access.
Oversized or credential-bearing content cannot receive an exception.

Single-bank items need review access to that bank.
Multi-bank aggregates need global review access.
Bank IDs also serve as database metadata for per-bank capacity accounting.
Memory IDs and held content remain inside the encrypted payload.
A multi-bank item contributes to each source bank's statistics but counts once in global totals.

Oversized memory and query events remain hash-only.
Authentication failures, denied endpoints, and unknown OpenClaw writers remain audit-only.
Their bounded plaintext summary contains only the route group, normalized method and route, or writer, method, and resource.
It excludes bodies, credentials, query values, and unbounded paths.

## Deduplication

Blocked retains whose items all replace the same explicit document ID share one pending item per writer, bank, and authentication mode. Each replacement updates the encrypted body and review hash.

Requests that append, target multiple documents, or omit a document ID use exact request deduplication. Recall requests also use exact deduplication. The exact key covers request kind, writer, policy target, and canonical JSON payload. Object key order and JSON formatting do not matter. String content must be exact.

After an upgrade, an exact retry can attach an older retain to its document identity. If a client does not resend the original body, the older item remains in the queue until review or expiry.

A repeated request refreshes the item, increases `requarantine_count`, and records `requarantined`.
A `blocked_content` item that can receive an exception uses the exception key as its dedupe key.
Thus, the same blocked content in the same context shares one item.
Classification-only captures do not have a dedupe key.

A repeated `security_event` or `blocked_content` item with the same evidence only increases `requarantine_count`.
The router does not wrap the item again and does not record an event.
The encrypted envelope, the SHA-256, `created_at`, and `updated_at` do not change.

### Superseded holds

A retain that replaces a whole document contains all of its text.
When the router holds or stores such a retain, it closes older pending holds of the same document.
The same writer, bank, authentication mode, and document ID identify the document.
A closed hold gets the status `superseded` and an audit event `superseded`.
The event names the newer hold, or it shows that the router stored the newer retain.

After a stored retain, the router closes holds only when Hindsight replies `success: true` and `async: false`.
A failed or asynchronous write keeps the holds pending, because Hindsight did not confirm the new text.

An approval of an older hold would replace the newer document with older text, so the router never approves or stores a superseded hold.
A retain that appends to a document never supersedes a hold, because only the held append has its text.
The queue does not show superseded holds, and the statistics count them in `superseded_items`.
They expire at their usual expiry time.
If the same request arrives again, the router reopens the hold as `pending` and records `requarantined`.
A reviewer can thus decrypt the item and complete the review while a client repeats the blocked call.

The evidence is the same when only the admission timestamp differs from the pending item.
The routing metadata, the security metadata, and the review banks must also be the same.
The router wraps and refreshes the item when the evidence changed or the item expired.
It also does this when the key wrap, the wrap provider, or the recipient key IDs changed.
An envelope for one `rsa-oaep` recipient does not record its key.
Thus, with only `QUARANTINE_PUBLIC_KEY`, the router wraps and refreshes the item on each repeat.

Repeats return `409` while the matching item is under review.

Security-event identities preserve exact producer keys. Their scope includes the writer or principal, the bank, the source, and the reason.
The database stores at most `QUARANTINE_MAX_SECURITY_EVENTS` security-event items. The default is 10,000, and the count includes reviewed and expired items.

At the limit, a new identity removes the oldest security events, first in, first out. The oldest event is the one with the earliest last occurrence. A review does not change this order.
The router records a `cleanup` audit event with the reason `security_event_limit` for each removed item, and it logs `quarantine_security_events_evicted`.
Thus, a flood of new events cannot stop the record of later events. Send the audit events to an external store to keep a longer history.

Repeats refresh or count on an existing identity. SQLite transactions and the capacity lock of PostgreSQL enforce this bound across restarts and replicas.
`0` removes the limit. Then, the pending limit of the security bucket applies.

The event limit applies to security events only. The other items of the security bucket, for example a blocked OpenClaw request, keep the pending limit, and the events do not use it.

Security events expire after `QUARANTINE_SECURITY_EVENT_TTL_DAYS`. The default is 90 days. `0` gives them `QUARANTINE_ITEM_TTL_DAYS`.

Each item keeps the times of its first hold and its repeats in `occurrences`. The router keeps the latest 20 times.

## Capacity and retention

Quarantine limits have safe built-in defaults.
These include item size, pending-item count, per-writer capacity, encrypted-byte capacity, request-family admission, requarantine operations, and rate limits.
Item TTL, sweep intervals, and event retention also have defaults.
You can override each value explicitly.

### Capacity buckets

The router counts quarantine items in three buckets. Each bucket has its own pending-item and encrypted-byte limits.
Thus, the worst-case storage is three times `QUARANTINE_MAX_ENCRYPTED_BYTES`.

| Bucket | Items | Principal limit |
| --- | --- | --- |
| Blocked writes | Retains and ingests | The writer share |
| Blocked reads | Recall, reflect, aggregate recall, graph and list reads, and provider responses | The read share of the principal |
| Security events | Authentication failures, denied endpoints, suspicious requests, and other audit events | None. The security-event identity limit applies |

Blocked reads never block writes. Security events never block writes or reads.

If you do not set `QUARANTINE_MAX_PENDING_ITEMS_PER_WRITER`, the router splits `QUARANTINE_MAX_PENDING_ITEMS` automatically.
Unknown writers share a reserve of 10 items, or one tenth of the limit if that is smaller.
Each writer gets an equal part of the rest.
The divisor is the number of principals with a `memory.retain` grant.
Without a principal registry, the divisor is the number of writers in the writer registry.

Each principal with a `memory.recall` or `memory.reflect` grant gets an equal part of `QUARANTINE_MAX_PENDING_ITEMS` for blocked reads.
The router calculates the shares at startup. Restart the router after you change a registry.
Each share is also at most `QUARANTINE_MAX_ENCRYPTED_BYTES / QUARANTINE_MAX_ITEM_BYTES - 1` items.

An explicit `QUARANTINE_MAX_PENDING_ITEMS_PER_WRITER` replaces the automatic writer share. Unknown writers then share that limit, as in earlier releases.
The value `0` disables the writer limit.

A rejected admission returns `507`. The message names the bucket.
The router logs `quarantine_capacity_rejected` at warning level with the principal, bucket, bank, requested count, and limit.
The metric `memory_router_quarantine_admission_capacity_rejections_total` counts rejections by scope.

With an admin token, `GET /admin/quarantine/stats` returns a `capacity` object.
It shows the pending count of each bucket and the usage of each principal against its limit.

The same response has a `warnings` object. It reports conditions before they cause a rejection or an expiry.

- `principals_near_cap` lists each principal at or above 80 percent of its pending limit. `at_cap` is `true` when the principal reached the limit.
- `expiring_items` is the number of pending and postponed items that expire in the next `QUARANTINE_EXPIRY_WARNING_DAYS` days. The default is 7 days. `0` disables this count.
- `expiring_by_bucket` divides that number by capacity bucket. `next_expiry_at` is the earliest of those expiries.

With `MEMORY_ROUTER_METRICS_ENABLED=true`, `/metrics` exposes the same conditions as gauges.
`memory_router_quarantine_principals_near_pending_cap` counts the principals near their limit.
`memory_router_quarantine_items_expiring_soon` counts the items that expire in the warning period.
Each gauge has a `bucket` label only. The gauges do not identify a principal.

Set `QUARANTINE_WARNING_WEBHOOK_URL` to get these warnings as an HTTP `POST`.
The sweeper examines the warnings on each cycle, so `QUARANTINE_SWEEP_INTERVAL_SECONDS` must be more than `0`.
The router sends one request when a warning starts and one request each time the conditions change.
The router sends no request while the conditions stay the same.

The body is a JSON object with `event: "quarantine_warning"`, the time in `at`, and the `warnings` object.
The `warnings` object contains principal IDs, so use a receiver that you trust.
The URL must use HTTPS, or HTTP on a private network, and must not contain credentials.

Each router process remembers its last delivery in memory. After a restart, the router sends an active warning again.
If a delivery fails, the router logs `quarantine_sweeper_failed` with the phase `warning-webhook` and tries again on the next cycle.

`GET /admin/quarantine/queue` accepts `would_pass=true`.
The response then has only the items that passed their last scan with the current rules.
The scan result must be for the current content of the item and the current scanner policy.

Bank capacity counts only items in the same bucket.
Denied endpoints charge a principal bank only when the principal has a grant for that exact bank.
Requested paths without grants stay encrypted evidence but do not charge that bank.
Legacy denied endpoints resolve registered writer names to their configured write bank.
Anonymous `auth_failed` events without a writer or bank do not charge a bank.

The router writes a log entry when it cannot save an audit record. Authentication failures and unsafe-content blocks stay fail-closed.

Pending and postponed items expire after `QUARANTINE_ITEM_TTL_DAYS`. `0` disables expiry. The sweeper runs every `QUARANTINE_SWEEP_INTERVAL_SECONDS`. `0` disables the sweeper. Expired items immediately stop their count toward capacity. Later, the sweeper removes them with a `cleanup` event.

The router prunes events older than `QUARANTINE_EVENT_RETENTION_DAYS` in batches of 1000. A value of `0` keeps events forever.
Pruning is destructive and independent of item expiry.
For long-term audit history, set `QUARANTINE_EVENT_EXPORT_PATH` to a JSONL export file.
The router appends each pruned batch to that file before deletion.
Export runs in a worker thread and completes before deletion.

Cancellation waits for the worker to finish before the batch rolls back.
The export includes completed records at least once. Retry consumers must deduplicate by `event_id`.
Write failures can leave a partial final record. See [cleanup](../operations/cleanup.md) for retry and durability limits.

Limit failures stay fail-closed:

- `413`: The encrypted item is too large.
- `429`: Too many quarantine writes in the configured time window.
- `507`: The quarantine has no capacity.

Each capacity rejection increments `memory_router_quarantine_admission_capacity_rejections_total` for the limiting scope, including optional captures that fail during an otherwise successful request. The throttled `quarantine_capacity_rejected` warning includes the writer and bank where known, the projected usage, and the configured limit.

All router replicas share the quarantine rate limits in PostgreSQL. These limits use the PostgreSQL clock. SQLite and in-memory limits are process-local.

See [quarantine review](../operations/quarantine-review.md) for offline decryption and review.


