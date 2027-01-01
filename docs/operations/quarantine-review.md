# Quarantine review

[Documentation](../README.md) | [Repository](../../README.md)

Quarantine decryption happens outside the running router. With the default `rsa-oaep` provider, the router has only the public key. For `https-sidecar`, use the configured [key wrap provider](../security/quarantine.md#pluggable-dek-wrap-providers).

For `rsa-oaep`, generate and retain the quarantine private key on a trusted admin machine. Store it in a password manager, secret manager, or encrypted offline storage. Never copy, mount, generate, or persist it on the router host.

## Review flow

1. List pending items with the review token.
2. Fetch the encrypted item with the review token.
3. Retrieve the private key on the trusted admin machine.
4. Supply it to the local decrypt CLI over stdin.
5. Inspect the complete decrypted object.
6. Approve, reject, or postpone with the review token.

```bash
private-key-command | memory-router-decrypt-quarantine encrypted-response.json
```

Approval must have the complete decrypted object with no changes. Modified content returns `409 quarantine_hash_mismatch`.

For reject or postpone, send a JSON object with `expected_sha256` set to the `record.sha256` from the item you reviewed.
The review console sends this value automatically.
If the evidence changes, the router returns `409 quarantine_review_changed`.
Fetch and inspect the updated item before you try again.
Older API clients can omit the body or hash to act on the current item without a hash precondition.

### Console layout

The list shows one summary line for each item: the writer, the bank, and the time of the hold.
When you group the list, the group header shows the writer, the reason, the number of items, and the bank.
The header also shows the kind when the item is not a held write.
The rows do not repeat these values.

The header shows a readable name for a known agent. For example, `claude-studio-windows` shows as **Claude** Studio · Windows.
Point to the name to see the exact writer ID.

The detail panel shows the data in this sequence:

1. A summary line.
2. One status line with the kind, the reason, the status, and the expiry time.
3. The cause of the hold, with the reason and the scan findings in plain language.
   Point to a line to see the raw reason code or finding code.
4. **Current rules**, with the result of the last scan with the current rules.
   The console shows this section after a scan and for a decrypted item that you can scan.
5. The decrypted content.
6. The item details, with the full ID and a copy button.
7. **Technical details**. The console closes this section at first.
   It holds the SHA-256 digest, the counters, the encrypted size, the metadata keys, and the raw JSON.

For a conversation transcript, the console shows each turn as a chat message.
It collapses each sequence of tool-only `action` turns into one line, for example **3 tool calls**.
Select the line to see the turns.
A sequence that contains a scan finding stays open.

The console hides the standard context sentence of a coding session.
It shows all other context text.
Use the search field of an item to find text in its messages.

After a hold, the router can block an item again.
Then the stored creation time and the decrypted creation time are different.
The console shows a note for this condition.
For a difference in any other field, the console shows a warning.

The statistics line shows reviewed items as **kept** and **dropped**.
**Kept** counts items with the status `reviewed_allowed`.
**Dropped** counts items with the status `reviewed_blocked`.
The **Held** tile also shows the count of `superseded` holds.
A newer full-document retain of the same document replaced these holds, so they need no review.

The console shows plain messages for known router error codes.
Point to a message to see the code.
For an unknown code, the console shows the code and the router message.

In the cleanup panel, **Older than** uses the local time of the browser.
The panel shows the time zone and the equal UTC time.

In [hardware-key console mode](../security/hardware-key-console.md), the review token does not work on admin routes.
Sign in to the console with an enrolled security key.
Each approve, reject, reconcile, and cleanup then needs a PIN entry and a touch on the key.
A bulk approve or a bulk reject of a set of items needs one touch for the full set.
A bulk postpone needs that touch only when `QUARANTINE_HARDWARE_KEY_POSTPONE_STEP_UP=true`.
To recover from lost keys, turn the mode off and restart the router.

### Console warnings

The console shows a warning above the lists when the router reports a condition in `warnings`.
One warning shows each writer at or above 80 percent of its pending limit.
At the limit, the router rejects each new write that needs a review and does not keep it.
One warning shows the number of items that expire in the warning period.
The router deletes an expired item without a review.
Review the items to remove the cause of a warning.

The router can also send these warnings to a webhook. Refer to [Capacity buckets](../security/quarantine.md#capacity-buckets).

### Show only the items that pass the current rules

Select **Show only the items that pass the current rules** above the list.
The console then shows only the items that passed their last scan with the current rules.
An item is in this list only when its scan result is for the current content and the current rules.
The counts of the tabs use the same filter.

### Scan again in the console

Decrypt an item, then select **Scan again with current rules**.
The console sends the decrypted object to the router for a scan.
**Current rules** then shows the result and the time of the scan.
The result tells you if the item passes the current rules or if the rules still hold it.
When the rules still hold the item, the console shows the current findings.

The scan releases nothing.
The router holds the item until you approve it.
In hardware-key console mode, the scan needs no touch.
Refer to [Scan a held item again](#scan-a-held-item-again).

### Mask and approve in the console

Use **Mask and approve** when a held write is useful but contains a secret value.
Decrypt the write, then select **Mask and approve**.
The console shows each replacement, for example `[masked: card number]`, and the words around it.
The router stores nothing at this step.

The router replaces these values in the content, the context, and the metadata:

- Card numbers and ID numbers.
- Keys and tokens, and a value near the words "API key".
- Complete private key blocks.
- Encoded text that the scan holds.

The router never replaces a phrase, such as `bash -c` or a prompt injection, because the rest of the text would stay.
Identifiers, tags, and timestamps do not change.
If a finding stays after the replacement, the console shows it, and the write stays held.

Confirm to store the masked text.
In hardware-key console mode, the touch confirms the exact text of the preview.
The router then deletes the held original.

A mask protects the memory only.
If a real key or token was in the write, replace that key at its provider.
If the client sends the original text again, the router holds it again.

### Allow an excerpt for a writer

A decrypted retain shows an **Allow** button for each excerpt of a `prompt_injection` or `permission_rewrite` finding.
Use it when a writer sends the same harmless text again and again, for example a path such as `~/.local/state/<tool>`.
Select the bank option, the expiry, and the use limit, then select **Create exception**.
In hardware-key console mode, touch the security key.

Later retains of this writer then pass this excerpt.
A different excerpt of the same rule stays held.
The exception does not release the current item: approve or reject it as usual.

On the **Access** page, **Allowed exceptions** lists each exception with its uses, and **Revoke** stops it.
Refer to [Scoped exceptions](../security/quarantine.md#scoped-exceptions).

### Review a set of items in the console

Select the checkboxes of items, of one or more groups, or **Select all**.
**Select all** takes the loaded items that the filter shows.
A selection can contain items with different kinds, reasons, and writers.
For different kinds, the confirmation shows what the action does to each kind.
An open item shows the number of other loaded items with the same kind, reason, and writer.
Its button selects all of them.

The console then shows a bar with the actions for the selection: approve, reject, and postpone.
The bar shows approve only when the router can approve each selected item.
Each action sends one bulk request for a selection of 50 items or less.
In hardware-key console mode, one PIN entry and one touch confirm that request.
One bulk request has a maximum of 50 items, so the console sends a larger selection in parts.
You confirm each part, and you can stop before the next part.

To approve a selection, first import the decryption key in one item.
If you do not import a key, or an item has a provider-wrapped key, type the review agent credential in the bar.
The review agent then decrypts each item.

Then select the approve button of the bar.
The console examines the SHA-256 of each decrypted item.
The console then shows a list with one summary line for each item.
Each line also shows the result of the last scan with the current rules.
Examine the list, then select **Confirm**.

The console sends no approval before you confirm the list.
The list does not contain an item that the console cannot decrypt.
The console reports each such item after the action.
An item with a provider-wrapped key always needs the review agent, also when you imported a key.

To scan a selection again, select **Scan again** in the bar.
The console decrypts each item and sends it to the router for a scan with the current rules.
The bar then shows the number of items that pass.
The scan releases nothing and needs no touch.

## Approve or reject a set of items

To act on many items with one request, use the bulk operations:

- `POST /admin/quarantine/bulk/approve`
- `POST /admin/quarantine/bulk/reject`
- `POST /admin/quarantine/bulk/postpone`

Send a JSON object with an `items` list of 1 to 50 entries.
Each entry has the `quarantine_id`, and the `sha256` and `updated_at` of the item from the queue as `expected_sha256` and `expected_updated_at`.
For approval, each entry also has the complete decrypted object in `decrypted`, with no changes.
To dismiss security events, use the bulk reject operation.

The router first examines the full set.
If an item is absent, expired, closed, or different from its entry, the router returns an error and changes nothing.
For approval, the router also compares each decrypted object with the SHA-256 of its item before it sends data to Hindsight.

Then the router applies the items one at a time.
Each item gets the same checks and the same audit event as the single-item operation.
The response has `total`, `succeeded`, `failed`, and one entry in `results` for each item.
An entry with `ok: false` has the `status`, `error`, and `message` of the single-item error. The error does not change the other items.

The body limit `MEMORY_ROUTER_MAX_BODY_BYTES` applies to the full request.
If the decrypted objects of a set are larger than this limit, divide the set into smaller requests.
The admin rate limit counts a bulk request as one request.
Principal tokens cannot use the bulk operations.

In hardware-key console mode, one PIN entry and one touch confirm the full set.
Refer to [Hardware-key console mode](../security/hardware-key-console.md).

## Scan a held item again

After a scanner rule changes, an item that the old rule held can pass the current rules.
To find such items, scan them again:

1. Decrypt the item, as for approval.
2. Send `POST /admin/quarantine/items/{quarantine_id}/reevaluate` with `{"decrypted": <object>}`.
3. Read `would_pass` and the findings in the response.

The router makes sure that the submitted object matches the stored SHA-256.
Modified content returns `409 quarantine_hash_mismatch`.
The router runs the scan that applies to the item kind: retain request, recall request, recalled memory, or blocked content.
A security event has no content and returns `409 invalid_review_action`.

This operation sends nothing to Hindsight and stores no content.
It does not change the status, the digest, or `updated_at` of the item.
Only approval releases an item.

The response has two lists of findings:

- `scan_findings` has the rule, the category, the matched text, and the payload position. The router does not store this list.
- `reevaluation.findings` has only the name of the rule or detector and the category. The router stores this list on the item.

The queue and the item record then show `reevaluation`.
The record has `would_pass`, `evaluated_at`, the item `sha256`, and a `scanner_policy` digest of the scanner version.
When the router blocks the same request again, the item gets a new digest and the router removes the record.

The scan uses the review token and the review rate limit. The HTTP body limit is `MEMORY_ROUTER_MAX_BODY_BYTES`.
`would_pass` applies to the scan only.
An item from an unknown writer still needs a registered writer before approval.

## Blocked-content findings

`blocked_content` items hold bounded blocked recall and OpenClaw content for inspection.
The console shows the exact decrypted payload, its source context, and aggregate joined text.
The joined text is not a source memory.

The console shows a blocked response as records: one record for each memory, entity, graph node, graph edge, or table row.
The records that a finding names come first, and the console marks the matched text in them.

A split instruction has no matched text in one field. For it, the console marks the records that hold all words of the rule. If no record holds all words, it marks the records that hold one word. A word matches as a full word only: "you" does not match "youtube".

Select **Show the other records** to read the rest of the response. The search reads all records.

Open **Original field order under review** before approval.
This raw JSON preserves the sequence used by the scanner.
The records can show fields in a different sequence.

A decrypted security event shows its fields below **Event**.

Each item keeps the times of its first hold and its repeats. The row shows the time of the latest repeat, and **Details** lists the stored times.

Older router releases also stored a security event for each blocked read. This event holds the reason only.
The list folds one such event below each blocked content item that the router stored at the same time. Select **Show them** to review or dismiss them.

Use **Mark false positive** to approve an exact exception after decryption.
A later call can use the exception only when its complete content and security context match.
Use **Mark true positive** to keep the block without an exception.
Neither review action writes, replays, invalidates, or edits a source memory.

A source-memory action needs a separate review of the verified bank and memory identity.
An exception cannot approve a different principal, operation, bank scope, content version, or response context.
Changes to source identities, order, metadata, grants, or policy prevent reuse.
All calls still pass authorization, bounds, rate limits, and safety scans.
Separate approvals cannot approve a new unsafe join.

Check `exception_active` and `exception_id` in the approval response.

For older items, approval only classifies the finding.
These items lack the context for an exception.
Their content stays blocked.

Keep the exception ID to revoke approval with `POST /admin/quarantine/items/{quarantine_id}/revoke`.
Revocation requires review access and does not call Hindsight.
Exceptions expire with the original item.
Use normal quarantine cleanup to remove them.

`security_event` items remain audit-only.
The console shows a bounded summary for authentication failures, denied endpoints, and unknown OpenClaw writers without decryption.
The summary excludes request bodies, credentials, and query values.

A blocked read is one `blocked_content` item. The item holds the content and the findings of the scan.
The router stores a `security_event` for a blocked read only when it cannot store the content.
This occurs when the scan reached a limit, the content holds a provider credential, or the quarantine refused the item.

Older releases stored a security event for each blocked read. Such an event contains `blocked_content_id`, the ID of the `blocked_content` item that holds the content.
After decryption, the console shows **Open the blocked content** on the event.
The button opens that item on its tab.
If the router did not store the item, or a review or cleanup removed it, the console reports that the item does not exist.
Events from before this field have no button.

## Provider-wrapped and hardware-key review

The review console uses a separate trusted local agent for provider-wrapped envelopes.
The reviewer runs the agent on their workstation.
Native RSA envelopes still work with an imported PKCS8 key.

The console selects the decryption method automatically.
For a native RSA envelope with no key in the browser tab, the console shows the review agent and the key import together.
Give the agent credential to use a hardware-held RSA key.
After a key import, the console uses that key for each envelope that has it as a recipient, and the review agent for the others.
In [hardware-key console mode](../security/hardware-key-console.md#decryption-in-the-console), the console does not import a PKCS8 key.
The review agent decrypts each item, and a security key with [decryption enabled](../security/hardware-key-console.md#decrypt-with-a-security-key-in-the-browser) decrypts the newer items in the browser.

An item with a [post-quantum key wrap](../security/hardware-key-console.md#post-quantum-key-wrap) needs a security key first. With `QUARANTINE_PQ_WRAP=hybrid` it then also needs the review agent.

The agent is not a router endpoint.
It listens only on `127.0.0.1:8765`.
The agent uses port `8765` to match the console and its Content Security Policy.

HTTP traffic stays on the workstation's loopback interface.
This transport assumes a trusted workstation and browser.
Do not expose the agent through a proxy or port forwarding.
Use HTTPS for a hosted review console.

The agent checks the exact `Host` and `Origin` headers and requires a random bearer credential before decryption.
These checks do not encrypt the credential or plaintext on loopback.
They do not protect against privileged packet capture, local process impersonation, or a compromised browser.
The HTTP security hotspot is safe only within this local trust boundary.

The agent unwraps the DEK and verifies AES-256-GCM, AAD, SHA-256, and metadata.

It sends only the verified object back to the console.
The private key and PIN stay outside the browser and router.
The router verifies the stored SHA-256 again during approval.

On the **trusted reviewer workstation**, install the `review` extra and create an owner-only credential:

```bash
umask 077
openssl rand -hex 32 > review-agent-credential
python -m pip install 'hindsight-memory-router[review]'
memory-router-review-agent \
  --origin https://your-review-console.example \
  --reviewer your-reviewer-id \
  --credential-file review-agent-credential \
  --audit-db review-agent-audit.sqlite3 \
  --pkcs11-module /path/to/your/pkcs11-library.so \
  --pkcs11-token your-token-label \
  --pkcs11-key your-rsa-private-key-label
```

The agent prompts for the PIN on its terminal.
The token enforces its PIN and touch policy.
For keys with `CKA_ALWAYS_AUTHENTICATE`, the agent also supplies the PIN for each unwrap operation.

Paste the *local agent credential* into the console's agent field.
Do not use the router token or token PIN in this field.

The credential stays in that browser tab. The console clears it when you change items.
Set `--origin` to the exact console origin (scheme, hostname, and port).
The console uses a fixed loopback address and cannot send envelopes to arbitrary hosts.

For a hosted console, allow access to loopback under your browser's local-network policy.

The agent accepts JSON requests up to 2,097,152 bytes by default.
Use `--max-request-bytes` to set a positive integer limit in bytes.

Set the agent limit above the router's `QUARANTINE_MAX_ITEM_BYTES`.
The router counts the bytes in the encrypted envelope.
This count includes base64 encoding and metadata.

The agent receives a JSON object: `{"envelope":...}`.
With compact serialization, this object adds 13 bytes around the envelope.
Serialization whitespace adds more bytes.

Measure the complete serialized request before you set a tight limit.
For larger router items, increase the agent limit.
Make sure your workstation has enough memory for this limit.

For an external provider, use `--external-provider ENTRY_POINT`.
You can use this option with or without the PKCS#11 options.
Install the provider **only in the reviewer environment**.
Register its zero-argument factory under Python entry-point group `hindsight_memory_router.review_unwrap`.
The factory returns an object with:

- `identity: ReviewProviderId(key_wrap, name, version)` matching the envelope exactly (for native RSA: `ReviewProviderId("RSA-OAEP-SHA256")`).
- `unwrap(wrapped_dek: bytes, envelope: Mapping[str, Any]) -> bytes`, returning a 32-byte DEK. The agent validates the envelope before it calls the provider. The agent checks the decrypted object after unwrapping.
- For native RSA providers only, an optional `recipient_key_id() -> str` that returns the lowercase hex SHA-256 of the held key's DER SubjectPublicKeyInfo. The agent needs it for [multi-recipient items](#multi-recipient-items). Without it, those items fail.

An independent package can register `my-review-provider = "my_package.review:make_provider"`.
Enable it with `--external-provider my-review-provider`.
Keep provider packages and credentials outside the router deployment.
The registry rejects duplicate identities and never falls back to a different key or provider.

The local SQLite audit keeps at most 1,000 events.
It reserves separate rolling quotas of 100 unauthorized events and 900 authenticated
`verified` or `failed` events. Unauthenticated requests, including malformed ones,
cannot evict authenticated review history.

Each event contains a timestamp, configured reviewer, validated quarantine ID, and outcome.
Outcomes are `verified`, `failed`, or `unauthorized`.
The audit never stores plaintext, keys, PINs, credentials, or request bodies.

Use an owner-only workstation directory.
The router's authenticated approval and rejection audit remains unchanged.

### Manual PKCS#11/PIV smoke test

1. Create a **synthetic** native RSA envelope with the token's public key. Check the envelope's `key_wrap` and confirm that it has no `provider` metadata. Do not use production evidence.
2. Start the agent with the PKCS#11 module, token label, key label, credential, and console origin. Enter the token PIN.
3. Select the synthetic item. Paste the agent credential. Click **Decrypt with local agent**.
4. Check the token touch prompt, decrypted object, and `verified` audit record.
5. Retry with an incorrect key or denied PIN or touch. Confirm failure and a `failed` audit event. Approval must stay disabled.
6. Change the ciphertext, AAD metadata, and digest in separate tests. Confirm the console shows no plaintext and approval stays disabled.
7. Keep the private key inside the hardware token. Do not copy it to the router.

Automated tests use a simulated PKCS#11 driver and an independent mock provider.
Confirm real PIN and touch behavior with the manual test.

### Multi-recipient items

When the router has `QUARANTINE_ADDITIONAL_PUBLIC_KEYS`, new items are `version: 2` envelopes with one wrap for each recipient key.
See [multiple recipient keys](../security/quarantine.md#multiple-recipient-keys).
Each wrap has a `key_id`, the SHA-256 of that recipient's public key.
Any one recipient key decrypts the item:

- **Review agent with PKCS#11/PIV.** The agent reads the public modulus and exponent of its token key one time and selects the matching wrap. Only the unwrap needs the PIN and touch. Run one agent for the token that you connect.
- **Console with an imported PKCS8 key.** The console computes the key ID from the imported PEM and selects the matching wrap.
- **Offline CLI.** `memory-router-decrypt-quarantine` computes the key ID from the private key on stdin.

When the key is not a recipient of the item, decryption fails and approval stays disabled.
The agent returns `422 {"error":"review_key_not_recipient"}` and records a `failed` audit event.
The console reports that the agent's key is not a recipient. The CLI and the imported-key path show the key ID of the key that you used.
Review tools never try other wraps and never fall back to a different key.

Older review agents, consoles, and CLIs reject `version: 2` items.
Upgrade them before you add more recipients on the router.

### Before a key change

Recipient changes apply to new items only. The router does not wrap existing items again, and there is no re-wrap tool.

1. List pending and postponed items before you remove or replace a recipient key.
2. Review, reject, or clean up those items with a key that is one of their recipients. You can also keep that private key available until a reviewer closes the items or they expire.
3. Then change `QUARANTINE_PUBLIC_KEY` or `QUARANTINE_ADDITIONAL_PUBLIC_KEYS` and restart the router.

A newly added recipient key cannot decrypt items that the router stored before the change.

Retain approval preserves the encrypted origin and target bank.
A principal retain must have the current `memory.retain` grant of the original principal for that bank.
For a legacy retain, the bank of the writer must not change.
Operators can still register unknown legacy writers before approval.
The router saves the resolved destination before the upstream write.
For this reason, retries and reconciliation keep the actual bank even if the registry changes.

Pending pre-upgrade `suspicious_content` retains lack verifiable origin and return `409 quarantine_provenance_missing`.
Reject these retains.
Resubmit them.
Pre-upgrade `unknown_writer` retains keep the registration procedure.
You can still finalize completed side effects without a replay.
A database migration is not necessary.

### Review by an owner with a wrap provider

An [owner](../security/authentication.md#quarantine-review-by-the-owner) gets the encrypted envelope of an item from the router.
With `https-sidecar`, your key service can open that envelope for the person.
The key service makes that decision, and the router has no part in it.

The router gets no unwrap endpoint, no key, and no secret that lets a party open a key.
Thus an attacker who controls the router cannot open the stored items.
This repository has no key service of this type. The rules below are the contract for yours.

1. Authenticate the person in the key service. Use a different OIDC client from the client of the router, or a different credential. A token that the router can see must not be enough.
2. Map the identity to the principal ID of the person with the same explicit mapping that the router uses.
3. Get the complete envelope from the client and unwrap the DEK.
4. Check AES-256-GCM with the AAD, the SHA-256, and the metadata, as the review agent does.
5. Read the bank from the verified object. For a retain request, the bank is `payload.target_bank`.
6. Compare the principal ID of the person with the part of the bank ID before the last colon. If they are not the same, refuse the item.
7. Refuse an object that names no bank.
8. Send the verified object only to the person, through TLS.
9. Record each decision in the audit log of the key service.

Rule 6 uses the namespace of the owner. The router gives each bank that a person makes the ID `<person>:<name>`, and the name has no colon.
Do not put a bank ID of that form in the registry. The key service cannot tell such a bank from a bank of the person.
For a bank that the registry assigns with `owner`, give the key service the same assignment.

The person then sends the verified object to `POST /v1/owner/quarantine/items/{quarantine_id}/approve`.
The router compares the SHA-256 of the object with the stored item again.

An attacker who controls the router can make a new envelope with a false bank.
That attacker already sees the content of each new request, so the false envelope gives no more content.

## Concurrency and interruption recovery

Review actions claim the item in a short transaction.
They call Hindsight without holding a database lock.
They finalize in a second transaction. Concurrent review changes return `409 quarantine_review_changed`.

A definite Hindsight failure restores the previous review state and records `review_interrupted`. Network errors, timeouts and ambiguous server failures keep the item in `review_side_effect_started` to prevent replay.

For an ambiguous outcome:

1. Examine Hindsight to find if the side effect occurred.
2. Fetch the current quarantine item and its snapshot fields.
3. Send `POST /admin/quarantine/items/{id}/reconcile` with `expected_sha256`, `expected_updated_at` and one action:

   | Action | Use when | Result |
   | --- | --- | --- |
   | `confirmed_applied` | You found that the upstream side effect occurred. | Finalize without replaying it. |
   | `confirmed_not_applied` | You found that it did not occur. | Move to `postponed`, allowing a normal retry. |

Do not retry an uncertain write without that verification.
If the side effect has a completed checkpoint, the queue and item endpoint keep it available after the original TTL.
Retry the same review action to finalize it without replay.
Alternatively, use **Finalize approval** or **Finalize rejection** in the console.
Retain approval also must have the exact decrypted object.
A completed checkpoint permits no new reject, postpone, or reconciliation action.

Startup moves stale `review_in_progress` items to `postponed` without increasing the postpone count. It leaves side-effect checkpoint states untouched. A crash cannot undo a committed Hindsight action.

