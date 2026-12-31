# Authentication

[Documentation](../README.md) | [Repository](../../README.md)

Router and quarantine credentials are separate.

Set the legacy router and admin tokens to a minimum of 32 characters. Shorter tokens block startup.

## Principal mode

Set `MEMORY_ROUTER_PRINCIPALS=/path/principals.json`. Alternatively, set the registry as a JSON string in `MEMORY_ROUTER_PRINCIPALS_JSON`. Do not set the two variables. Principal mode disables the shared router token. Startup rejects:

- `MEMORY_ROUTER_TOKEN`
- `MEMORY_ROUTER_ALLOW_ANONYMOUS=true`

Token: `mr_<key-id>_<64-lowercase-hex-secret>`.

Registry: SHA-256 secret digest only. Keys support `created_at`, `expires_at`, `revoked_at`. Key IDs are globally unique.

Scopes:

- `bank.list`
- `memory.recall`
- `memory.retain`
- `memory.delete`: the [bulk deletes](#bulk-deletes)
- `memory.reflect`
- `bank.config.read`
- `bank.config.write`
- `bank.admin`
- `quarantine.review`: read-only principal access to `GET /admin/quarantine/queue` and `GET /admin/quarantine/stats` metadata for granted banks. Ciphertext fetch and review actions must have admin tokens
- `quarantine.decide`: reserved. No endpoints use it

Authorization is default-deny per principal, bank, and scope. `GET /v1/default/banks` keeps the upstream response shape and removes ungranted banks.
The router decreases a `limit` above 500 to 500. The response gives the applied `limit` and the `total`. To get the next page, add the number of received banks to `offset`.

Facade reads of memory graphs, stats summaries, audit-log entries, LLM request traces, and operation payloads must have `memory.recall`.
Operation status without payloads and aggregate audit and LLM statistics must have `bank.config.read`.
For operation detail, each true `include_payload` value must have `memory.recall`. This includes repeated query parameters.
Invalid boolean values return `400` in principal mode.

### Bulk deletes

One request on these routes can remove many memories. These routes must have `memory.delete`:

| Route | Data that the request removes |
| --- | --- |
| `DELETE /memories` | All memories of the bank, or all memories of one `type` |
| `DELETE /observations` | All observations of the bank |
| `DELETE /documents/{document_id}` | The document and each memory from it |
| `DELETE /pages/nodes/{node_id}` | The page, or the folder with all its pages |

`memory.retain` does not include `memory.delete`. Without the scope, the router returns `403 authorization_denied` and sends nothing to Hindsight.
`DELETE` of the bank must have `bank.admin`.

Give `memory.delete` only to an operator principal, such as `control-plane`. Do not give it to agents.
Human, connector and owned agent principals cannot have it.
These requests use the `retain` limits of the principal.

With `memory.retain`, a client can still change one item: delete or clear a mental model, delete a directive, and clear the observations of one memory.
Agent tools delete mental models in ordinary use.
A retain with the `document_id` of an existing document also replaces that document. The router does not compare the writers.

Legacy token mode and anonymous mode have no scopes. Each caller in these modes can use all these routes, and can also delete the bank. Use principal mode to prevent this.

To upgrade from a version without `memory.delete`:

1. Deploy the new router with the old registry. From this moment, no principal can do a bulk delete.
2. Add `memory.delete` to the grants of the operator principals that must have it.
3. Restart the router.

Do not add the scope first. An older router does not know it, and stops at startup with `unknown grant scope: memory.delete`.
Before you go back to an older router, remove the scope from the registry.

Optional `x-memory-router-agent`: must equal the token principal.

### Optional bank policy

In principal mode, `principal_registry.json` can restrict a bank:

```json
{"banks":{"personal":{"accessPolicy":{"allowedPrincipals":["personal-assistant"]}}}}
```

Omit `banks` to preserve existing behavior.
Every bank operation must have an explicit principal grant and membership in `allowedPrincipals`.
Grants come only from the registry, not from the policy. If a restricted bank does not list the principal, startup rejects grants to that bank.
An empty list denies agent access.
`owner` in the same block [assigns the quarantine review](#quarantine-review-by-the-owner) of the bank to a person.

The dedicated `control-plane` principal with `source: "control-plane"` keeps its explicit provisioning grants.
The same authorization gate audits this principal.
Future task access must use the parent's effective permissions through `inherited_banks`.

### Enrolled principals

The registry is one document, and an error in it stops the router for each agent.
Keep in it only the principals that start the system.
Add each other agent as an enrolled principal: the router keeps it in its database.
An error in one enrolled principal changes nothing for the others, and no change needs a restart.

A role gives an enrolled principal its grants and its limits. Define the roles in the registry:

```json
{
  "roles": {
    "coding-agent": {
      "grants": [{"bank": "cloud", "scopes": ["bank.list", "memory.recall", "memory.retain"]}]
    }
  },
  "banks": {"cloud": {"accessPolicy": {"allowedPrincipals": [], "allowedRoles": ["coding-agent"]}}}
}
```

A bank policy names the roles in `allowedRoles`. An enrolled principal gets no access from `allowedPrincipals`.
If a restricted bank does not list a role, startup rejects the grants of that role to the bank.

To add an agent:

1. An admin sends `POST /admin/principals` with `principal_id` and `role`. The response has a one-time enrolment code.
2. The admin gives the code to the agent host through a private channel.
3. The agent host runs `memory-router-enrol --router <url> --token-file <path>` and gives the code on standard input.

The command sends the code to `POST /auth/enrol` and writes the `mr_*` token to a new file with mode `0600`.
A code works one time and for 30 minutes. The router keeps only SHA-256 digests of codes and tokens.
Each refused code has the same response and counts against the limit of failed authentication.

| Action | Route | Effect |
| --- | --- | --- |
| New code | `POST /admin/principals/{id}/code` | Earlier codes stop. The new key replaces each earlier key |
| Suspend | `POST /admin/principals/{id}/suspend` | The key gives `401` from the next request |
| Resume | `POST /admin/principals/{id}/resume` | The principal gets its earlier state back |
| Revoke | `POST /admin/principals/{id}/revoke` | The principal stops for all time. No new principal can get its ID |

Each change applies to the next request on each replica.
`GET /admin/principals` gives the principals and their states, without codes or tokens.

With admin tokens, the changes need `MEMORY_ROUTER_ADMIN_PRINCIPALS_TOKEN`. A review token is not enough.
In hardware-key mode, each change needs a security key confirmation bound to the action and the principal ID.
A confirmation of a new principal also binds its role.
The console has these actions in the **Agents** section.

An enrolled principal cannot have the ID of a registry principal.
If the registry later gets that ID, or loses the role, only that enrolled principal stops.
The log then has `enrolled_principal_unusable`.
The router records each change with its actor in the table `enrolled_principal_events`.
The automatic capacity split counts only registry principals.

### Owners

With owners on, a person who signs in manages their own agents and banks without an admin.
The credential is the router session of the person from the human login.
An admin token, an agent token and a connector session get `404` from each owner route.
Owners are off by default, and a router without the policy works as before.

```json
{
  "owners": {
    "enabled": true,
    "agentScopes": ["bank.list", "memory.recall", "memory.retain"],
    "maxAgents": 10,
    "maxBanks": 10
  }
}
```

`agentScopes` lists the scopes that a person can give to an agent. The default is each scope of a person.
`limits` in the same block sets the limits of each agent of a person.

The router makes each ID from the ID of the person, a colon, and the name that the person gives.
An example is `human-alice:researcher`. A request cannot name a different person, and an admin cannot make an ID in that namespace.

| Action | Route |
| --- | --- |
| Show the quotas and the banks | `GET /v1/owner` |
| Make a bank | `POST /v1/owner/banks` |
| List the agents | `GET /v1/owner/agents` |
| Make an agent | `POST /v1/owner/agents` |
| New code, suspend, resume, revoke | `POST /v1/owner/agents/{name}/{action}` |
| Replace the grants of an agent | `PUT /v1/owner/agents/{name}/grants` |

A new agent gets a one-time enrolment code, and the agent host uses it with `memory-router-enrol`.
The `agents` and `banks` commands of [`hindsight-coding-agents`](../../integrations/integrations/coding-agents/README.md#agents-and-banks-of-a-person) call these routes with the session of the person.
The person gives each agent its banks and its scopes.
The router accepts only a bank that the person made or that the registry grants to the person.
It accepts only scopes of `agentScopes` that the person has for that bank.

An agent never has more access than its owner has at the time of the request.
When the registry takes a scope or a bank from the person, each agent of the person loses it too.
When the registry no longer has the person, or owners are off, each agent of the person stops.
A bank policy applies to an agent through its owner: the agent passes where `allowedPrincipals` has the person.
A person gets each scope of `agentScopes` on a bank that they made.

To let agents work together, link the bank of one agent to a second agent as read-only.
Give the second agent a grant on that bank with read scopes only, for example `bank.list` and `memory.recall`.
The second agent can then recall from the bank and cannot retain to it.
`PUT /v1/owner/agents/{name}/grants` replaces the full list of grants, and the next request of the agent has the new list.
To remove a link, send the list without that bank.
The scans on retain and recall stay on for a linked bank.

An admin sees each agent and its owner in `GET /admin/principals` and can suspend or revoke it.
A person cannot resume or change an agent that an admin suspended.
The router records each owner action in the log as `owner_action` and in `enrolled_principal_events`.

#### Quarantine review by the owner

A person reviews the quarantine items of their banks.
These are the banks that the person made and the banks that the registry assigns to the person.
To assign a bank, set `owner` in the bank policy to the ID of a human principal:

```json
{"banks":{"alice-personal":{"owner":"human-alice"}}}
```

Use this when a different system makes the bank of each person.
A grant alone does not assign a bank. A bank without `owner` stays with the central admin.
`owner` gives only the review. The grants of the person still set what they and their agents can read and write.

| Action | Route |
| --- | --- |
| List the items | `GET /v1/owner/quarantine/queue` |
| Count the items for each bank | `GET /v1/owner/quarantine/stats` |
| Read the metadata and the encrypted envelope | `GET /v1/owner/quarantine/items/{quarantine_id}` |
| Approve, reject, postpone | `POST /v1/owner/quarantine/items/{quarantine_id}/{action}` |

The router reads the banks of the person before each request.
An item of a different bank gives the same `404` as an unknown item.
A decision uses the rules of the [central review](../operations/quarantine-review.md), and its `admin_action` record names the person.
The router records each read of an item as `owner_action` with the action `quarantine_read`.

The router never decrypts an item for the person.
With a wrap provider, your key service can open an item for the person by the [contract for an owner](../operations/quarantine-review.md#review-by-an-owner-with-a-wrap-provider).
To approve, the person decrypts the envelope locally and sends the complete object, as the central admin does.
A reject and a postpone use only the metadata.

The central admin keeps these functions:

- The approval of blocked content, because it makes a finding exception for each bank.
- The scan policies, the cleanup, the reconcile action, and the exceptions.
- Each decision in [hardware-key mode](hardware-key-console.md). There, a person gets only the list, the counts, and the metadata.
This function gives a person authority to delegate, limited to their own namespace and their own access.

### Limits

| Class | Requests per minute | Concurrency | Body |
| --- | ---: | ---: | ---: |
| recall | 120 | 4 | 32 KiB |
| retain | 30 | 2 | 512 KiB |
| reflect | 30 | 2 | 32 KiB |
| config and list | 60 | 2 | 128 KiB |
| admin | 10 | 1 | 128 KiB |

Override under registry `defaults.limits.<class>` or `principals.<id>.limits.<class>`:

- `rate_limit_max`
- `rate_limit_window_ms`
- `concurrency_max`
- `max_body_bytes`

Principal body limits cannot be more than `MEMORY_ROUTER_MAX_BODY_BYTES`.

When a principal reaches its concurrency limit, bank-list and bank-scoped facade `GET` requests can wait up to two seconds for a slot.
Each router process allows up to 32 pending requests per principal and operation class, with up to 128 total.
These limits include requests that check PostgreSQL for a slot.
The router returns `429 principal_concurrency_limited` with `Retry-After: 1` when the queue fills or the wait expires.
Other methods return this error immediately when they reach the concurrency limit.

Cluster mode stores principal rate counters and concurrency leases in PostgreSQL. PostgreSQL
availability is necessary for authenticated principal requests.
The deadline includes the time to get a database connection and acquire the lease.
At the deadline, the router cancels the lease request and returns `429` after cleanup.
PostgreSQL cancellation can add time, and lease cleanup has a separate two-second timeout.

### Audit

`authorization_decision` contains request ID, principal, key ID, bank, scope, decision, status, latency, and source.
It excludes tokens, digests, and the Authorization header.
The router does not log successful authentications. Failed attempts emit `authentication_failed`.

### Rotation

1. Add the new key digest.
2. Restart the router.
3. Update the client token.
4. Set the old key's `revoked_at`.
5. Restart the router.

## Legacy router token (deprecated)

`MEMORY_ROUTER_TOKEN` protects router endpoints when principal mode is off. Missing token fails closed unless `MEMORY_ROUTER_ALLOW_ANONYMOUS=true`. Anonymous mode is development-only: startup rejects it unless `MEMORY_ROUTER_HOST` is a loopback address.

Do not use legacy token mode. It is a deprecated mode, and the next major release removes it.
Startup logs a `legacy-router-token` configuration warning. Authenticated responses carry a `Deprecation` header.

To migrate to principal mode:

1. Create a principal registry with one principal per writer. See `principal_registry.example.json`.
2. Give each principal a unique key ID, SHA-256 secret digest, and bank and scope grants.
3. Set `MEMORY_ROUTER_PRINCIPALS` to the registry path, or set `MEMORY_ROUTER_PRINCIPALS_JSON` to the registry JSON.
4. Unset `MEMORY_ROUTER_TOKEN`.
5. Issue each caller a `mr_<key-id>_<secret>` token.

`/health/live` is anonymous and static. `/health/ready`, `/health`, and `/ready` answer anonymous callers with only `{"status": ...}`. The full upstream readiness payload is available only with router authentication. `/version` is available only with router authentication.

The router does not log successful legacy-mode memory operations.
Blocked or suspicious operations enter the quarantine review queue.

## Quarantine admin

- `MEMORY_ROUTER_ADMIN_READ_TOKEN`: read
- `MEMORY_ROUTER_ADMIN_REVIEW_TOKEN`: read and decide
- `MEMORY_ROUTER_ADMIN_CLEANUP_TOKEN`: cleanup
- `MEMORY_ROUTER_ADMIN_PRINCIPALS_TOKEN`: create and change [enrolled principals](#enrolled-principals)
- `MEMORY_ROUTER_ADMIN_TOKEN`: deprecated legacy superuser for all scopes. The next major release removes it. Authenticated responses carry a `Deprecation` header

Keep tokens out of Git, files, logs, prompts, and shell history.

## Optional human login: protocol contract

Human login is off by default.
It is only for principal mode. The router still accepts existing application `mr_*` credentials.
Human sessions do not replace application, administrative, or job credentials.

### Login and exchange

Use the authorization code flow of OpenID Connect, with S256 PKCE, through an external browser.
See [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html), [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html), and [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html).
Configure one HTTPS router origin, HTTPS issuer, and public native client ID.
Discovery must return that exact issuer and advertise S256.
Issuer endpoints and signing keys come only from this trusted configuration.
Callers cannot supply an issuer, client ID, or upstream URL.

OIDC discovery, token, and signing-key requests send `Accept-Encoding: identity`.
Responses must omit `Content-Encoding` or use `identity`.
The router rejects other encodings before body decoding to preserve response-size limits.

1. The installer binds `127.0.0.1` on an ephemeral port.
   It generates a state and PKCE verifier from 32 cryptographically random bytes each.
   It encodes each value as a 43-character unpadded base64url string and keeps both values in memory.
2. `POST /auth/human/start` accepts only `redirect_uri`, `state`, and `code_challenge`.
   The redirect must be `http://127.0.0.1:<port>/callback`, without user information, query, or fragment.
   The router stores a five-minute, single-use transaction.
   The transaction binds these values, a fresh 32-byte random nonce, and the deployment policy generation.
   The endpoint returns `transaction_id` and `authorization_url`.
3. The installer opens the returned URL.
   It accepts only the expected callback and matching state.
   It rejects duplicate response parameters.
   It sends `transaction_id`, `code`, `state`, and `code_verifier` to `POST /auth/human/exchange` over HTTPS.
4. The router examines the bound challenge and state.
   It atomically consumes the transaction.
   It redeems the code at the configured token endpoint with the original redirect and verifier.
   After a failure, a new login is necessary.
   Retries cannot reuse the transaction.

   The database transaction ends before identity-provider I/O.

   Discovery, JWKS, and token requests use HTTPS without redirects and ten-second timeouts.
   Response caps are 64 KiB for discovery and token responses, and 256 KiB for JWKS.
5. A maintained JOSE library examines the ID-token signature with trusted issuer keys and an explicit RS256 algorithm allowlist.
   Validation must have the exact issuer, the configured client as sole audience, a nonempty subject, and a matching nonce.
   It must also have valid `exp` and `iat`.
   Validation rejects future `iat`/`nbf` values.
   Token header URLs never select signing keys.

   After use, the router discards the OIDC tokens.

The router requests only `openid`.
It does not support arbitrary ID-token submission, implicit flow, or password flow.

It never requests identity-provider refresh tokens or `offline_access`. Session refresh uses router-issued tokens only.
Browser callbacks and exchange responses use `Cache-Control: no-store`.
Router and identity-provider bearer tokens never appear in URLs.
The authorization code appears only in the loopback callback or the console callback. Logs of the router never contain this code.

All installer requests carrying credentials use the configured HTTPS router origin without redirects or protocol downgrade.
Use HTTP only for the loopback callback.
The router exchange never accepts a Hindsight URL or returns Hindsight credentials.

### Login of a person in the console

A person can also sign in to the review console in a browser.
The flow, the checks, and the identity mapping are the same as for the installer. Only the redirect is different.
The function is off unless the configuration lists the addresses of the console:

```json
{"console_redirect_uris": ["https://router.example/console/"]}
```

Each entry is an HTTPS URL without credentials, a query, or a fragment. The list has a maximum of 8 entries.
Register the same addresses as redirect URIs of the client in your identity provider.
`POST /auth/human/start` accepts a console address only when it is equal to one entry, character for character.
`GET /auth/human/mode` tells the console if the function is on. It needs no token.

The router gives a console login no refresh token, with or without session refresh.
The session ends with its access token after a maximum of one hour, and the person then signs in again.
The console keeps the token only in the memory of the page. It keeps the state and the PKCE verifier in session storage until the callback.
The authorization code is in the URL of the console callback one time. The console removes it from the URL before the exchange.

A person in the console has the [owner functions](#owners) and no admin function.

### Provider metadata and signing-key cache

The router keeps the validated discovery document and the signing keys in memory for each router process.
Each has a lifetime of one hour. During that time, a login sends only the token request.
Concurrent logins that find no valid entry share one discovery request and one JWKS request.

The cache holds only validated documents. It never holds a failed response.
Each shared request has a total limit of 30 seconds.

The router supports signing-key rollover.
When an ID token names a key ID that the cached keys do not contain, the router gets the JWKS again.
It does this no more than one time in each 60 seconds. A failed request also counts.
If the key ID is still unknown, authentication fails with `401 human_login_failed`.
Publish a new signing key before the provider signs tokens with it.

Expiry and a provider outage interact as follows:

- Before expiry, logins do not need the discovery and JWKS endpoints. They still need the token endpoint.
- After expiry, the router must get the document again. If the provider is unavailable, the login fails with `503 human_identity_unavailable`.
- The router never uses an expired document.
- The next login tries the request again.

Issuer, audience, nonce, algorithm, endpoint, and response-size checks do not change.
Router session renewal does not use the identity provider.

### Identity, grants, and session lifetime

An explicit server mapping of `(issuer, subject)` selects a stable human principal, for example `human-example`.
Email addresses, domains, request headers, and client grant requests cannot select identity or increase access.
Human principals have no persistent keys and use `source: "human"`.
Connector principals of the [public OAuth edge](public-edge.md) also have no keys. They use `source: "connector"` and have the same scopes as human principals.
Application principals must have a minimum of one key.

Allowed human scopes are `bank.list`, `memory.recall`, `memory.retain`, `memory.reflect`, and `bank.config.read`.
Existing bank access policies and principal limits still apply.
Human principals have no administrative, control-plane, configuration-write, or delegation authority.
Their only quarantine authority is the [review of their banks](#quarantine-review-by-the-owner), with owners on.

Successful exchange returns an opaque `mrh_<32-hex-key-id>_<64-hex-secret>` access token, principal ID, authorized grants, and expiry.
When session refresh is on, it also returns an opaque `mrr_<32-hex-key-id>_<64-hex-secret>` refresh token.
Key IDs and secrets use 16 and 32 random bytes respectively.

The default and maximum access-token lifetime is one hour. `expires_at` always describes the access token.
Storage contains only the secret's SHA-256 digest, expiry, revocation state, issued grant ceiling, and policy generation.
Every authenticated request checks shared session state.

Effective grants are the intersection of issued and current `(bank, scope)` pairs, further restricted by current bank access policy.
Do not intersect bank and scope lists separately.
Do not recombine these lists into new grants.
There is no positive authentication cache or fallback to another credential type.

`POST /auth/human/sign-out` revokes the caller's session and every credential issued for it, including outstanding access tokens.
Send the access token as a bearer credential, or send `{"refresh_token": "..."}` without authorization.
The refresh-token form works after the access token expires.
Other sessions of the same principal, such as another harness, stay valid.

Operators revoke sessions through a server-side administrative command. After a revocation commits, it blocks all later authentication on every replica.
Operations that the router admitted before can finish. Expired or revoked credentials must have an explicit interactive
login again. Identity-provider logout is separate from router sign-out.

### Session refresh

Session refresh is off by default. Without it, each session ends after one hour and needs a new browser login.
Enable it with both `session_idle_seconds` and `session_absolute_seconds` in the human authentication file.

- Idle lifetime: 3600 to 604,800 seconds. Each successful refresh extends it, up to the absolute lifetime.
- Absolute lifetime: 3600 to 2,592,000 seconds from the browser login. Refresh never extends it.
- For overnight use, an idle lifetime of `86400` covers a session that sits unused for up to a day.

`POST /auth/human/refresh` accepts only `{"refresh_token": "..."}` and no other credential.
It returns a new access token, a replacement refresh token, `expires_at`, `principal_id`, and grants with `Cache-Control: no-store`.
The response never contains upstream credentials or URLs.
The deployment admits at most 600 refresh requests per minute.

- Storage contains only SHA-256 digests of refresh secrets.
- Rotation is atomic across replicas. Each refresh token succeeds at most once.
- If a client sends a refresh token a second time, the router returns `401` and revokes the session, including its active successor.
  The router logs `authentication_failed` with reason `refresh-token-reuse`, never the token.
- Clients must serialize refresh for each stored session. Two concurrent refreshes with one token count as reuse.
- An access token that a refresh replaces stays valid for at most 60 more seconds, for requests already in flight.
- Refresh keeps the server-resolved principal and `Principal.source = human`.
  It rechecks the current principal grants and returns only the intersection with the grants of the original login.
  Grants added after login never apply. If no original grant remains, refresh revokes the session and returns `401`.
- Unknown, expired, revoked, or consumed refresh tokens return `401`. The client must then run an explicit login.
- Policy activation revokes refreshable sessions as it revokes access tokens.
- Revoked sessions count against the per-principal cap for at most one hour.

#### Identity-provider policy

Refresh does not contact the identity provider.
Session controls of the identity provider apply only at browser login. An example is the sign-in frequency of a Conditional Access policy in Microsoft Entra.
Account disablement or deletion in the identity provider does not end an active router session.
Before you enable refresh, confirm your reauthentication and offboarding requirements with the identity-provider owner.

- Set `session_absolute_seconds` to no more than the required reauthentication interval.
  For Entra, use the Conditional Access [sign-in frequency](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-session-lifetime) that applies to the client application.
- To offboard a person, remove the subject mapping or the human principal. Then run `memory-router-human-auth activate`.
  Activation revokes every human session. To end one session immediately, use `memory-router-human-auth revoke`.
- If policy forbids router-only renewal, leave both lifetimes unset.

See [RFC 9700 §4.14](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14).

### Storage, deployment, and client requirements

Transactions, sessions, revocation, and login capacity use the existing database.
Rate and concurrency limits are local for one SQLite process. Replicas share them through PostgreSQL.
Transaction consumption is atomic across replicas.

Strict request schemas reject unknown fields and duplicate JSON keys.
They cap bodies at 8 KiB and authorization codes at 4096 characters.
They must have exact 43-character base64url fields for state, challenge and verifier.

Start and exchange admit at most 20 and 60 requests per minute respectively across the deployment.
These limits include unsuccessful attempts.
At most eight identity-provider exchanges can run concurrently across replicas.
Limit checks occur before provider I/O or state allocation.
Exhausted limits return `429`.
The router prunes expired state before allocation and during maintenance.

Shared storage caps are 1000 login transactions, 10,000 unexpired access tokens, and 20 unexpired sessions per human principal.
Refreshable sessions and access tokens count separately against the per-principal cap.
Revocation does not bypass these caps.
Database failure denies login and human authentication with `503`.

A shared active policy generation binds the HTTPS router origin, the issuer and client configuration, identity mapping, grants, and bank policy.
Each replica checks the generation before it starts or consumes login transactions, issues credentials, or authenticates sessions.
Issuance rechecks the generation after provider I/O.
A mismatch fails closed.
A replica cannot automatically replace an existing generation.

Operators explicitly activate configuration changes.
Activation invalidates previous transactions and sessions, including on stale replicas.
Each explicit activation also increases a shared epoch.
An exchange keeps the epoch captured during consumption of its login transaction.
The epoch must match again during session issuance, even if the configuration digest did not change or has its old value again.

The installer stores credentials only in supported OS secure storage.
Regular configuration contains a credential reference bound to the HTTPS router origin and server-returned principal ID.
It also contains the router URL and routing metadata, but never the credential.
Missing or locked secure storage stops installation before configuration changes.
Prompts, project files, CLI arguments, and logs must never contain bearer tokens, authorization codes, verifiers, or identity claims.

Authentication failures must show that a login is necessary.
They must not silently use an application token.
Sign-out removes the local credential even if the client cannot confirm revocation.
It clearly reports this server-side limitation.

### Configuration and operations

Register a public native OIDC client that supports the loopback callback and S256.
Set `MEMORY_ROUTER_HUMAN_AUTH` to a JSON file:

```json
{"router_url":"https://router.example","issuer":"https://identity.example","client_id":"coding-agents","subjects":{"synthetic-subject":"human-example"}}
```

To enable [session refresh](#session-refresh), add both lifetimes:

```json
{"session_idle_seconds":86400,"session_absolute_seconds":604800}
```

Changing lifetimes changes the policy generation and requires activation.
Configurations without lifetimes keep their existing generation after upgrade.

Add a human entry to the principal registry:

```json
{"principals":{"human-example":{"source":"human","keys":[],"grants":[{"bank":"personal","scopes":["bank.list","memory.recall","memory.retain"]}]}}}
```

Use the same configuration files and database for all replicas.
Initial startup activates the first policy generation.
After configuration changes, run `memory-router-human-auth activate` with the updated environment.
Restart replicas with the updated files.
Activation immediately invalidates all human sessions and pending logins, even for an earlier or unchanged configuration.
Stale replicas fail closed until updated.

Revoke a session using `memory-router-human-auth revoke --key-id <key-id>`.
The key ID can identify an access token or a refresh token. The command revokes every credential of that session.
If no stored session has the key ID, the command reports this and exits with status 1.

The key ID is not secret.
Never pass a bearer token to this command. Application
principal rotation does not change.

