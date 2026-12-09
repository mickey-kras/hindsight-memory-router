# Public OAuth edge

[Documentation](../README.md) | [Repository](../../README.md)

The public OAuth edge lets hosted clients such as claude.ai and ChatGPT connect to the router through Tailscale Funnel.
The edge is off by default.
When it is off, the router does not open the edge port.

The edge is a second HTTP server in the router process.
It listens on its own port, and Funnel maps only this port to the internet.
The router port, the admin routes, the console, and the facade routes stay on the tailnet.

Before you enable the edge, do the steps in [router host hardening](host-hardening.md).
To connect the clients, see [Connectors for claude.ai and ChatGPT](../integrations/claude-and-chatgpt.md).
After you enable the edge, do the [acceptance test](../operations/public-edge-acceptance.md).

## What the edge serves

The edge serves only these routes:

| Route | Purpose |
| --- | --- |
| `GET /.well-known/oauth-protected-resource` | Protected resource metadata (RFC 9728) of the MCP endpoint |
| `GET /.well-known/oauth-protected-resource/mcp` | The same metadata, at the path that RFC 9728 gives for `/mcp` |
| `GET /.well-known/oauth-authorization-server` | Authorization server metadata (RFC 8414) |
| `GET /oauth/authorize` | Starts an authorization. It sends the browser to the consent page |
| `POST /oauth/token` | Exchanges a code or a refresh token for tokens |
| `POST /oauth/register` | Dynamic client registration (RFC 7591), for public clients only |
| `POST /oauth/revoke` | Token revocation (RFC 7009) |
| `POST /mcp` | The MCP endpoint. It needs an access token |

All other paths return `404`.
Every response has these headers:

- `Strict-Transport-Security: max-age=31536000`
- `Cache-Control: no-store`
- `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: no-referrer`

The edge does not set cookies.
Each OAuth endpoint has a rate limit for all callers together.

## Authorization

The router is a single-owner authorization server.
Each authorization needs the owner security key.

1. The client sends the browser to `/oauth/authorize` on the edge.
2. The edge checks the client and the redirect URI.
   When the router does not know the client or the redirect URI, the edge shows an error. It does not send the browser back.
3. The edge checks the other parameters.
   It accepts only `response_type=code`, PKCE with `S256`, and `resource` equal to the MCP endpoint URL.
4. The edge keeps the request for 10 minutes and sends the browser to the consent page.
   The consent page is on `MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN`, which only the tailnet can reach.
5. The consent page shows the client name, the client ID, the host that gets the code, and the access.
6. To approve, the owner touches the security key and enters the PIN.
   The key signs a challenge that the router binds to this one request.
   A signature for one request cannot approve a different request.
7. The router sends the browser back to the client with a code.
   The code is valid for 60 seconds, and only once.

The consent routes accept a `POST` only from the consent origin.
Consent challenges have their own limit, so they cannot block the challenges of the console.
The consent page loads no inline script, and other sites cannot put it in a frame.

## Tokens

| Token | Lifetime | Notes |
| --- | --- | --- |
| Code | 60 seconds | Single use. A second use revokes the tokens that the code gave |
| Access token | 15 minutes | Opaque. The router keeps only its SHA-256 digest |
| Refresh token | Until the end of the family | Single use. Each refresh gives a new pair. A second use revokes the family |
| Family | 30 days | All tokens from one approval. After 30 days, the owner must approve again |

The router checks the token family on each request, so a revocation applies immediately.
A refresh ends the access token that the family had before.
The router deletes ended families with their codes and tokens.
For replay detection, it keeps the digests of the last 8 used refresh tokens of each family.
The edge serves only public clients: the router issues no client secrets.
The audit log records each approval and each revoked family.

When you set `MEMORY_ROUTER_PUBLIC_EDGE_ENABLED=false`, the router deletes all codes and tokens at the next start.
Registered clients stay, but they must get a new approval.

## Manage connections

The **Connectors** section of the **Security keys** page in the console shows each live connection.
A connection is one token family. The console shows its client, its principal, its scopes, and the time of the first token use.
The section is not on the page while the edge is off.

- **Revoke** ends one connection. The next MCP request of the client gets `401`.
- **Revoke all** is the kill switch. It revokes all connections and deletes all open authorization requests and codes. Registered clients stay, but they must get a new approval.

In hardware-key mode, each revocation needs a touch of a security key.
The audit log records each revocation with the key or the admin token that confirmed it.
If the console is not available, set `MEMORY_ROUTER_PUBLIC_EDGE_ENABLED=false` and restart the router.

The console uses these admin routes:

| Route | Token scope | Step-up action |
| --- | --- | --- |
| `GET /admin/connectors` | read | none |
| `POST /admin/connectors/families/{family_id}/revoke` | review | `connector_revoke`, bound to the family ID |
| `POST /admin/connectors/revoke-all` | review | `connector_revoke_all` |

## Notifications

Set `MEMORY_ROUTER_PUBLIC_EDGE_WEBHOOK_URL` to get a JSON `POST` for each of these events:

- `oauth_client_approved`: you approved a client on the consent page.
- `oauth_token_first_use`: a client used an access token of a new approval for the first time.

An unexpected event tells you that a person other than you approved a client, or that a different client used the tokens.
In that case, revoke the connection in the console.

```json
{
  "event": "oauth_token_first_use",
  "at": "2026-12-08T10:15:00.000Z",
  "client_id": "mrc_...",
  "client_name": "Claude",
  "principal": "claude-ai",
  "scope": "memory.read memory.write"
}
```

The `client_name` is the name that the client registered. Do not trust it as the name of the service.

The router sends each event one time, with a timeout of 5 seconds. It does not try again.
A failed delivery logs `edge_webhook_failed` without the URL. The URL can contain a secret.

The URL must use HTTPS, or HTTP on a private network. It must not contain user information.

## MCP endpoint

`POST /mcp` is a Streamable HTTP endpoint without sessions.
Each response is one JSON message.
The edge does not open event streams, so `GET /mcp` and `DELETE /mcp` return `405`.

Each request needs an access token in the `Authorization: Bearer` header.
The router checks the token on each request. After a revocation, the next request fails.
A request without a valid token gets `401`.
The `WWW-Authenticate` header of the response points to the protected resource metadata.
More than 60 failed requests in one minute get `429`.

The endpoint has these tools:

| Tool | Token scope | Router route |
| --- | --- | --- |
| `list_banks` | `memory.read` | `GET /v1/default/banks` |
| `recall` | `memory.read` | `POST /v1/default/banks/{bank}/memories/recall` |
| `retain` | `memory.write` | `POST /v1/default/banks/{bank}/memories` |

The edge sends each tool call to the router routes in the same process, as the connector principal of the token.
Thus, the grants, rate limits, scans, quarantine, and audit of the principal apply, as for other writers.
The router returns its errors as tool errors.
A connector token does not work on the router port.

## Connector principals

Each approval acts as one connector principal of the principal registry.
`MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS` gives the principal for each redirect host, for example `claude.ai=claude-ai,chatgpt.com=chatgpt`.
The redirect host gets the codes, so the host identifies the service.
The edge refuses an authorization for a redirect host that has no principal.
The consent page shows the principal. Before you approve, make sure that the redirect host is the host of the service.

A connector principal has `"source": "connector"` and no keys.
It can have only the scopes of a human principal: `bank.list`, `memory.recall`, `memory.retain`, `memory.reflect`, and `bank.config.read`.
This example lets `claude-ai` write to `cloud`, and read `cloud`, `knowledge`, `dev`, and `creative`:

```json
{
  "principals": {
    "claude-ai": {
      "source": "connector",
      "grants": [
        {"bank": "cloud", "scopes": ["bank.list", "memory.recall", "memory.retain"]},
        {"bank": "knowledge", "scopes": ["bank.list", "memory.recall"]},
        {"bank": "dev", "scopes": ["bank.list", "memory.recall"]},
        {"bank": "creative", "scopes": ["bank.list", "memory.recall"]}
      ]
    }
  }
}
```

## Clients

A client can register through `/oauth/register`.
A registered client can do nothing until the owner approves it on the consent page.
The router deletes a client that has no approval after 24 hours, and accepts at most 100 such clients.
Registered clients and metadata clients each have their own limit of 100 clients without approval.

A client can also use a metadata document for its client ID. The client ID is then the HTTPS URL of the document.
The router reads the documents only from hosts in `MEMORY_ROUTER_PUBLIC_EDGE_CIMD_HOSTS`.
It does not follow redirects, it reads at most 16 KiB, and the `client_id` in the document must be the URL.
With no hosts set, the router does not read metadata documents.

Redirect URIs must use HTTPS, or HTTP on `localhost`, `127.0.0.1`, or `::1`.
The redirect URI of a request must be the same as a registered URI.

## Settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `MEMORY_ROUTER_PUBLIC_EDGE_ENABLED` | `false` | Starts the edge server |
| `MEMORY_ROUTER_PUBLIC_EDGE_URL` | unset | Public HTTPS origin of the edge, for example `https://router.example.ts.net:8443`. It is also the OAuth issuer |
| `MEMORY_ROUTER_PUBLIC_EDGE_HOST` | `127.0.0.1` | Bind address of the edge |
| `MEMORY_ROUTER_PUBLIC_EDGE_PORT` | `8891` | Bind port of the edge |
| `MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN` | unset | Tailnet-only origin of the consent page, for example `https://router.example.ts.net` |
| `MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS` | unset | Comma-separated `host=principal` pairs: the connector principal of each redirect host |
| `MEMORY_ROUTER_PUBLIC_EDGE_CIMD_HOSTS` | unset | Comma-separated host names that can serve the metadata documents of clients |
| `MEMORY_ROUTER_PUBLIC_EDGE_WEBHOOK_URL` | unset | Receives a JSON event for each approval and for the first token use of each approval |

With the edge on, startup fails in these conditions:

- You did not set `WEBAUTHN_RP_ID` or `WEBAUTHN_ORIGINS`.
- The router has no enrolled security key. Enroll a key in the console with the edge off first.
- `MEMORY_ROUTER_ALLOW_ANONYMOUS=true`.
- `MEMORY_ROUTER_PUBLIC_EDGE_PORT` is the same as `MEMORY_ROUTER_PORT`.
- `MEMORY_ROUTER_PUBLIC_EDGE_URL` is not an HTTPS origin on a DNS name. A path, a query, or user information also causes a failure.
- `MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN` is not one of the `WEBAUTHN_ORIGINS`, or is the same as the edge URL.
- `MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS` has no `host=principal` pair, or has an incorrect pair.
- A principal in `MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS` is not a connector principal of the principal registry.
- `MEMORY_ROUTER_PUBLIC_EDGE_WEBHOOK_URL` is not an HTTPS URL, or an HTTP URL on a private network. User information also causes a failure.

The router starts the edge only after the router itself is ready.
When one of the two servers stops, the other server stops too.
When the edge cannot bind its port, the router stops and the process exits with code `3`.

## Funnel and Serve

A Tailscale port is either a Funnel port (public) or a Serve port (tailnet only).
Put the edge and the consent page on different ports of the same host name.
The consent origin must go to the router port, because the router serves the consent page.
For example, Funnel on port 8443 for the edge, and Serve on port 443 for the console and the consent page:

```bash
tailscale serve --bg --https=443 http://127.0.0.1:8890
tailscale funnel --bg --https=8443 http://127.0.0.1:8891
```

Funnel requests do not carry Tailscale identity headers.
Thus, the edge does not trust a request because it came through Tailscale.

The default `compose.yaml` does not publish the edge port.
To use the edge with Docker Compose, add a `compose.override.yaml` file.
Publish the edge port on `127.0.0.1` of the host only:

```yaml
services:
  memory-router:
    environment:
      MEMORY_ROUTER_PUBLIC_EDGE_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:8891:8891"
```
