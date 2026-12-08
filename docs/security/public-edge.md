# Public OAuth edge

[Documentation](../README.md) | [Repository](../../README.md)

The public OAuth edge lets hosted clients such as claude.ai and ChatGPT connect to the router through Tailscale Funnel.
The edge is off by default.
When it is off, the router does not open the edge port.

The edge is a second HTTP server in the router process.
It listens on its own port, and Funnel maps only this port to the internet.
The router port, the admin routes, the console, and the facade routes stay on the tailnet.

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
| `MEMORY_ROUTER_PUBLIC_EDGE_CIMD_HOSTS` | unset | Comma-separated host names that can serve the metadata documents of clients |

With the edge on, startup fails in these conditions:

- You did not set `WEBAUTHN_RP_ID` or `WEBAUTHN_ORIGINS`.
- The router has no enrolled security key. Enroll a key in the console with the edge off first.
- `MEMORY_ROUTER_ALLOW_ANONYMOUS=true`.
- `MEMORY_ROUTER_PUBLIC_EDGE_PORT` is the same as `MEMORY_ROUTER_PORT`.
- `MEMORY_ROUTER_PUBLIC_EDGE_URL` is not an HTTPS origin on a DNS name. A path, a query, or user information also causes a failure.
- `MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN` is not one of the `WEBAUTHN_ORIGINS`, or is the same as the edge URL.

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
