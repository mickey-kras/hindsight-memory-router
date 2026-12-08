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

All other paths return `404`.
Every response has these headers:

- `Strict-Transport-Security: max-age=31536000`
- `Cache-Control: no-store`
- `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: no-referrer`

The edge does not set cookies.

The metadata names the authorization, token, registration, and revocation endpoints under `/oauth/`.
The authorization server accepts only the authorization code grant with PKCE `S256`, and public clients without a client secret.

## Settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `MEMORY_ROUTER_PUBLIC_EDGE_ENABLED` | `false` | Starts the edge server |
| `MEMORY_ROUTER_PUBLIC_EDGE_URL` | unset | Public HTTPS origin of the edge, for example `https://router.example.ts.net:8443`. It is also the OAuth issuer |
| `MEMORY_ROUTER_PUBLIC_EDGE_HOST` | `127.0.0.1` | Bind address of the edge |
| `MEMORY_ROUTER_PUBLIC_EDGE_PORT` | `8891` | Bind port of the edge |
| `MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN` | unset | Tailnet-only origin of the consent page, for example `https://router.example.ts.net` |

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
