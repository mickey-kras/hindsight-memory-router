# Acceptance test of the public edge

[Documentation](../README.md) | [Repository](../../README.md)

Do this test after you first enable the [public OAuth edge](../security/public-edge.md), and after each change to the edge.
The test shows that claude.ai and ChatGPT share the `cloud` bank, that a revocation works, and that the tailnet routes stay private.

You need:

- The router, with the edge on and both connectors prepared as in [Connectors for claude.ai and ChatGPT](../integrations/claude-and-chatgpt.md).
- Your security key.
- A machine that is not on the tailnet, for step 1.
- A marker that is not secret, for example `edge-acceptance-2026-12-09-a`. Use a new marker for each test.

Record the result of each step. A step passes only if all its checks pass.

## 1. Public surface

From the machine that is not on the tailnet:

```bash
python scripts/check_public_edge.py https://router.example.ts.net:8443
```

- [ ] The probe prints `PASS`.
  It checks the OAuth metadata, the `401` of `/mcp` without a token, the security headers, and a `404` for each console, admin, facade, health, and consent route.

## 2. Claude writes, ChatGPT reads

1. In claude.ai, ask: "Use the memory router to retain `<marker>-a` to the `cloud` bank."
2. In ChatGPT, ask: "Use the memory router to recall `<marker>-a` from the `cloud` bank."

- [ ] Claude reports a successful `retain`.
- [ ] ChatGPT finds `<marker>-a`.
- [ ] The router log shows the `retain` with `principal` `claude-ai` and the `recall` with `principal` `chatgpt`.

## 3. ChatGPT writes, Claude reads

1. In ChatGPT, retain `<marker>-b` to the `cloud` bank. Approve the write when ChatGPT asks.
2. In claude.ai, recall `<marker>-b` from the `cloud` bank.

- [ ] ChatGPT reports a successful `retain`.
- [ ] Claude finds `<marker>-b`.

## 4. Grants

1. In claude.ai, retain `<marker>-c` to the `knowledge` bank.

- [ ] With the grants of the [example](../security/public-edge.md#connector-principals), the router refuses the write, because the connector principals can only read `knowledge`.

## 5. Token refresh

The access token is valid for 15 minutes.

1. Wait at least 20 minutes after the last tool call of each client.
2. Recall `<marker>-a` from claude.ai and from ChatGPT.

- [ ] Both clients find the marker without a new consent.
  If a client asks you to sign in again, it did not use its refresh token. Record the client.

## 6. Revocation

1. In the console, on **Access > Connected apps**, revoke the ChatGPT connection.
2. In ChatGPT, recall `<marker>-a`.
3. In claude.ai, recall `<marker>-a`.

- [ ] ChatGPT fails on its first request after the revocation.
- [ ] Claude still finds the marker.
- [ ] The audit log records the revocation.

To restore ChatGPT, connect the plugin again and approve the consent.

## 7. Clean up

Delete the markers in Hindsight. The connector has no tool that deletes memories.

## Record the result

Add a comment to the tracking issue with:

- The router version and the date of the test.
- The result of each step, and the output of the probe.
- The plan of each client account, for example ChatGPT Pro or Claude Max.
