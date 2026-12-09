# Upstream Hindsight without the router

[Documentation](../README.md) | [Repository](../../README.md)

This page is for operators who run Hindsight without the router.

Hindsight serves MCP at `/mcp` for all banks, and at `/mcp/{bank_id}/` for one bank.
Its authentication is a static API key, or none.
For the server settings, see the [MCP server documentation of Hindsight](https://hindsight.ai/oss/developer/mcp-server).

Do not expose Hindsight to the internet without a key.

| Client | Supported | How |
| --- | --- | --- |
| claude.ai | Yes | API key in a request header |
| ChatGPT | Not safely | ChatGPT accepts only OAuth or no authentication. Put the router in front, and [connect the router](claude-and-chatgpt.md) |

## claude.ai

1. Add a custom connector, as in [Connectors for claude.ai and ChatGPT](claude-and-chatgpt.md#claudeai).
2. Enter the Hindsight MCP URL, for example `https://hindsight.example.com/mcp/cloud/`.
3. For the sign-in, select **API key**, and send it as **Authorization: Bearer**.
   If the dialog does not show **API key**, select **No sign-in**.
   Then add an `authorization` request header with the value `Bearer ` followed by the key.

On a Team or Enterprise plan, all members use the same key.
Hindsight cannot tell the members apart.

Source: [Authenticate with request headers](https://claude.com/docs/connectors/custom/add-unlisted#authenticate-with-request-headers).
