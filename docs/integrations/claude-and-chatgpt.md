# Connect claude.ai and ChatGPT

[Documentation](../README.md) | [Repository](../../README.md)

Each operator connects claude.ai and ChatGPT to their own router.
Memory traffic and credentials go only between the hosted client and your router.
There is no shared service and no directory listing.

The connection uses the [public OAuth edge](../security/public-edge.md).
Each approval needs your security key.

If you run Hindsight without the router, see [Connect upstream Hindsight](upstream-hindsight.md).

## Before you start

1. Do the steps in [router host hardening](../security/host-hardening.md).
2. Enroll a security key in the console, with the edge off.
3. Add one connector principal for each service to the principal registry.
   For an example, see [Connector principals](../security/public-edge.md#connector-principals).
4. Set the edge variables. For example:

   ```bash
   MEMORY_ROUTER_PUBLIC_EDGE_ENABLED=true
   MEMORY_ROUTER_PUBLIC_EDGE_URL=https://router.example.ts.net:8443
   MEMORY_ROUTER_PUBLIC_EDGE_CONSENT_ORIGIN=https://router.example.ts.net
   MEMORY_ROUTER_PUBLIC_EDGE_PRINCIPALS=claude.ai=claude-ai,chatgpt.com=chatgpt
   ```

5. Start Funnel for the edge port and Serve for the console, as [Funnel and Serve](../security/public-edge.md#funnel-and-serve) shows.
6. From a machine that is not on the tailnet, run the probe:

   ```bash
   python scripts/check_public_edge.py https://router.example.ts.net:8443
   ```

   The probe must print `PASS`.

The MCP server URL is the edge URL followed by `/mcp`, for example `https://router.example.ts.net:8443/mcp`.

## claude.ai

claude.ai on the web, the desktop app, and the mobile app share one connector.

1. Add a custom connector:
   - Free, Pro, Max, or Ultra: go to [Connectors](https://claude.ai/customize/connectors), then select **Add** > **Add custom connector**.
     The Free plan allows one custom connector.
   - Team or Enterprise: an Owner adds it in **Organization settings** > **Connectors**.
     Members cannot add custom connectors.
2. Enter the MCP server URL, then select **Continue**.
3. For the sign-in, select **OAuth**.
   For the OAuth client, select **Automatic registration (DCR)**.
   The router does not read Claude's client metadata document unless you set `MEMORY_ROUTER_PUBLIC_EDGE_CIMD_HOSTS`.
4. Select **Add**, then **Connect**.
5. On the consent page, make sure that the host that gets the code is `claude.ai` and that the principal is `claude-ai`.
   Then touch the security key and enter the PIN.

Source: [Claude custom connectors](https://claude.com/docs/connectors/custom/add-unlisted).

## ChatGPT

Custom MCP servers are available on ChatGPT on the web.
Workspace permissions decide who can add them.

1. Go to [Plugins](https://chatgpt.com/plugins), select **+**, then **Add custom MCP server**.
2. Enter a name and the MCP server URL.
3. For the authentication, select **OAuth**.
   Do not enter client credentials, so that ChatGPT registers itself.
4. Accept the risk warning, then select **Create as a plugin**.
5. Install the plugin, then connect it.
6. On the consent page, make sure that the host that gets the code is `chatgpt.com` and that the principal is `chatgpt`.
   Then touch the security key and enter the PIN.

ChatGPT asks before each `retain`, because `retain` is a write tool.
`list_banks` and `recall` are read-only tools.

Source: [Connect a custom MCP server](https://developers.openai.com/api/docs/guides/custom-mcp-server).

## Use the connector

The connector has three tools:

| Tool | What it does |
| --- | --- |
| `list_banks` | Lists the banks that the connector principal can use |
| `recall` | Finds memories in a bank |
| `retain` | Saves a memory to a bank. The router scans it before it stores it |

Name the bank in your request, for example: "Recall from the `cloud` bank what I decided about the release process."

## Disconnect

To end a connection, revoke it in the console.
For the steps, see [Manage connections](../security/public-edge.md#manage-connections).
Then remove the connector in claude.ai or the plugin in ChatGPT.
