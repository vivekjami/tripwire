# MCP through the gateway: configuration and behaviour

The gateway fronts MCP servers over **Streamable HTTP** for both supported revisions (`2026-07-28`, `2025-11-25`). Agents call `POST /mcp/{server}` with their normal Tripwire API key; the gateway authenticates the agent, applies that agent's MCP scope, inspects the request, forwards it with **the gateway's own credential**, inspects the result (JSON or SSE) and returns it. Facts about the two revisions are in [mcp-notes.md](mcp-notes.md); the design decisions are AMD-025, 026, 031, 032 in [adr/AMENDMENTS.md](adr/AMENDMENTS.md).

```yaml
mcp:
  allowed_origins: ["https://app.example"]     # Origin header values accepted; no Origin header is fine; any other is 403
  pin_file: /var/lib/tripwire/mcp-pins.json    # persists tool-definition pins across restarts (optional, recommended)
  session_ttl: 1h                              # idle lifetime of a tracked Mcp-Session-Id (2025-11-25)
  max_sessions: 100000
  servers:
    crm:                                       # name used in the path: /mcp/crm
      url: https://crm.internal.example/mcp
      tier: internal                           # internal | external | third_party: the policy's destination tier
      oauth:                                   # the gateway's own token (client credentials, RFC 8707 resource)
        token_url: https://idp.example/oauth/token
        client_id: tripwire
        client_secret_file: /run/secrets/crm-client-secret
        resource: https://crm.internal.example/mcp
      # or: credential_file: /run/secrets/crm-bearer   (a static bearer; not both)
agents:
  - id: support-bot
    tenant: acme
    mcp_tools: ["crm/get_*", "crm/search_docs", "crm/resource:crm://policies/*"]   # default deny: empty = nothing
```

## What happens to a request

| Step | Refusal (HTTP / JSON-RPC code) |
|---|---|
| method is POST | 405 |
| `Origin` allowed | 403 |
| revision from `MCP-Protocol-Version` (absent = `2025-11-25`) | 400 |
| `Accept` lists `application/json` and `text/event-stream`; `Content-Type: application/json`; no `Content-Encoding` | 406 / 415 |
| body is one JSON-RPC message: no batch, no duplicate keys, `id` string or integer | 400 `-32600` / `-32700` |
| method allowed in that revision | 404 `-32601` |
| `2026-07-28`: `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` (plain or `=?base64?…?=`) and `params._meta` version agree with the body | 400 `-32020` HeaderMismatch |
| `2026-07-28`: `Mcp-Param-*` agree with the tool's `x-mcp-header` schema (when the tool was listed through the gateway) | 400 `-32020` |
| `2025-11-25`: `Mcp-Session-Id` was issued to this agent by this server | 404 |
| scope: `mcp_tools` matches `server/tool` (or `server/prompt:name`, `server/resource:uri`); the tool's pin is intact | 403 `-32003` |
| request text inspected as `to_tool` (headers as `to_tool_header`); redacted before egress, or blocked | 403 `-32003` |

Results: `tools/list` is filtered to the scope and to unchanged pins and marked `cacheScope: private`; every result string is inspected as `from_tool` (JSON, and each SSE event); unchanged events are forwarded byte for byte; a block ends the exchange with a JSON-RPC error carrying the request id; a stream that ends without the response is reported as an error.

Not supported through the gateway (AMD-025): `GET`/`DELETE`, standalone server-to-client streams, resumption, `subscriptions/listen`, `tasks/*`.

## Try it with the official SDK

```
TW_PYTHON=/path/to/python-with-mcp scripts/compat-mcp.sh      # both revisions against twmock
```
