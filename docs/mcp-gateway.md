# MCP through the gateway: configuration and behaviour

The gateway fronts MCP servers over **Streamable HTTP** for both supported revisions (`2026-07-28`, `2025-11-25`). Agents call `POST /mcp/{server}` with their normal Tripwire API key; the gateway authenticates the agent, applies that agent's MCP scope, inspects the request, forwards it with **the gateway's own credential**, inspects the result (JSON or SSE) and returns it. Facts about the two revisions are in [mcp-notes.md](mcp-notes.md); the design decisions are AMD-025, 026, 031, 032, 036-038 in [adr/AMENDMENTS.md](adr/AMENDMENTS.md).

```yaml
mcp:
  allowed_origins: ["https://app.example"]     # Origin header values accepted; no Origin header is fine; any other is 403
  pin_file: /var/lib/tripwire/mcp-pins.json    # persists tool-definition pins across restarts (optional, recommended)
  pin_mode: block                              # block (default) | alert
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
| method is `POST`, or `GET` for a `2025-11-25` stream | 405 |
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

Results: `tools/list` is filtered to the scope and, with `pin_mode: block` (default), to unchanged pins, and marked `cacheScope: private`; every result string is inspected as `from_tool` (JSON, and each SSE event); a server's own `sampling/createMessage` and `elicitation/create` are inspected as `to_model` and `to_user`; unchanged events are forwarded byte for byte and rewritten ones keep their `id` and `retry` lines; a block ends the exchange with a JSON-RPC error carrying the request id; a stream that ends without the response is reported as an error unless the client can resume it.

**Application data** (tool arguments, structured results, elicitation answers) is inspected with each member name as context, including integers: `{"ssn": "123456789"}` and `{"card": 4111111111111111}` are both caught. A secret used as a member name blocks the message. Images and other recognised binary payloads are passed through untouched. A redacted number becomes a placeholder string, or `0` in the result of a tool that declares an `outputSchema` (AMD-036, 037).

## The `2025-11-25` stream: `GET /mcp/{server}`

| Condition | Answer |
|---|---|
| `2026-07-28` | 405 (the revision has no GET stream) |
| `Accept` without `text/event-stream` | 406 |
| no `Mcp-Session-Id` | 400 |
| a session not issued to this agent by this server, or expired | 404 (re-initialize) |
| the agent is at its concurrent-stream limit | 429 |
| the server offers no stream | 405 |

With `Last-Event-ID` the server's redelivery is relayed and inspected from scratch. Servers that do not use sessions get no GET stream through the gateway (AMD-025). Also not supported: `DELETE` (405), `subscriptions/listen`, `tasks/*`.

`pin_mode: alert` reports a changed tool definition (log with the changed members, `tw_mcp_pin_changes_total`) and leaves the tool usable.

## Try it with the official SDK

```
TW_PYTHON=/path/to/python-with-mcp scripts/compat-mcp.sh       # both revisions against twmock
TW_PYTHON=/path/to/python-with-mcp scripts/compat-mcp-ref.sh   # both revisions against the SDK's own server, with resumption
```
