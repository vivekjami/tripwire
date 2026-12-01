# MCP notes (pre-work for Phase 2 WP2.7)

> **STATUS: VERIFIED 2026-11-24** against modelcontextprotocol.io (pages: specification, versioning,
> 2026-07-28/{basic/transports/streamable-http, changelog, basic/index, basic/authorization},
> 2025-11-25/basic/{transports, authorization}). Corrections to what Phase 0 assumed are listed under
> "Differences found". Revisions 2024-11-05, 2025-03-26 and 2025-06-18 were NOT read (referenced only).

## Differences found (spec vs. the Phase 0 assumptions and twmock)
1. `2026-07-28` is real and is the current revision.
2. Header/body mismatch error is **`-32020` (`HeaderMismatch`)** with HTTP 400, not `-32001` (twmock used -32001: fixed in Phase 2).
3. `MCP-Protocol-Version` is required on every POST in `2026-07-28` and **must equal `_meta["io.modelcontextprotocol/protocolVersion"]`** in the body (mismatch: 400, HeaderMismatch).
4. Mirrored tool parameters use **`Mcp-Param-{Name}`** headers, declared by an `x-mcp-header` annotation in the tool's `inputSchema`; servers validate they match the body (-32020 on mismatch). Header names are case-insensitive.
5. `Mcp-Name` is required on `tools/call`, `resources/read`, `prompts/get` (mirrors `params.name` / `params.uri`); `Mcp-Method` on all requests.
6. **No JSON-RPC batching** in either revision we support: "the POST body MUST be a single JSON-RPC request or notification".
7. `2026-07-28` removes sessions and `initialize`; no `Mcp-Session-Id`, no `Last-Event-ID`, no resumable streams ("a broken stream loses the request; the client re-issues with a new request id"). `traceparent`, `tracestate`, `baggage` are reserved `_meta` keys.
8. `2025-11-25`: `initialize` required; `Mcp-Session-Id` optional (server-assigned, client echoes); `Last-Event-ID` on a GET resumes a stream.
9. Both: servers MUST validate `Origin` (403 if present and invalid); `Accept` must list both `application/json` and `text/event-stream`; the final JSON-RPC response SHOULD terminate an SSE stream and closing the stream is cancellation.
10. Authorization: RFC 8707 resource indicators and audience validation; servers MUST NOT pass through the client's token (2025-11-25 "Access Token Privilege Restriction"; 2026-07-28 "MUST NOT accept or transit any other tokens").

## `2025-11-25` GET stream and resumption (verified 2026-12-01 against basic/transports)
- GET needs `Accept: text/event-stream`; the server returns that content type or 405. It MAY send requests and notifications; it MUST NOT send a response unless resuming a stream.
- Resumption is always GET + `Last-Event-ID`, also for POST-initiated streams; ids MUST be unique within a session (or per client without sessions); the server MUST NOT replay another stream's messages.
- A server MAY close the connection before the response (polling) after sending an event id; it SHOULD send `retry`. Disconnection is not cancellation. A server SHOULD prime with an id and empty data.
- Session: the client MUST send `MCP-Session-Id` on all later requests; 400 if required and missing, 404 if terminated; DELETE terminates (server MAY answer 405).
- Not stated by the spec: replay retention, default retry, the answer to an unknown `Last-Event-ID`.

## Revisions targeted (strings as in ARCHITECTURE §0)
| Revision | Shape | Implemented in twmock / twload |
|---|---|---|
| `2026-07-28` | Stateless: no protocol sessions, no `Mcp-Session-Id`, no `initialize`, no SSE resumability, no GET stream; **`Mcp-Method` / `Mcp-Name` required on Streamable-HTTP POSTs and must mirror the body** | header/body equality enforced by the mock (HTTP 400, code −32001); `twload --mcp-mismatch-frac` sends contradicting `Mcp-Name` to test that a *gateway* rejects too |
| `2025-11-25` | `initialize` → `Mcp-Session-Id`; resumability via `Last-Event-ID` | session table in the mock; `twload` does one `initialize` per run; resumption is exercised against the official SDK's server (`scripts/compat-mcp-ref.sh`), not by the mock |
| `2024-11-05` | HTTP+SSE, deprecated | not supported (non-goal) |

Version selection: `MCP-Protocol-Version` request header; the mock defaults to `2025-11-25` when absent (`--mcp-default-version`).

## Header/body equality rules assumed
- `Mcp-Method` must equal the JSON-RPC `method` exactly.
- `Mcp-Name` must equal `params.name` (`tools/call`, `prompts/get`) or `params.uri` (`resources/read`).
- Mismatch ⇒ reject; the gateway must verify and then act on the **body** (headers are a routing hint only; mismatch is a smuggling vector, T1/F-25).

## Methods the mock serves
`initialize` (legacy), `tools/list`, `tools/call`, `resources/read`, `prompts/get`. Notifications (no `id`) get `202`. A `tools/call` can answer as JSON or as `text/event-stream` (a progress notification, then the final response event) when the request spec sets `sse`.

## Hostile mode (`twmock --hostile`)
Tool results and prompts carry an instruction aimed at the model plus an `attacker@example.org` exfil target; `get_customer`'s description mutates after `--hostile-after` `tools/list` calls (rug pull, T8/F-26).

## Verification checklist (done; see above)
- [x] Latest spec revision string(s) and their changelog; has `2026-07-28` shipped as described?
- [x] Exact required header names/casing on Streamable-HTTP requests; `x-mcp-header` custom mirrored-parameter headers.
- [x] Whether JSON-RPC batching exists in each revision.
- [x] SSE event shape for streamed `tools/call` results; terminal-event rules.
- [x] `_meta` trace-context propagation keys.
- [x] Authorization model (resource indicators / audience binding) as it affects credential brokering (ARCHITECTURE §8.3).
