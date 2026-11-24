# OpenAI wire-format notes (pre-work for Phase 1/2)

> **STATUS: PARTLY VERIFIED 2026-11-24.** Chat Completions chunk shape: verified against
> developers.openai.com (chat streaming-events page). Responses event type strings and delta field
> names: verified from the generated types of the official `openai` Python SDK (3.58.0) because the
> reference page (2 MB) could not be read in full; the SSE framing (`event:` lines, absence of `[DONE]`)
> is NOT confirmed from a primary source and the gateway handles both framings.

## Verified facts
- Chat chunk: `object:"chat.completion.chunk"`, fields `id, choices[], created, model, system_fingerprint?, service_tier?, obfuscation?, usage?`; `choices[]: {index, delta, finish_reason, logprobs}`; `delta: {role, content, refusal, audio, function_call (deprecated), tool_calls}`; `tool_calls[]: {index, id?, type?, function:{name?, arguments?}}`; `finish_reason` in {stop, length, tool_calls, content_filter, function_call}. A final chunk with an EMPTY `choices` array and a `usage` object appears with `stream_options.include_usage`; chat streams end with `data: [DONE]`.
- Responses text-bearing delta events (wire strings; every one has `delta`, `item_id`, `output_index`, `sequence_number`): `response.output_text.delta` (+`content_index`, `logprobs`), `response.refusal.delta` (+`content_index`), `response.function_call_arguments.delta`, `response.reasoning_summary_text.delta` (+`summary_index`), `response.reasoning_text.delta` (+`content_index`), `response.mcp_call_arguments.delta`, `response.custom_tool_call_input.delta`, `response.code_interpreter_call_code.delta`, `response.audio.transcript.delta`.
- Matching `.done` events carry the FULL text (`text` / `refusal` / `arguments`), `response.output_item.done` carries the whole item, and `response.completed|failed|incomplete` carry the whole `response` object (`output[]` items with `content[]` parts `{type:"output_text", text}` / `{type:"refusal", refusal}`). **These re-contain everything the deltas contained, so they must be inspected and redacted too.**
- Other event types: `response.created, in_progress, queued, output_item.added/done, content_part.added/done, output_text.annotation.added (annotation: file_citation|url_citation|container_file_citation|file_path), mcp_call.in_progress/completed/failed, mcp_list_tools.*, web_search_call.*, file_search_call.*, image_generation_call.*, reasoning_summary_part.*, error`. Unknown event types are scanned with the generic string profile.
- Hosted MCP: `tools[].type == "mcp"` with `server_label`, `server_url | connector_id | tunnel_id`, `require_approval`, `allowed_tools`, `authorization`, `headers`: the PROVIDER calls the MCP server, bypassing the gateway.

## Chat Completions (`POST /v1/chat/completions`)
- Stream: SSE, each event `data: {chunk}\n\n`, chunk object `chat.completion.chunk`; first chunk `delta:{role:"assistant",content:""}`; content chunks `delta:{content:<fragment>}`; final chunk `delta:{}` with `finish_reason`; terminated by `data: [DONE]`.
- Non-stream: one `chat.completion` with `choices[].message.content`.
- `metadata` values are strings (so the mock's control field `metadata.tw_mock` is a JSON-in-string).
- JSON string fragments may be raw UTF-8 or `\uXXXX`-escaped; **astral characters may arrive as a split surrogate pair across events**. `twmock --chunk adversarial` produces exactly that; `groundtruth.DecodeJSONString` keeps lone surrogates so the client can rejoin them.

## Responses API (`POST /v1/responses`), subset
Typed events with `event:` lines and `sequence_number`: `response.created`, `response.output_text.delta` (fields `item_id`, `output_index`, `content_index`, `delta`, and a random `obfuscation` padding field that **must be preserved untouched**), `response.output_text.done`, `response.completed` (carries the full final text, so it is re-inspected as the authoritative copy). There is **no `[DONE]` sentinel**; termination is `response.completed`/failure. WebSocket mode is a non-goal (rejected at the edge).

## Hosted MCP in Responses
`tools[].type == "mcp"` makes the *provider* call the MCP server directly: an egress bypass the gateway must detect (Phase 2, F-27). Not modelled in Phase 0.

## What `twmock` does NOT model yet
`logprobs`, `usage` chunks, tool-call deltas (`delta.tool_calls[].function.arguments` fragments: needed for ARCHITECTURE §5.5, Phase 2 WP2.5), refusal deltas, reasoning events. These are added when the gateway features that consume them land.
