# SDK compatibility with redaction active, 2026-11-24T11:37:00Z, commit 192d5cc, openai-python 3.58.0

| event mode | case | result |
|---|---|---|
| empty-delta | chat non-stream redacted | PASS |
| empty-delta | chat stream redacted (token) | PASS |
| empty-delta | chat stream redacted (per-char) | PASS |
| empty-delta | chat stream redacted (adversarial) | PASS |
| empty-delta | chat stream helper (ChatCompletionStreamState) | PASS |
| empty-delta | responses stream redacted (token) | PASS |
| empty-delta | responses stream redacted (per-char) | PASS |
| empty-delta | responses stream redacted (adversarial) | PASS |
| empty-delta | responses stream helper (get_final_response) | PASS |
| empty-delta | responses hosted MCP tool refused (403) | PASS |
| empty-delta | chat mid-stream block (content_filter / APIError, no leak) | PASS |
| empty-delta | responses mid-stream block (response.failed, no leak) | PASS |
| empty-delta | raw SSE consumer (curl -N): [DONE], placeholder, no card digits | PASS |
| empty-delta | go-openai v1.44.0: stream + redacted stream | PASS |
| elide | chat non-stream redacted | PASS |
| elide | chat stream redacted (token) | PASS |
| elide | chat stream redacted (per-char) | PASS |
| elide | chat stream redacted (adversarial) | PASS |
| elide | chat stream helper (ChatCompletionStreamState) | PASS |
| elide | responses stream redacted (token) | PASS |
| elide | responses stream redacted (per-char) | PASS |
| elide | responses stream redacted (adversarial) | PASS |
| elide | responses stream helper (get_final_response) | PASS |
| elide | responses hosted MCP tool refused (403) | PASS |
| elide | chat mid-stream block (content_filter / APIError, no leak) | PASS |
| elide | responses mid-stream block (response.failed, no leak) | PASS |
| elide | raw SSE consumer (curl -N): [DONE], placeholder, no card digits | PASS |
| elide | go-openai v1.44.0: stream + redacted stream | PASS |
| coalesce | chat non-stream redacted | PASS |
| coalesce | chat stream redacted (token) | PASS |
| coalesce | chat stream redacted (per-char) | PASS |
| coalesce | chat stream redacted (adversarial) | PASS |
| coalesce | chat stream helper (ChatCompletionStreamState) | PASS |
| coalesce | responses stream redacted (token) | PASS |
| coalesce | responses stream redacted (per-char) | PASS |
| coalesce | responses stream redacted (adversarial) | PASS |
| coalesce | responses stream helper (get_final_response) | PASS |
| coalesce | responses hosted MCP tool refused (403) | PASS |
| coalesce | chat mid-stream block (content_filter / APIError, no leak) | PASS |
| coalesce | responses mid-stream block (response.failed, no leak) | PASS |
| coalesce | raw SSE consumer (curl -N): [DONE], placeholder, no card digits | PASS |
| coalesce | go-openai v1.44.0: stream + redacted stream | PASS |
