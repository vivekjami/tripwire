# MCP against an independent server: official Python SDK 2.3.0 as client AND server, 2026-12-01T09:52:56Z, commit 4226da9

| revision | case | result |
|---|---|---|
| 2026-07-28 | tools/list filtered to scope | PASS |
| 2026-07-28 | tool result redacted (text and structured numbers) | PASS |
| 2026-07-28 | tool arguments redacted before the server (strings and numbers) | PASS |
| 2026-07-28 | out-of-scope tool refused | PASS |
| 2026-07-28 | resources/read redacted | PASS |
| 2026-07-28 | prompts/get redacted | PASS |
| 2026-07-28 | only the gateway's credential reached the server | PASS |
| 2025-11-25 | tools/list filtered to scope | PASS |
| 2025-11-25 | tool result redacted (text and structured numbers) | PASS |
| 2025-11-25 | tool arguments redacted before the server (strings and numbers) | PASS |
| 2025-11-25 | out-of-scope tool refused | PASS |
| 2025-11-25 | resources/read redacted | PASS |
| 2025-11-25 | prompts/get redacted | PASS |
| 2025-11-25 | resumption: connection closed mid-call, resumed with GET + Last-Event-ID | PASS |
| 2025-11-25 | server-to-client elicitation and the client's answer redacted | PASS |
| 2025-11-25 | only the gateway's credential reached the server | PASS |
| 2025-11-25 | the server received GET with Last-Event-ID through the gateway | PASS |
