# Metric names (frozen at the end of Phase 1; Phase 2 additions are appended)

Dashboards, alerts and the benchmark tooling depend on these. Renaming or relabelling one is an ADR-gated change
(IMPLEMENTATION_PLAN §3). Every labelled family is created with all of its label values at startup, so a series
never appears for the first time during an incident. Label values are bounded; **no label carries a payload, an
agent-supplied string, or a detected value** (`upstream` is a configured name; `agent`/`tenant` are deliberately
not metric labels: per-agent numbers live in the lineage ledger).

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| tw_http_requests_total | counter | class (1xx..5xx) | data-plane requests by status class |
| tw_http_request_seconds | histogram (native + classic) | | total request duration |
| tw_inflight_requests | gauge | | requests being served |
| tw_shed_total | counter | reason (global_inflight, agent_rate, stream_cap, framing) | requests refused by admission control |
| tw_auth_failures_total | counter | | rejected authentications (the reason is deliberately not exposed) |
| tw_panics_total | counter | | recovered handler panics (failed closed) |
| tw_tls_reload_total | counter | result (ok, error) | TLS certificate reload attempts |
| tw_registry_reload_total | counter | result (ok, error) | agent-registry reload attempts |
| tw_registry_agents | gauge | | agents in the current snapshot |
| tw_upstream_requests_total | counter | upstream, class | upstream calls (class: 1xx..5xx or error) |
| tw_upstream_seconds | histogram (native + classic) | upstream | upstream call duration (non-stream: whole response) |
| tw_streams_active | gauge | | streaming responses in progress |
| tw_streams_total | counter | result | finished streams by outcome |
| tw_stream_events_total | counter | | SSE events relayed |
| tw_stream_bytes_total | counter | | SSE bytes relayed to clients |
| tw_stream_event_added_seconds | histogram (native + classic) | | time the gateway held an event: fully received -> flushed |
| tw_stream_hold_seconds | histogram (native + classic) | | how long a candidate's text was held back before release, redaction or block; one observation per ended hold, none for prose |
| tw_stream_first_event_seconds | histogram (native + classic) | | request start -> first event flushed |
| tw_lineage_events_total | counter | | lineage events accepted into the ring |
| tw_lineage_dropped_total | counter | | events dropped because the ring was full |
| tw_lineage_committed_total | counter | | events acknowledged by the sink |
| tw_lineage_failed_total | counter | | events lost after sink retries |
| tw_lineage_queue_depth | gauge | | events waiting in the ring |
| tw_lineage_batch_rows | histogram | | rows per sink batch |
| tw_detections_total | counter | class, action (allow, redact, block) | detections and the action policy applied; `class` is a taxonomy name (bounded, ≤ 27) |
| tw_policy_would_have_total | counter | class | spans a monitor or shadow rule would have handled differently |
| tw_stage3_total | counter | result | stage-3 (classifier sidecar) consultations: consulted, cached, skipped_budget, unavailable, deadline, overloaded, error |
| tw_stage3_degraded_total | counter | class | uncertain spans settled by on_uncertain because stage 3 could not be consulted |
| tw_vault_fallback_total | counter | | tokenize decisions that fell back to redaction because the vault was down or full |
| tw_token_unknown_total | counter | | tokens presented that the vault does not know or that belong to another session (enumeration or injection signal) |
| tw_tokens_issued_total | counter | | tokens issued |
| tw_tokens_revealed_total | counter | | tokens replaced by their real value at tool egress |
| tw_detokenize_total | counter | result | tokens found in tool-call arguments: revealed or denied (tool not cleared for the class) |
| tw_approval_events_total | counter | event | approval requests and decisions: requested, approved, denied, consumed, rejected, webhook_error |
| tw_detector_panics_total | counter | | detector panics recovered per stream or request; each failed closed (5xx tw_inspection_failed on a request, content_filter on a stream) |
| tw_injection_findings_total | counter | layer | injection findings recorded by the layer that produced the evidence: L0, L1, L3, pin_diff |
| tw_injection_flags_total | counter | | sessions flagged as having seen an injection |
| tw_audit_degraded_total | counter | | audit-critical events that could not be made durable before the action was enforced (enforcement over auditability) |
| tw_stream_leaks_total | counter | class | best-effort (T3) values that had already been emitted in part when they were recognised |
| tw_inspection_blocks_total | counter | stage (request, response, stream), reason (policy, tool_not_allowed, too_many_matches, bad_event) | requests or streams stopped by inspection |
| tw_inspect_cache_total | counter | result (hit, miss) | message-detection cache lookups (per string) |
| tw_policy_reload_total | counter | result (ok, error) | policy load attempts (a failed one keeps the last good policy) |
| tw_mcp_requests_total | counter | revision (2026-07-28, 2025-11-25), outcome (ok, refused, blocked, upstream_error) | MCP requests by protocol revision and outcome |
| tw_mcp_refusals_total | counter | reason (method_not_allowed, origin, accept, content_type, encoding, protocol, revision, header_mismatch, method, scope, pin_changed, policy, unknown_server, bad_upstream_response, upstream_auth, session, stream_cap) | MCP requests refused before or instead of forwarding |
| tw_mcp_pin_changes_total | counter | | tool definitions that differ from their pin (possible rug pull) |
| tw_mcp_tools_filtered_total | counter | | tools removed from tools/list results (out of scope or pin changed) |

Process and Go runtime metrics come from the standard Prometheus collectors and are not part of this contract.
