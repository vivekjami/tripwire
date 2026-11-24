# ADR amendments

Deviations from, or additions to, ARCHITECTURE.md, recorded **when they are made**
(IMPLEMENTATION_PLAN §2.3). Newest last. Format: what changed, why, evidence, revisit trigger.

## Phase 0

### AMD-001: mock control travels in the request body, not headers
`twmock` is steered by `metadata.tw_mock` (a JSON string in a standard OpenAI field) and `arguments.tw_mock` for MCP, instead of `X-TW-*` headers.
**Why:** the gateway will forward only an allow-list of outbound headers (T18); a header-based control channel would be silently stripped and the mock would fall back to defaults while the test appeared to pass. A body field survives any correct gateway and keeps requests schema-valid.
**Cost:** the gateway's "unknown/metadata strings" scan sees the control string; harmless (it is benign JSON) and in fact exercises the generic-string profile.
**Revisit when:** a gateway rule needs to strip `metadata` entirely.

### AMD-002: synthetic benign corpus for the mock until Phase 3
The plan asks for public-domain prose with source/licence recorded. Phase 0 generates text from an authored word list (`internal/mock/text.go`), deliberately free of digits, `@` and credential-shaped tokens so any detection on it is by construction a false positive (asserted by `TestBenignTextHasNoDigitsOrAt`).
**Why:** no network access to fetch and license-check a corpus in this session; the harness needs benign text now, not realistic text.
**Revisit when:** Phase 3 false-positives-per-1,000 measurement, which needs real prose (Project Gutenberg or similar), recorded in `eval/LICENSES.md`.

### AMD-003: toolchain pinned to Go 1.26.11, not 1.26.0
`go.mod` pins `go 1.26.11` (`toolchain go1.26.11`).
**Why:** `govulncheck` against Go 1.26.0 reported 29 reachable standard-library vulnerabilities (e.g. `crypto/x509`, fixed in 1.26.1+). Evidence: run on 2026-11-22; after the bump, "No vulnerabilities found".
**Revisit when:** each new 1.26 patch release (CI runs `govulncheck` on every PR).

### AMD-004: cleartext HTTP/2 via `http.Protocols`, not `x/net/http2/h2c`
`staticcheck` (SA1019) flags `x/net/http2.Transport`, `http2.Server` and `h2c` as deprecated in favour of `http.Transport/Server.Protocols` (Go 1.24+). All h2c code (twload client, twnull up/downstream, twmock) uses the standard library; `TestH2CClient` and `TestH2CDownstream` assert the server really negotiates HTTP/2.
**Revisit when:** a feature the stdlib lacks is needed (e.g. custom `SETTINGS` beyond `HTTP2Config`).

### AMD-005: the pass-through proxy buffers the (bounded) request body
`twnull` reads the request body (≤ 8 MiB) and sends it from memory instead of handing the inbound `r.Body` to the outbound transport.
**Why:** a real bug found by the harness's own error accounting: with the body coupled, ~0.5 % of long concurrent streams were truncated (`use of closed network connection` on the upstream read; the request context was *not* cancelled). Regression: `TestConcurrentPostStreamsAreNotTruncated`. It also matches the gateway design (ADR-05: the request is decided before it is forwarded), so the floor stays comparable.
**Revisit when:** a very-large-prompt workload makes request buffering the dominant cost (ADR-05's own trigger).

### AMD-006: the load dispatcher spins before each arrival, with a measured margin
Go timer wake-ups overshoot by ≈ 0.2-1.2 ms on this WSL2 host (`twload timer`; table in `docs/phases/P0.md`). `twload` therefore sleeps for the bulk of a gap and busy-waits the last `--spin-margin` (default 1.5 ms). The rig sets the margin from `twload timer` on bare VMs.
**Cost:** one core near 100 % at high rates; it is counted in the reported generator CPU (invalidation threshold 60 %).
**Revisit when:** rig measurements show tens-of-µs overshoot (then lower the margin and reclaim the core).

### AMD-007: a run is invalid if arrivals were never sent
In addition to the plan's two invalidation rules (generator CPU > 60 %, dispatch-lag p99 > 200 µs), a run is invalid if any scheduled arrival in the window was **never dispatched** (`undispatched > 0`). Without this a generator pinned at `--max-inflight` would quietly report a lower offered load as if it were the target. `TestInvalidRunIsFlagged` covers it.

### AMD-008: mock emission uses runtime timers, not a custom timer wheel
The plan prefers a timer wheel for mock emission to bound jitter. The mock uses `time.Sleep` to an *absolute* schedule (no cumulative drift) and records `actual − scheduled` per event (`mock_stats.emit_jitter`). Measured at ≈ 200 concurrent streams on WSL2: p99 ≈ 1.8 ms (`TestSelfCheckMockEmissionJitter`). Per-event *latency* measurement is unaffected because the true emit time is stamped, not the scheduled one; jitter only perturbs inter-event spacing.
**Revisit when:** rig jitter at 26 K streams exceeds ≈ 1 ms p99 or makes inter-event spacing unrealistic; then build the wheel.

### AMD-009: result files carry no hostname and scrub home paths
`env.json` omits the hostname; paths in `env.json`/`config.json` have the home directory replaced by `~` (`envinfo.ScrubHome`). Result directories are committed and may be public. Tested by `TestNoHostnameOrHomePathsInEnv`.

### AMD-010: rig tooling is provider-agnostic
`deploy/rig/rig.sh` supports bring-your-own hosts and a provider hook; **no Terraform/cloud scripts are shipped** because the provider is a user decision not yet made (see `docs/phases/P0.md` open items). Consequence: the plan's "`make rig-down` verified (no orphaned resources)" criterion cannot be met until a provider hook exists.

### AMD-011: stream sampling uses an avalanche-finalized hash
`groundtruth.Sampled` (shared by twmock and twload to decide which streams get emit-timestamp logging and checks) hashed ids with FNV-1a and took the high bits. For structured ids (`<run-id>-<n>`) that is poorly distributed: a requested 10 % sample came out between ≈ 5 % and 35 % depending on the run prefix, found when the joined-event counts of the first committed local runs did not scale with `-emit-sample`. Fixed with a murmur3 finalizer; `TestSampledUniformForStructuredIDs` fails on the old hash (12-13 % for a requested 10 %, 6.5 % for 5 %) and passes on the new.
**Consequence:** the first batch of `p0-local-*` results (never published) was regenerated; any result produced before commit "groundtruth: fix biased stream sampling" has a non-uniform sampled subset and must not be used for per-event percentiles.

### AMD-012: a `local` rig provider and TLS support in the load generator
`deploy/rig/providers/local.sh` is a self-contained **synthetic** single-host rig (core-pinned roles, loopback, throw-away CA). It exists so the rig lifecycle, the session procedure (`scripts/rig-local-session.sh`) and teardown verification (`down` fails if any process, listener or state dir remains) are exercised without a cloud provider. `twload` gained `-tls-ca` (certificate verification stays on) and `-h2` (HTTP/2 via ALPN) so the TLS on/off and h1/h2 comparisons can be run; `TestTLSClientProtocols` checks the negotiated protocol and that an untrusted certificate fails. New tools: `twagg` (merged histograms, per-run p99 mean ± 95 % t-CI), `twcanary` (noise canary), `twtrace` (synthetic BurstGPT-shaped trace).
**Limit:** results from this provider are shape-only and flagged `valid=false` on virtualised hosts; it is not a substitute for the real rig.

### AMD-013: benchmark transport and TLS choices (PROVISIONAL, from the synthetic rig)
Measured at 500 req/s × 64 events, 3 runs per variant (`bench/sessions/p0-synth-20261122/analysis.md`), per-event delay through the null proxy, p99 (across-run mean ± 95 % CI):
h1/h1 12.3 ± 4.3 ms · upstream h2c 7.0 ± 1.2 ms · TLS+h1 11.6 ± 0.6 ms · TLS+h2 12.5 ± 5.2 ms · **h2c both sides 56 ± 206 ms (merged p99 106 ms)**.
Decision (provisional): (1) **downstream HTTP/1.1 keep-alive with many connections** for published runs: the single multiplexed h2 connection produced a severe, erratic tail (head-of-line effects in a single connection at this load); (2) **upstream HTTP/1.1 across several mock ports** is the default, **upstream h2c is an ablation** (it looked better, but the CIs only just separate on a noisy host); (3) **TLS off for headline numbers, with one TLS-on point disclosed per session**: TLS+h1 was indistinguishable from cleartext within noise at this load.
**Revisit when:** the first real-rig session (bare VMs, many cores). Any of these may flip; this is recorded now because the plan needs a default, not because the data are sufficient.

### AMD-014: R1 decision (PROVISIONAL): plan for a larger gateway VM
Capacity fit on the 8 unsaturated null-proxy runs (3 rates × 2 event counts, `R² = 0.996`): `c_r ≈ 436 µs`, `c_e ≈ 15.5 µs` CPU per event: ~4× the plan's `c_e ≈ 4 µs` [hypothesis]. Extrapolated to 20 K req/s × 64 events (1.28 M events/s) that is **≈ 28 busy cores for the pass-through floor alone**. The null proxy's useful ceiling on the pinned gateway cores was ≈ 1.2 cores (knee between 250 and 500 req/s at 64 events): above it latency explodes (p50 event delay 9 ms at 1000 req/s) and CPU stops scaling.
Decision (option (b) of R1): **budget for a gateway VM of ≥ 32 vCPU (bare-metal-class cores, not shared)**, keep upstream-h2c and a coalescing window as levers, and **publish the knee if 20 K is unreachable**. Treat the per-event constant as an upper bound: this host is virtualised with expensive syscalls and a ~1 ms timer overshoot. **First task of any real rig session: re-fit and confirm or reverse this decision before Phase 5 sizing.**

## Phase 1

### AMD-015: agent ids are `[a-z0-9-]`, API keys are `tw_<agent>_<43 chars>`, auth is Bearer-only at the edge for now
The key format puts the agent id before the first `_`, so agent ids may not contain `_` (enforced by config validation). Duplicate `Authorization` headers are rejected as ambiguous. The edge currently authenticates API keys only; JWT/JWKS and mTLS (ARCHITECTURE §8.1) are WP1.2 work still open. Rate limiting is GCRA (one atomic per agent) rather than a mutex-guarded bucket, which admits `burst + 1` back-to-back requests (tested).
**Revisit when:** JWT lands (the agent id will then come from a claim, but API keys keep this format).

### AMD-016: the admin plane has no mTLS or RBAC yet
`listen.admin` is a separate listener (loopback by default) serving `/metrics`, pprof and health, but without the mTLS/RBAC ARCHITECTURE §14.1 requires for the full admin plane (policy upload, approvals, reload). Only read-only endpoints exist, so loopback binding is the control for now. **Do not bind the admin listener to a non-loopback address until this is done.**

### AMD-017: the data plane refuses `Transfer-Encoding`; obs-fold and bare-LF are left to the stdlib parser
ARCHITECTURE §12.5 says to reject requests carrying both `Content-Length` and `Transfer-Encoding`. Go's HTTP/1 server resolves that combination itself (chunked wins) and **deletes `Content-Length` before handlers run**, so a handler cannot observe the pair. The harness showed such a request reaching the upstream. The data plane therefore rejects *any* request with `Transfer-Encoding` (400, `Connection: close`); API clients send `Content-Length` for JSON bodies. `TestSmugglingBothCLAndTERejectedBeforeAnyForwarding` covers it.
Obsolete line folding and bare-LF line endings are accepted by Go's parser, deterministically. Detecting them would need a custom HTTP/1 scanner, which §12.5 forbids ("no custom HTTP/1 parsing"). The tests assert the property that matters: a pipelined second request is parsed independently, is unauthenticated, and never reaches the upstream or succeeds.
**Residual risk:** a different, laxer HTTP front-end in front of the gateway could disagree with Go about those two cases. **Deployment rule:** put only TLS-terminating or L4 load balancers in front of the edge.
**Revisit when:** a deployment needs chunked request bodies (then add a bounded dechunker behind explicit config), or Go's parser changes.

### AMD-018: strict JSON also rejects numbers that overflow float64
Found by the differential fuzz target in the first minute (`1e1000`): valid JSON grammar, but Go's decoder errors while other parsers produce infinity or a bignum. The scanner rejects it (`number out of range`). Lone surrogate escapes are also rejected in the non-stream scanner; the streaming scanner (WP1.5) must instead *resume* split pairs across events.

### AMD-019: JWT identity only; the algorithm allow-list is configuration; verification results are cached at most 5 minutes
A token proves *who* the caller is; scopes come from the registry (an agent id that is not in the registry is rejected). The allowed algorithms (EdDSA, ES256, RS256) come from config, not from the token, and the key's type must equal the algorithm, so `none`, every HMAC algorithm and key-type confusion are unrepresentable. RSA keys under 2048 bits are ignored. A verified token is cached by SHA-256 until `exp`, **capped at 5 minutes**, so a key removed from the JWKS stops working within 5 minutes even for long-lived tokens (tested). JWKS refresh is rate-limited (`min_refresh`) and serves stale keys for up to `stale_max` when the IdP is down, then fails closed. Pre-signature failures run a dummy Ed25519 verification so timing does not show how far a token got (measured medians within 1.6× across six failure classes; `TestJWTFailureTimingIsUniform`).
**Revisit when:** a deployment needs revocation faster than 5 minutes (add a deny-list keyed by `jti`).

### AMD-020: lineage is best-effort in Phase 1: ring-full drops are counted; no WAL spill yet
`Emit` never blocks the request path; a full ring drops and counts (`tw_lineage_dropped_total`); a batch the sink rejects after retries is counted as failed (`tw_lineage_failed_total`). The audit-critical group-commit WAL and spill-to-disk of ARCHITECTURE §10.7 are Phase 4 work (they matter once `block`/`approval` decisions exist). `TestStuckLineageSinkNeverBlocksRequests` proves a wedged sink cannot slow requests.

### AMD-021: `holdback_p99_us` holds the per-request MAXIMUM hold in Phase 1
The ledger column is named for a per-request p99 of event hold times; computing it needs a per-request histogram, which is a Phase 2 concern (holds only become interesting once detectors hold text back). Until then the column carries the maximum observed gateway hold for that request, an upper bound on the p99. The column name and type are unchanged, so no migration is needed later.

### AMD-022: the streaming scanner misses the 500 MB/s hypothesis on this host
`BenchmarkJSONScanDelta` (a 170-byte chat chunk, strict validation, duplicate-key tracking, delta location) runs at ≈ 300 MB/s with 0 allocations/op on the WSL2 development host (ARCHITECTURE §12.6 hypothesis: ≥ 500 MB/s). Profiling after the first optimisations (232 → 308 MB/s) shows the cost is spread over per-token work (key bookkeeping, string scanning) rather than one hot spot, and 0.5 µs per event is ≈ 0.5 % of the 10 ms budget. Not optimised further in Phase 1; to be re-measured on a real rig before it is called a miss or a pass.
**Revisit when:** Phase 2 per-event profiling shows scan time dominating the inspection budget.

### AMD-023: metric names are frozen (docs/metrics.md) and enforced by a test
`TestMetricNamesAreTheFrozenContract` fails if an exported `tw_*` family is missing, has a different type, is not documented, is documented but not exported, or if any metric carries an `agent`, `tenant`, `path`, `model`, `key` or `token` label. Per-agent numbers belong in the lineage ledger, not in metric labels (cardinality, ARCHITECTURE §8.4).

### AMD-024: the streaming loop coalesces already-received events; write deadlines are re-armed lazily; counters are batched
Profiling the gateway against the null proxy at the same load attributed the extra CPU to syscalls: the null proxy writes once per upstream *read*, the gateway wrote once per *event*. The loop now writes every event already buffered and flushes once when `Decoder.HasEvent()` says no complete event remains (so no event ever waits for data that has not arrived; `FuzzHasEvent` proves `HasEvent` agrees with `Next`). The per-event timing histogram observes each event's true hold (fully received → flushed). The write deadline is re-armed only when less than half remains (a stalled write is cut off between `write_deadline/2` and `write_deadline`), and event/byte counters are added every 64 events.
**Effect (shape-only):** CPU vs the null proxy ×1.18 → ×1.10-1.13. **Cost:** at most 64 events share one flush; the deadline semantics above.
**Revisit when:** a deployment needs a hard per-write deadline (then arm per write).

### AMD-025: MCP on the gateway is POST-only; the supported method set is explicit per revision
`/mcp/{server}` accepts `POST` only. `GET` and `DELETE` answer 405 (`Allow: POST`), which both revisions permit ("the server MUST either return an SSE stream or 405"), so a client simply uses POST-only operation. Consequences, all stated rather than hidden: **no standalone server-to-client stream and no `Last-Event-ID` resumption through the gateway** (so "hold-state discard on reconnect", F-24, holds vacuously: there is no reconnect to discard for); a broken POST stream loses the response and the client re-issues the request, which is what 2026-07-28 prescribes anyway. Methods the gateway forwards are an allow-list per revision (`mcp.MethodAllowed`): `2026-07-28` = `server/discover`, `tools/list|call`, `resources/list|templates/list|read`, `prompts/list|get`, `completion/complete`, `notifications/*`; `2025-11-25` = `initialize`, `ping`, `logging/setLevel` plus the same set. Everything else (including `subscriptions/listen`, `tasks/*`, `resources/subscribe`, and the methods the new revision removed) is 404 `-32601`: an unscoped capability is worse than a missing one. An absent `MCP-Protocol-Version` is treated as `2025-11-25` (the 2026-07-28 text allows servers that support older clients to assume an older version, and recommends policy-enforcing intermediaries reject; we accept the downgrade because the gateway acts on the body and sends the version it parsed upstream, so nothing is smuggled).
**Revisit when:** a deployment needs server-initiated messages through the gateway (then add a GET relay that inspects every event with the stream scanner and discards held text on reconnect).

### AMD-026: MCP scope is default-deny and names are `server/tool`, `server/prompt:name`, `server/resource:uri`
An agent's `mcp_tools` globs are matched against those names; an agent with none reaches nothing (unlike `tools`, whose empty list means "no restriction", because MCP tools are capabilities the model has not been shown a schema for). `tools/list` results are filtered to the scope and to tools whose definition still matches its pin. `resources/list` and `prompts/list` are **not** filtered (only `read`/`get` are scoped). Pins are per server and trust-on-first-use; `mcp.pin_file` persists them across restarts (without it a restart re-trusts whatever the server then advertises: a limitation, documented in the config comment). A changed definition withholds the tool from `tools/list` and refuses `tools/call` until the definition returns to its pinned form or an operator edits the pin file; there is no admin API yet.
**Header values:** `Mcp-Param-*` headers are verified against the pinned `x-mcp-header` schema when the tool has been listed through the gateway; when it has not, they pass through unverified (the server verifies; the gateway acts on the body) but are still **inspected** as `to_tool_header` text, and a redaction of the body argument regenerates the mirrored header so the two cannot disagree.

### AMD-027: a surrogate pair split across two stream events is delivered whole in the second event
Found by the strict eval (`internal/eval`) at 100 K streams: with `\ud83d` in one delta and `\ude00` in the next, forwarding the first event verbatim and rewriting the second (because a card number follows) left the client with a lone high surrogate. The inspector now rewrites *both* events of such a pair: the first carries the text before the pair, the second the whole character. The price is that an otherwise untouched stream with a split pair is no longer byte-for-byte what the upstream sent (the client-visible text is identical or strictly better); `TestStreamForwardsEventsVerbatim` states this exception. Every other event is still forwarded as the exact bytes received.

### AMD-028: numeric windows are closed over overlaps (a detection spec change)
Found by the same eval: two adjacent valid numbers (`4000 0015 8510 5000 0023 7702`, two Aadhaar numbers) whose first 16 digits also form a Luhn-valid PAN produced one PAN detection and left the tail of the second number in clear; likewise a short high-confidence window (a CVV after a keyword) hid the rest of an Aadhaar number starting at the same group. The scan function now takes the **union** of every valid window reachable from any group inside the chosen window (doc.go "Overlap closure"), reporting one span with the better class. Chunk invariance is kept: finality now also requires every group inside the window to be final (the exhaustive 2-way/3-way splits, the 10⁵ random splits and the differential fuzz against the independent reference all run on the new spec; two goldens and two targeted tests cover the cases). **Cost:** adversarial digit-dense text 16.4 → 12.3 MB/s on this host (prose unaffected); a merged span may be labelled with the class of the better-ranked window it joins.

### AMD-029: Responses streams: full-text events are re-inspected; synthesized events reuse a sequence number
`response.output_text.done`, `content_part.done`, `output_item.done` and `response.completed` carry the whole text again; each is inspected as a document (the eval compares every such copy to the ground truth). A flushed held tail is emitted as a synthesized delta cloned from the last real delta of that item, so it **reuses that event's `sequence_number`** (renumbering later events would break the "unchanged events are forwarded verbatim" rule). Clients that require strictly increasing numbers would notice; none of the SDK helpers tested do. `elide` and `coalesce` behave identically for Responses (an event that carried only held text is dropped; the held text rides on the next delta or a flush before the `.done`). The default for a Responses request that lists a hosted `mcp` tool is **block** (`inspect.hosted_mcp: block`), because the provider would then call that server directly and neither the call nor its results would cross the gateway; `allow` restores pass-through.

### AMD-030: the ledger's `holdback_p99_us` is now the longest time any text was held (supersedes AMD-021)
The inspectors time every hold (first held byte to release/redaction/block). The per-request maximum is written to `holdback_p99_us` (an upper bound on the p99; the column keeps its name and type) and each hold is observed in `tw_stream_hold_seconds`. Prose is never held, so it contributes no observations and a hold of 0.

### AMD-031: MCP upstream credentials: OAuth client-credentials with an RFC 8707 resource indicator; no passthrough
`mcp.servers.<n>.oauth` makes the gateway obtain its own access token (client authentication by HTTP Basic, `resource=` bound to the server, token cached until 30 s before expiry, concurrent refreshes coalesced). The agent's `Authorization` header is never forwarded (the upstream header set is built from an allow-list). A token failure is classified "not sent" and never echoes the token endpoint's body. **Not implemented:** `private_key_jwt`/mTLS client authentication, dynamic client registration and the interactive authorization-code flow (a gateway has no user to redirect).

### AMD-032: MCP results are marked `cacheScope: private`
2026-07-28 list/read/discover results may be marked `"cacheScope":"public"` for shared caches. The gateway's results are per agent (filtered by scope, redacted by that agent's policy), so a `public` mark is rewritten to `private` (`ttlMs` is kept).

### AMD-033: the max-hold timer never releases a live strict candidate (supersedes "resolve as-is")
The plan and ARCHITECTURE §5.4 say a candidate older than `max_hold` is "resolved as-is". Under `-race` load the 100 K evaluation showed a Slack token redacted for its first 16 characters and its tail delivered in clear, and a stall-injection evaluation (`TestEvalStallsNeverLeakAnything`: 60 ms upstream stalls, 15 ms max-hold) measured the old behaviour at **176 of 1 562 secrets leaked (11 %)** (a fixed-length key such as an AWS access key cut anywhere was released whole; a card number paused mid-run was released in two pieces). An upstream that pauses mid-value, or merely a CPU-starved gateway, could thereby defeat redaction. `Stream.ForceResolve` now (1) redacts a prefix secret or JWT whose literal is complete and swallows its tail as it arrives, and (2) **keeps held** a partly matched literal, a live run of digits, a live IBAN and a private-key header (a few dozen bytes at most). The timer therefore only bounds holds that can be resolved safely; **a stalled number is delayed until it ends or the stream ends** (the client was waiting for the stalled upstream anyway). Evidence: the output with a timer firing at any cut equals the whole-text oracle for every golden at every cut (9 579 pairs; 57 lookalikes such as `ghp_short` are over-redacted, never under-redacted), and the stall evaluation now reports 0 leaked / 0 altered over 1 562 values on both protocols. Reverting the change makes it report 176 leaks (negative control).
**Revisit when:** a deployment needs a hard upper bound on the delay of digit runs; then add an opt-in that redacts a long live run (≥ 9 digits) as a generic number instead of holding it.
