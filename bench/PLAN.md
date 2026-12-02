# Benchmark pre-registration

Committed **before** any final run (IMPLEMENTATION_PLAN section 12.1). A change after this commit is made only as a dated
amendment at the end, so that choosing metrics after seeing results is visible in the history.

**Status: pre-registered, not run.** The final runs need the benchmark rig (three machines: generator, gateway,
upstream/ClickHouse). Nothing in this file is a result.

## Hypotheses

| ID | Hypothesis | Success criterion |
|---|---|---|
| H1 | At workload W1 and 20 K req/s with streaming responses, the gateway adds at most 5 ms p99 on the stream path (per event, excluding hold-back), at most 3 ms p99 on the request path with inspection on (6 ms with stage 3 on the uncertain band, 10 ms with the sidecar throttled) | p99 of the merged histogram over at least 5 runs is below the bound, and the upper end of the 95 % bootstrap interval of the per-run p99s is below the bound |
| H2 | The knee is at or above 25 K req/s on the gateway VM; the system is sized at 70 to 80 % of the knee | the knee is located by the USL fit and a measured latency-versus-load curve |
| H3 | Hold-back on prose is zero; for a card number split one digit per event the hold is at most one inter-event gap (the Phase 2 hypothesis, which a local run already contradicted: p50 20 ms at a 5 ms gap) | reported as measured, whichever way it falls |
| H4 | The lineage pipeline sustains 1 M events/s for 10 minutes with 0 dropped and 0 lost, ring occupancy below 50 % | committed rows equal emitted minus dropped, with dropped = 0 |
| H5 | With ClickHouse killed under W1 load, request and stream p99 do not change outside their confidence intervals | A/B of the same point with and without the outage |
| H6 | Every strict-tier class has zero leaked values and zero altered benign bytes at 100 K streams per protocol with the full cascade enabled | `tweval stream` report |
| H7 | Per-class precision and recall on the frozen test split are published with confidence intervals; a class that misses its false-positive target is in monitor mode with a recorded reason | `tweval detect -split test`, run once |
| H8 | The reproducibility drill (a fresh VM trio and a clean clone) reproduces the headline numbers inside the published intervals | `make rig-up && make bench-final` |

## Workload

W1 as defined in README section 6.3, with the generator seeds recorded in `env.json`. Matrix: 5, 10, 15, 20, 25 and
30 K req/s (the knee); events per response in {16, 64, 256}; history length 1 to 64 turns; an MCP `tools/call` mix;
stage-3 nomination fraction 0 to 40 %; TLS on and off; HTTP/1.1 and HTTP/2 upstream.

## System under test

The commit of the tag `bench-final`, Go 1.26.x, `CGO_ENABLED=0 -trimpath`, the configuration whose hash is recorded in
each run's `summary.json`. Hardware, kernel, governor, THP, ulimits and cpusets are recorded by `twload` in `env.json`.

## Metrics

Added latency (request path, per event), hold-back (reported separately), throughput and the knee, CPU core-seconds
per request and per event, memory per stream, dropped and degraded rates, GC pause and scheduler latency, lineage
pipeline occupancy and ClickHouse insert latency, parts and merge backlog.

## Runs and analysis

At least 5 runs per point, 60 s warm-up discarded, 5 min measured, points in randomized order across the session.
HdrHistograms are merged across runs; percentiles are never averaged. Reported: p50, p99, p99.9, max, count, offered
and achieved rate. Run-to-run variability is the distribution of per-run p99 with a 95 % bootstrap interval. Open-loop
arrivals with intended-time stamping (coordinated omission corrected) in every chart. The external (generator) p99 and
the internal histogram p99 must agree within the join tolerance; a disagreement is a finding, not noise.

## Invalidation rules

A run is discarded if, and only if: the generator CPU exceeds 60 %, or the dispatch lag p99 exceeds 200 microseconds, or
arrivals were left undispatched, or the rig noise canary is more than 5 % off its stored baseline. `twload` computes and
records these in `summary.json`.

## Ablations

Message cache off; hold-back off (to show its cost); stage 3 off; lineage off; Green Tea GC versus
`GOEXPERIMENT=nogreentea`; `coalesce_window` 0 versus 1 ms; `strict_tail_hold` on versus off.

## What a local run may and may not claim

A run on a development host is `valid=false` and shape-only: it may show that a mechanism works and how its cost
scales; it may not appear in a headline number. The scripts refuse to write a claims-ledger entry from such a run.

## Amendments

None.
