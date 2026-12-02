#!/usr/bin/env bash
# The pre-registered benchmark matrix (bench/PLAN.md), for the rig only. It runs the twload commands in
# randomized point order; every run writes bench/results/<run-id>/ with env.json and summary.json.
# It refuses to run without TW_RIG and a gateway URL, because a run elsewhere is shape-only and must not
# produce an entry in the claims ledger.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${TW_RIG:?this script is for the benchmark rig (bench/RUNBOOK.md)}"
: "${TW_TARGET:?set TW_TARGET to the gateway data-plane URL}"
: "${TW_KEY:?set TW_KEY to an agent API key}"
RUNS="${RUNS:-5}"
points=()
for rate in 5000 10000 15000 20000 25000 30000; do
  for events in 16 64 256; do
    points+=("$rate $events")
  done
done
mapfile -t shuffled < <(printf '%s\n' "${points[@]}" | shuf)
for p in "${shuffled[@]}"; do
  read -r rate events <<<"$p"
  for run in $(seq 1 "$RUNS"); do
    echo "== rate=$rate events=$events run=$run"
    go run ./cmd/twload run -target "$TW_TARGET" -key "$TW_KEY" -rate "$rate" -events "$events" -warmup 60s -duration 5m -out bench/results
  done
done
