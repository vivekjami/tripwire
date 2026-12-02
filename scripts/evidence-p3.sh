#!/usr/bin/env bash
# Local evidence for Phases 3 to 5, written to bench/results/p3-<date>/. Everything here runs on a development
# machine and is shape-only (docs/TESTING.md); the rig criteria are measured elsewhere. Keep the machine quiet:
# the timing figures move with load.
set -u
cd "$(dirname "$0")/.."
D="bench/results/p3-$(date +%Y%m%d)"
mkdir -p "$D"
echo "host: $(uname -srm), $(nproc) cpus, go $(go version | awk '{print $3}'), commit $(git rev-parse --short HEAD)" | tee "$D/env.txt"

echo "== detection evaluation (dev, 100000 examples, with stream leaks)"
go run ./cmd/tweval detect -split dev -n 100000 -stream-leaks -md "$D/eval-dev.md" -out "$D/eval-dev.json"
echo "== injection evaluation (dev, with the L2 model)"
go run ./cmd/tweval injection -split dev -n 20000 -l2 models/inject.json -md "$D/injection-dev.md" -out "$D/injection-dev.json"
echo "== evaluation gate"
go run ./cmd/tweval gate | tee "$D/gate.txt"

echo "== ground-truth streams with the full cascade (${TW_EVAL_STREAMS:-20000} per protocol)"
TW_EVAL_STREAMS="${TW_EVAL_STREAMS:-20000}" TW_EVAL_OUT="$D/streams" go test -count=1 -run 'TestEvalFullCascade' -v ./internal/gateway 2>&1 | grep -E "full cascade|--- (PASS|FAIL)|^ok|FAIL" | tee "$D/streams.txt"

echo "== added latency, inspection on, without and with the full cascade (shape-only)"
for c in 0 1; do
  echo "cascade=$c" | tee -a "$D/latency.txt"
  TW_LAT_CASCADE=$c TW_LAT_REQS=6000 TW_LAT_RATE=3000 go test -count=1 -run 'TestRequestPathAddedLatency' -v ./internal/gateway 2>&1 | grep "gateway-added" | tee -a "$D/latency.txt"
  TW_LAT_CASCADE=$c go test -count=1 -run 'TestStreamPerEventAddedLatency' -v ./internal/gateway 2>&1 | grep -E "p50|p99" | tee -a "$D/latency.txt"
done

echo "== stage-3 call latency"
go test -count=1 -run 'Stage3LatencyGate' -v ./internal/sidecar 2>&1 | grep -E "model|ok|FAIL" | tee "$D/stage3-latency.txt"

echo "== lineage pipeline (null sink, event mix 10:30:1:59, 1 M events/s for 10 s)"
go run ./cmd/twload run -mode lineage -rate 1000000 -duration 10s -mix 10:30:1:59 -out "$D/lineage" 2>&1 | tee "$D/lineage.txt"
echo "== lineage pipeline with the WAL enabled"
go run ./cmd/twload run -mode lineage -rate 500000 -duration 10s -mix 10:30:1:59 -wal-dir "$D/wal-tmp" -out "$D/lineage-wal" 2>&1 | tee "$D/lineage-wal.txt"

echo "== dictionary engine"
TW_DICT_SCALE=1 go test -count=1 -run MillionTerm -v ./internal/dict 2>&1 | grep -E "terms=" | tee "$D/dict-scale.txt"
go test -run xxx -bench 'Feed' -benchtime 300ms ./internal/dict 2>&1 | grep Bench | tee "$D/dict-bench.txt"
go test -count=1 -run MemoryCeiling -v ./internal/session 2>&1 | grep -E "1M sessions" | tee "$D/session-memory.txt"

echo "== failure catalogue"
go run ./cmd/twfail -json "$D/failures.json" -md FAILURES.md
echo "== evidence written to $D"
