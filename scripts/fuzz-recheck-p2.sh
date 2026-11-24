#!/usr/bin/env bash
# Re-validation of the detector and inspectors after a change to the scan spec or the timer path:
# the long targets that exercise them, in parallel, into bench/fuzz/<date>-p2-recheck/.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SHORT="${FUZZTIME:-5m}"; LONG="${FUZZTIME_LONG:-15m}"
OUT="$ROOT/bench/fuzz/$(date -u +%Y%m%d)-p2-recheck"; mkdir -p "$OUT"; cd "$ROOT"; : >"$OUT/summary.txt"
run() { if go test "./internal/$1" -run '^$' -fuzz "^$2\$" -fuzztime "$3" -parallel 2 >"$OUT/$2.log" 2>&1; then echo "$2 PASS ($3)" >>"$OUT/summary.txt"; else echo "$2 FAIL" >>"$OUT/summary.txt"; fi; }
( run detect FuzzStreamScanner "$LONG" ) &
( run detect FuzzDetectVsReference "$LONG" ) &
( run detect FuzzForceResolveNeverLeaks "$LONG" ) &
( run inspect FuzzChatInspector "$SHORT"; run inspect FuzzResponsesInspector "$SHORT"; run inspect FuzzChatSurrogateSplits "$SHORT" ) &
wait; cat "$OUT/summary.txt"
