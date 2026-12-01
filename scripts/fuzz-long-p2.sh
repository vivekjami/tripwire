#!/usr/bin/env bash
# Phase 2 exit criterion: FuzzStreamScanner >= 30 minutes, every other Phase 2 fuzz target >= 10 minutes,
# no findings (the max-hold timer property FuzzForceResolveNeverLeaks included). Five lanes run side by side (8 cores: -parallel 2 each); results land in
# bench/fuzz/<date>-p2/<target>.log and summary.txt.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SHORT="${FUZZTIME:-10m}"; LONG="${FUZZTIME_LONG:-30m}"
OUT="$ROOT/bench/fuzz/$(date -u +%Y%m%d)-p2${OUT_SUFFIX:-}"; mkdir -p "$OUT"
cd "$ROOT"
: >"$OUT/summary.txt"
run() { # pkg target duration
  if go test "./internal/$1" -run '^$' -fuzz "^$2\$" -fuzztime "$3" -parallel "${PAR:-2}" >"$OUT/$2.log" 2>&1; then
    echo "$2 PASS ($3)" >>"$OUT/summary.txt"
  else
    echo "$2 FAIL" >>"$OUT/summary.txt"
  fi
}
( run detect FuzzStreamScanner "$LONG" ) &
( run detect FuzzDetectVsReference "$SHORT"; run inspect FuzzChatInspector "$SHORT"; run inspect FuzzResponsesInspector "$SHORT" ) &
( run inspect FuzzChatSurrogateSplits "$SHORT"; run mcp FuzzMCPJSONRPC "$SHORT"; run mcp FuzzMCPHeaderBody "$SHORT" ) &
( run policy FuzzPolicyParse "$SHORT"; run validate FuzzValidatorsVsReference "$SHORT"; run validate FuzzValidatorsNeverPanic "$SHORT" ) &
( run detect FuzzForceResolveNeverLeaks "$SHORT"; run inspect FuzzDocInspect "$SHORT" ) &
wait
cat "$OUT/summary.txt"
