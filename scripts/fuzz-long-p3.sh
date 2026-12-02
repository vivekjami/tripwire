#!/usr/bin/env bash
# Phase 3 fuzz campaign: every new target for $FUZZTIME (default 30m), one after another, results in
# bench/fuzz/<date>-p3/. A crasher stops the run with a non-zero exit; fix it, add a regression test, rerun.
set -u
cd "$(dirname "$0")/.."
FUZZTIME="${FUZZTIME:-30m}"
OUT="bench/fuzz/$(date +%Y%m%d)-p3"
mkdir -p "$OUT"
targets=(
  "./internal/detect FuzzT3Stage"
  "./internal/detect FuzzDecodeStage"
  "./internal/detect FuzzLiteralStage"
  "./internal/detect FuzzPIIStage"
  "./internal/detect FuzzNormalizer"
  "./internal/dict FuzzDictState"
  "./internal/sidecar FuzzSidecarProtocol"
)
status=0
for t in "${targets[@]}"; do
  set -- $t
  pkg=$1; name=$2
  # ONLY="FuzzT3Stage FuzzNormalizer" reruns just those (after a fix)
  if [ -n "${ONLY:-}" ] && ! echo " $ONLY " | grep -q " $name "; then continue; fi
  echo "== $name ($pkg) for $FUZZTIME" | tee -a "$OUT/summary.txt"
  if go test -run '^$' -fuzz "^${name}\$" -fuzztime "$FUZZTIME" -parallel 4 "$pkg" >"$OUT/$name.log" 2>&1; then
    echo "PASS $name: $(grep -E 'execs:' "$OUT/$name.log" | tail -1)" | tee -a "$OUT/summary.txt"
  else
    echo "FAIL $name (see $OUT/$name.log)" | tee -a "$OUT/summary.txt"
    status=1
  fi
done
exit $status
