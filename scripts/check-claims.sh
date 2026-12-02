#!/usr/bin/env bash
# Fails if a [measured:C-xxx] marker has no row in docs/CLAIMS.md, or a VERIFIED row names a source that does not exist.
set -euo pipefail
cd "$(dirname "$0")/.."
status=0
markers=$(grep -rhoE '\[measured:C-[0-9]+\]' README.md DESIGN.md BENCHMARKS.md docs 2>/dev/null | sort -u | sed -E 's/\[measured:(C-[0-9]+)\]/\1/' || true)
for m in $markers; do
  if ! grep -q "^| $m " docs/CLAIMS.md; then
    echo "claim $m is used but has no row in docs/CLAIMS.md"; status=1
  fi
done
while IFS='|' read -r _ id _ src st _; do
  id=$(echo "$id" | xargs); st=$(echo "$st" | xargs)
  [[ "$st" == VERIFIED* ]] || continue
  src=$(echo "$src" | xargs)
  [[ -e "$src" ]] || { echo "claim $id is VERIFIED but its source $src does not exist"; status=1; }
done < <(grep -E '^\| C-[0-9]+ ' docs/CLAIMS.md)
[[ $status -eq 0 ]] && echo "claims ledger consistent"
exit $status
