#!/usr/bin/env bash
# MCP conformance against an INDEPENDENT implementation: official Python SDK client -> gateway ->
# official Python SDK server (with resumability), both revisions. Needs TW_PYTHON (with `mcp`).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[ -n "${TW_PYTHON:-}" ] || { echo "set TW_PYTHON to an interpreter with the mcp SDK"; exit 2; }
D="$ROOT/bench/compat/$(date -u +%Y%m%d)"; mkdir -p "$D"
W="$(mktemp -d)"; trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$W"' EXIT
cd "$ROOT" && CGO_ENABLED=0 go build -o .bin/ ./cmd/tripwire || exit 1
head -c 32 /dev/urandom | base64 >"$W/pepper"; echo "upstream-secret" >"$W/cred"
OUT="$(.bin/tripwire genkey -agent compat -pepper-file "$W/pepper")"
KEY="$(sed -n 's/^api key.*: //p' <<<"$OUT")"; HASH="$(sed -n 's/.*sha256: "\(.*\)".*/\1/p' <<<"$OUT")"
cat >"$W/c.yaml" <<YML
version: "0.9"
listen: {data: "127.0.0.1:18480", admin: "127.0.0.1:19490"}
mcp: {servers: {crm: {url: "http://127.0.0.1:18400/mcp", credential_file: "$W/cred", tier: internal}}}
auth: {pepper_file: "$W/pepper", api_keys: [{agent: compat, sha256: "$HASH"}]}
agents: [{id: compat, tenant: t, models: ["gpt-*"], mcp_tools: ["crm/get_customer", "crm/echo", "crm/slow_report", "crm/ask", "crm/resource:*", "crm/prompt:*"]}]
YML
ver=$("$TW_PYTHON" -c 'import importlib.metadata as m;print(m.version("mcp"))')
{ echo "# MCP against an independent server: official Python SDK $ver as client AND server, $(date -u +%FT%TZ), commit $(git rev-parse --short HEAD)"; echo; echo "| revision | case | result |"; echo "|---|---|---|"; } >"$D/matrix-mcp-ref.md"
rc=0
for rev in 2026-07-28 2025-11-25; do
  mode=auto; [ "$rev" = 2025-11-25 ] && mode=legacy
  "$TW_PYTHON" scripts/compat/py_mcp_server.py 18400 >"$W/server-$mode.log" 2>&1 & SP=$!
  .bin/tripwire -config "$W/c.yaml" >"$W/gw-$mode.log" 2>&1 & GP=$!
  for _ in $(seq 1 100); do curl -fs localhost:19490/readyz >/dev/null 2>&1 && (exec 3<>/dev/tcp/127.0.0.1/18400) 2>/dev/null && break; sleep 0.1; done
  TW_GATEWAY_URL=http://127.0.0.1:18480 TW_API_KEY="$KEY" TW_MCP_MODE=$mode timeout 120 "$TW_PYTHON" scripts/compat/py_mcp_ref_client.py >"$W/client.out" 2>"$W/client.err" || rc=1
  grep -q "negotiated protocol: $rev" "$W/client.out" || { rc=1; echo "| $rev | negotiated revision | FAIL |" >>"$D/matrix-mcp-ref.md"; }
  while IFS= read -r line; do
    case "$line" in
      *": PASS") echo "| $rev | ${line%: PASS} | PASS |" ;;
      *": FAIL"*) echo "| $rev | ${line%%: FAIL*} | FAIL |" ;;
    esac
  done <"$W/client.out" >>"$D/matrix-mcp-ref.md"
  if grep -vq "authorization=Bearer upstream-secret" <(grep '^REQ' "$W/server-$mode.log"); then rc=1; echo "| $rev | only the gateway's credential reached the server | FAIL |" >>"$D/matrix-mcp-ref.md"; else echo "| $rev | only the gateway's credential reached the server | PASS |" >>"$D/matrix-mcp-ref.md"; fi
  if [ "$mode" = legacy ]; then
    if grep -Eq '^REQ GET last-event-id=ev-' "$W/server-$mode.log"; then r=PASS; else r=FAIL; rc=1; fi
    echo "| $rev | the server received GET with Last-Event-ID through the gateway | $r |" >>"$D/matrix-mcp-ref.md"
  fi
  if [ $rc -ne 0 ]; then echo "--- client"; cat "$W/client.out"; tail -30 "$W/client.err"; echo "--- server"; tail -20 "$W/server-$mode.log"; echo "--- gateway"; grep -v '"level":"INFO"' "$W/gw-$mode.log" | tail -20; fi
  kill $SP $GP 2>/dev/null; wait $SP $GP 2>/dev/null
done
cat "$D/matrix-mcp-ref.md"; exit $rc
