#!/usr/bin/env bash
# Phase 2 MCP conformance with the OFFICIAL MCP Python SDK through the gateway, both revisions:
# 2026-07-28 (stateless, discover) and 2025-11-25 (initialize + Mcp-Session-Id). The agent's MCP scope
# lets it see and call crm/get_* and crm/echo only; results carry injected card numbers that must arrive
# redacted (JSON and SSE results), and an out-of-scope call must be refused. Needs TW_PYTHON (with `mcp`).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[ -n "${TW_PYTHON:-}" ] || { echo "set TW_PYTHON to an interpreter with the mcp SDK"; exit 2; }
D="$ROOT/bench/compat/$(date -u +%Y%m%d)"; mkdir -p "$D"
W="$(mktemp -d)"; trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$W"' EXIT
cd "$ROOT" && CGO_ENABLED=0 go build -o .bin/ ./cmd/tripwire ./cmd/twmock || exit 1
head -c 32 /dev/urandom | base64 >"$W/pepper"; echo "upstream-secret" >"$W/cred"
OUT="$(.bin/tripwire genkey -agent compat -pepper-file "$W/pepper")"
KEY="$(sed -n 's/^api key.*: //p' <<<"$OUT")"; HASH="$(sed -n 's/.*sha256: "\(.*\)".*/\1/p' <<<"$OUT")"
cat >"$W/c.yaml" <<YML
version: "0.9"
listen: {data: "127.0.0.1:18380", admin: "127.0.0.1:19390"}
upstreams: {mock: {url: "http://127.0.0.1:18300", credential_file: "$W/cred"}}
mcp: {servers: {crm: {url: "http://127.0.0.1:18300/mcp", credential_file: "$W/cred", tier: internal}}}
auth: {pepper_file: "$W/pepper", api_keys: [{agent: compat, sha256: "$HASH"}]}
agents: [{id: compat, tenant: t, models: ["gpt-*"], mcp_tools: ["crm/get_*", "crm/echo"]}]
YML
ver=$("$TW_PYTHON" -c 'import importlib.metadata as m;print(m.version("mcp"))')
{ echo "# MCP conformance via the official Python SDK (mcp $ver), $(date -u +%FT%TZ), commit $(git rev-parse --short HEAD)"; echo; echo "| revision | result | negotiated |"; echo "|---|---|---|"; } >"$D/matrix-mcp.md"
rc=0
for rev in 2026-07-28 2025-11-25; do
  mode=auto; [ "$rev" = 2025-11-25 ] && mode=legacy
  .bin/twmock -listen 127.0.0.1:18300 -admin "" -gap none -mcp-default-version "$rev" >"$W/mock.log" 2>&1 & MP=$!
  .bin/tripwire -config "$W/c.yaml" >"$W/gw.log" 2>&1 & GP=$!
  for _ in $(seq 1 50); do curl -fs localhost:19390/readyz >/dev/null 2>&1 && break; sleep 0.1; done
  TW_GATEWAY_URL=http://127.0.0.1:18380 TW_API_KEY="$KEY" TW_MCP_FORBIDDEN="4111" TW_MCP_MODE=$mode timeout 60 "$TW_PYTHON" scripts/compat/py_mcp.py >"$W/py.out" 2>&1
  if [ $? -eq 0 ]; then r=PASS; else r=FAIL; rc=1; cat "$W/py.out"; fi
  echo "| $rev | $r | $(sed -n 's/^negotiated protocol: //p' "$W/py.out") |" >>"$D/matrix-mcp.md"
  kill $MP $GP 2>/dev/null; wait $MP $GP 2>/dev/null
done
cat "$D/matrix-mcp.md"; exit $rc
