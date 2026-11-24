#!/usr/bin/env bash
# Phase 2 SDK compatibility matrix: the official OpenAI Python SDK against the gateway with redaction
# ACTIVE, for each stream event mode (empty-delta is the default and the one the exit criterion
# requires; elide and coalesce are documented). Needs TW_PYTHON (an interpreter with `openai`).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[ -n "${TW_PYTHON:-}" ] || { echo "set TW_PYTHON to an interpreter with the openai SDK"; exit 2; }
D="$ROOT/bench/compat/$(date -u +%Y%m%d)"; mkdir -p "$D"
W="$(mktemp -d)"; trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$W"' EXIT
cd "$ROOT" && CGO_ENABLED=0 go build -o .bin/ ./cmd/tripwire ./cmd/twmock || exit 1
head -c 32 /dev/urandom | base64 >"$W/pepper"; echo "upstream-secret" >"$W/cred"
OUT="$(.bin/tripwire genkey -agent compat -pepper-file "$W/pepper")"
KEY="$(sed -n 's/^api key.*: //p' <<<"$OUT")"; HASH="$(sed -n 's/.*sha256: "\(.*\)".*/\1/p' <<<"$OUT")"
cat >"$W/policy.yaml" <<YML
version: 1
rules:
  - {id: no-secrets, match: {class: "SECRET.*", direction: [from_model]}, action: block}
  - {id: redact-rest, match: {class: "*", min_confidence: 50}, action: redact}
YML
.bin/twmock -listen 127.0.0.1:18200 -admin "" -gap none >"$W/mock.log" 2>&1 &
ver=$("$TW_PYTHON" -c 'import openai;print(openai.__version__)')
echo "# SDK compatibility with redaction active, $(date -u +%FT%TZ), commit $(git rev-parse --short HEAD), openai-python $ver" >"$D/matrix-p2.md"
echo "" >>"$D/matrix-p2.md"; echo "| event mode | case | result |" >>"$D/matrix-p2.md"; echo "|---|---|---|" >>"$D/matrix-p2.md"
rc=0
for mode in empty-delta elide coalesce; do
  cat >"$W/c.yaml" <<YML
version: "0.9"
listen: {data: "127.0.0.1:18280", admin: "127.0.0.1:19290"}
upstreams: {mock: {url: "http://127.0.0.1:18200", credential_file: "$W/cred"}}
routes: [{model: "*", upstream: mock}]
auth: {pepper_file: "$W/pepper", api_keys: [{agent: compat, sha256: "$HASH"}]}
agents: [{id: compat, tenant: t, models: ["gpt-*"]}]
policy: {file: "$W/policy.yaml"}
inspect: {event_mode: $mode}
YML
  .bin/tripwire -config "$W/c.yaml" >"$W/gw-$mode.log" 2>&1 & GW=$!
  for _ in $(seq 1 50); do curl -fs localhost:19290/readyz >/dev/null 2>&1 && break; sleep 0.1; done
  TW_GATEWAY_URL=http://127.0.0.1:18280 TW_API_KEY="$KEY" TW_EVENT_MODE=$mode TW_BLOCK=1 "$TW_PYTHON" scripts/compat/py_sdk_p2.py >"$W/py-$mode.out" 2>&1 || rc=1
  while IFS= read -r line; do echo "| $mode | ${line%%:*} |${line#*:} |" >>"$D/matrix-p2.md"; done <"$W/py-$mode.out"
  # raw SSE consumer (curl -N): incremental, ends with [DONE], placeholder present, no card digits
  spec='{"stream_id":"curl-red","events":30,"gap":"none","chunk":"adversarial","inject":[{"class":"PCI.PAN","count":2}]}'
  curl -sN -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' http://127.0.0.1:18280/v1/chat/completions \
    -d "{\"model\":\"gpt-4o\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"x\"}],\"metadata\":{\"tw_mock\":$(printf '%s' "$spec" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')}}" >"$W/curl-$mode.sse"
  if tail -c 14 "$W/curl-$mode.sse" | grep -q '\[DONE\]' && grep -q 'REDACTED:PCI.PAN' "$W/curl-$mode.sse" && ! grep -Eq '[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{3,4}' "$W/curl-$mode.sse"; then r=PASS; else r=FAIL; rc=1; fi
  echo "| $mode | raw SSE consumer (curl -N): [DONE], placeholder, no card digits | $r |" >>"$D/matrix-p2.md"
  # third-party client (go-openai)
  if (cd compat/gosdk && TW_REDACTION=1 TW_GATEWAY_URL=http://127.0.0.1:18280 TW_API_KEY="$KEY" go test -count=1 -run 'TestStream$|TestStreamIsRedacted' ./... >"$W/go-$mode.out" 2>&1); then r=PASS; else r=FAIL; rc=1; cat "$W/go-$mode.out"; fi
  echo "| $mode | go-openai $(cd compat/gosdk && go list -m -f '{{.Version}}' github.com/sashabaranov/go-openai): stream + redacted stream | $r |" >>"$D/matrix-p2.md"
  kill $GW 2>/dev/null; wait $GW 2>/dev/null
done
cat "$D/matrix-p2.md"; exit $rc
