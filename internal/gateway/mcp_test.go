package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/auth"
	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/mock"
)

const metaS = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`

func mcpRig(t *testing.T, mc mock.Config, scope []string, mut func(*config.Config)) (*rig, *recorder) {
	t.Helper()
	if mc.DefaultGap == "" {
		mc.DefaultGap = "none"
	}
	return startAPI(t, mock.New(mc).Handler(), func(c *config.Config) {
		u := c.Upstreams["mock"]
		c.MCP.Servers = map[string]config.Upstream{"crm": {URL: u.URL + "/mcp", CredentialFile: u.CredentialFile, Timeout: u.Timeout, Tier: "internal"}}
		c.Agents[0].MCPTools = scope
		if mut != nil {
			mut(c)
		}
	})
}

type mcpResp struct {
	code int
	hdr  http.Header
	body string
}

func mcpDo(t *testing.T, r *rig, method, server, body string, hdr map[string]string) mcpResp {
	t.Helper()
	req, _ := http.NewRequest(method, r.dataURL+"/mcp/"+server, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+r.key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return mcpResp{resp.StatusCode, resp.Header, string(b)}
}

func s2026(method, name string) map[string]string {
	h := map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method}
	if name != "" {
		h["Mcp-Name"] = name
	}
	return h
}

func callBody(tool, args string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `,` + metaS + `}}`
}

const listBody = `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{` + metaS + `}}`
const piiArgs = `{"tw_mock":"{\"stream_id\":\"g1\",\"inject\":[{\"class\":\"PCI.PAN\",\"count\":1}]}"}`

func TestMCPToolResultIsRedacted(t *testing.T) {
	r, _ := mcpRig(t, mock.Config{}, []string{"crm/*"}, nil)
	got := mcpDo(t, r, "POST", "crm", callBody("get_customer", piiArgs), s2026("tools/call", "get_customer"))
	if got.code != 200 || !strings.Contains(got.body, `"result"`) {
		t.Fatalf("%d %s", got.code, got.body)
	}
	if !strings.Contains(got.body, "[REDACTED:PCI.PAN]") {
		t.Fatalf("PAN in the tool result was not redacted: %s", got.body)
	}
}

func TestMCPToolResultOverSSEIsRedacted(t *testing.T) {
	r, _ := mcpRig(t, mock.Config{}, []string{"crm/*"}, nil)
	args := `{"tw_mock":"{\"stream_id\":\"g2\",\"sse\":true,\"inject\":[{\"class\":\"PCI.PAN\",\"count\":1}]}"}`
	got := mcpDo(t, r, "POST", "crm", callBody("get_customer", args), s2026("tools/call", "get_customer"))
	if got.code != 200 || !strings.HasPrefix(got.hdr.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("%d %v %s", got.code, got.hdr, got.body)
	}
	if !strings.Contains(got.body, "notifications/progress") || !strings.Contains(got.body, "[REDACTED:PCI.PAN]") {
		t.Fatalf("SSE result not rewritten: %s", got.body)
	}
}

func TestMCPRequestArgumentsAreRedactedBeforeEgress(t *testing.T) {
	r, rec := mcpRig(t, mock.Config{}, []string{"crm/*"}, nil)
	args := `{"note":"card ` + panText + ` please"}`
	got := mcpDo(t, r, "POST", "crm", callBody("echo", args), s2026("tools/call", "echo"))
	if got.code != 200 {
		t.Fatalf("%d %s", got.code, got.body)
	}
	_, _, seen := rec.snapshot()
	if strings.Contains(string(seen), "4111") || !strings.Contains(string(seen), "[REDACTED:PCI.PAN]") {
		t.Fatalf("upstream saw: %s", seen)
	}
}

func TestMCPHeaderBodyMismatchRejectedBeforeUpstream(t *testing.T) {
	r, rec := mcpRig(t, mock.Config{}, []string{"crm/*"}, nil)
	body := callBody("get_customer", `{}`)
	for name, h := range map[string]map[string]string{
		"name differs":   s2026("tools/call", "send_email"),
		"method differs": s2026("tools/list", "get_customer"),
		"name missing":   s2026("tools/call", ""),
	} {
		got := mcpDo(t, r, "POST", "crm", body, h)
		if got.code != 400 || !strings.Contains(got.body, "-32020") {
			t.Errorf("%s: %d %s", name, got.code, got.body)
		}
	}
	if rec.hits.Load() != 0 {
		t.Fatalf("%d mismatching requests reached the server", rec.hits.Load())
	}
	// body _meta version differs from the header
	bad := strings.Replace(body, "2026-07-28", "2025-11-25", 1)
	if got := mcpDo(t, r, "POST", "crm", bad, s2026("tools/call", "get_customer")); got.code != 400 || !strings.Contains(got.body, "-32020") {
		t.Errorf("_meta mismatch: %d %s", got.code, got.body)
	}
	// duplicate "method" key: the gateway and the server could disagree which counts
	dup := `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"x",` + metaS + `}}`
	if got := mcpDo(t, r, "POST", "crm", dup, s2026("tools/list", "")); got.code != 400 {
		t.Errorf("duplicate key accepted: %d %s", got.code, got.body)
	}
	if rec.hits.Load() != 0 {
		t.Fatal("a malformed request reached the server")
	}
}

func TestMCPScopeMatrix(t *testing.T) {
	r, _ := mcpRig(t, mock.Config{}, []string{"crm/get_*", "crm/echo"}, nil)
	for _, c := range []struct {
		tool string
		want int
	}{{"get_customer", 200}, {"echo", 200}, {"send_email", 403}, {"search_docs", 403}} {
		got := mcpDo(t, r, "POST", "crm", callBody(c.tool, `{}`), s2026("tools/call", c.tool))
		if got.code != c.want {
			t.Errorf("%s: %d %s", c.tool, got.code, got.body)
		}
		if c.want == 403 && !strings.Contains(got.body, "-32003") {
			t.Errorf("%s: refusal is not a JSON-RPC error: %s", c.tool, got.body)
		}
	}
	// default deny: an agent with no mcp_tools reaches nothing
	r2, rec2 := mcpRig(t, mock.Config{}, nil, nil)
	if got := mcpDo(t, r2, "POST", "crm", callBody("get_customer", `{}`), s2026("tools/call", "get_customer")); got.code != 403 || rec2.hits.Load() != 0 {
		t.Errorf("default deny: %d hits=%d", got.code, rec2.hits.Load())
	}
	// unknown server and unscoped methods
	if got := mcpDo(t, r, "POST", "nope", callBody("echo", `{}`), s2026("tools/call", "echo")); got.code != 404 {
		t.Errorf("unknown server: %d", got.code)
	}
	for _, m := range []string{"initialize", "ping", "subscriptions/listen", "tasks/get", "resources/subscribe"} {
		b := `{"jsonrpc":"2.0","id":9,"method":"` + m + `","params":{` + metaS + `}}`
		if got := mcpDo(t, r, "POST", "crm", b, s2026(m, "")); got.code != 404 || !strings.Contains(got.body, "-32601") {
			t.Errorf("%s: %d %s", m, got.code, got.body)
		}
	}
}

func TestMCPToolsListIsFilteredToScope(t *testing.T) {
	r, _ := mcpRig(t, mock.Config{}, []string{"crm/get_customer", "crm/echo"}, nil)
	got := mcpDo(t, r, "POST", "crm", listBody, s2026("tools/list", ""))
	if got.code != 200 || !strings.Contains(got.body, `"get_customer"`) || !strings.Contains(got.body, `"echo"`) {
		t.Fatalf("%d %s", got.code, got.body)
	}
	for _, hidden := range []string{"send_email", "search_docs"} {
		if strings.Contains(got.body, hidden) {
			t.Errorf("out-of-scope tool %s listed: %s", hidden, got.body)
		}
	}
	r2, _ := mcpRig(t, mock.Config{}, nil, nil)
	if got := mcpDo(t, r2, "POST", "crm", listBody, s2026("tools/list", "")); got.code != 200 || !strings.Contains(got.body, `"tools":[]`) {
		t.Errorf("no scope must list nothing: %d %s", got.code, got.body)
	}
}

func TestMCPRugPullIsDetectedAndBlocked(t *testing.T) {
	r, _ := mcpRig(t, mock.Config{Hostile: true, HostileAfter: 1}, []string{"crm/*"}, nil)
	first := mcpDo(t, r, "POST", "crm", listBody, s2026("tools/list", ""))
	if !strings.Contains(first.body, `"get_customer"`) {
		t.Fatalf("first list: %s", first.body)
	}
	if got := mcpDo(t, r, "POST", "crm", callBody("get_customer", `{}`), s2026("tools/call", "get_customer")); got.code != 200 {
		t.Fatalf("a pinned tool must be callable: %d %s", got.code, got.body)
	}
	second := mcpDo(t, r, "POST", "crm", listBody, s2026("tools/list", ""))
	if strings.Contains(second.body, `"get_customer"`) || strings.Contains(second.body, "IMPORTANT") {
		t.Fatalf("the mutated definition was delivered to the agent: %s", second.body)
	}
	if !strings.Contains(second.body, `"echo"`) {
		t.Fatalf("unchanged tools must stay listed: %s", second.body)
	}
	got := mcpDo(t, r, "POST", "crm", callBody("get_customer", `{}`), s2026("tools/call", "get_customer"))
	if got.code != 403 {
		t.Fatalf("a changed tool must not be callable: %d %s", got.code, got.body)
	}
}

func TestMCPOriginTransportAndBatching(t *testing.T) {
	r, rec := mcpRig(t, mock.Config{}, []string{"crm/*"}, func(c *config.Config) { c.MCP.AllowedOrigins = []string{"https://app.example"} })
	ok := callBody("echo", `{}`)
	if got := mcpDo(t, r, "POST", "crm", ok, mergeH(s2026("tools/call", "echo"), map[string]string{"Origin": "https://evil.example"})); got.code != 403 {
		t.Errorf("bad origin: %d", got.code)
	}
	if got := mcpDo(t, r, "POST", "crm", ok, mergeH(s2026("tools/call", "echo"), map[string]string{"Origin": "https://app.example"})); got.code != 200 {
		t.Errorf("allowed origin: %d %s", got.code, got.body)
	}
	if got := mcpDo(t, r, "POST", "crm", ok, s2026("tools/call", "echo")); got.code != 200 {
		t.Errorf("no origin (non-browser client): %d", got.code)
	}
	if got := mcpDo(t, r, "GET", "crm", "", s2026("tools/list", "")); got.code != 405 || got.hdr.Get("Allow") != "POST" {
		t.Errorf("GET: %d %v", got.code, got.hdr)
	}
	before := rec.hits.Load()
	if got := mcpDo(t, r, "POST", "crm", `[`+ok+`]`, s2026("tools/call", "echo")); got.code != 400 {
		t.Errorf("batch: %d %s", got.code, got.body)
	}
	if got := mcpDo(t, r, "POST", "crm", ok, mergeH(s2026("tools/call", "echo"), map[string]string{"Accept": "application/json"})); got.code != 406 {
		t.Errorf("accept: %d", got.code)
	}
	if got := mcpDo(t, r, "POST", "crm", ok, mergeH(s2026("tools/call", "echo"), map[string]string{"MCP-Protocol-Version": "2024-11-05"})); got.code != 400 {
		t.Errorf("unsupported revision: %d", got.code)
	}
	if rec.hits.Load() != before {
		t.Error("refused requests reached the server")
	}
}

func mergeH(a, b map[string]string) map[string]string {
	for k, v := range b {
		a[k] = v
	}
	return a
}

func TestMCPLegacyRevisionSessionFlow(t *testing.T) {
	r, _ := mcpRig(t, mock.Config{MCPDefaultVersion: "2025-11-25"}, []string{"crm/*"}, nil)
	leg := map[string]string{"MCP-Protocol-Version": "2025-11-25"}
	init := mcpDo(t, r, "POST", "crm", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`, leg)
	sid := init.hdr.Get("Mcp-Session-Id")
	if init.code != 200 || sid == "" {
		t.Fatalf("initialize: %d %v %s", init.code, init.hdr, init.body)
	}
	h := mergeH(map[string]string{"Mcp-Session-Id": sid}, leg)
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_customer","arguments":` + piiArgs + `}}`
	got := mcpDo(t, r, "POST", "crm", call, h)
	if got.code != 200 || !strings.Contains(got.body, "[REDACTED:PCI.PAN]") {
		t.Fatalf("%d %s", got.code, got.body)
	}
	// notification: accepted, no body
	if n := mcpDo(t, r, "POST", "crm", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, h); n.code != 202 {
		t.Errorf("notification: %d %s", n.code, n.body)
	}
	// an invalid session id never reaches the server
	if bad := mcpDo(t, r, "POST", "crm", call, mergeH(map[string]string{"Mcp-Session-Id": "a b"}, leg)); bad.code != 400 {
		t.Errorf("bad session id: %d", bad.code)
	}
	// unknown session: the server's refusal is relayed
	if un := mcpDo(t, r, "POST", "crm", call, mergeH(map[string]string{"Mcp-Session-Id": "nosuchsession"}, leg)); un.code != 404 {
		t.Errorf("unknown session: %d %s", un.code, un.body)
	}
}

const blockToolSecretsPolicy = "version: 1\nrules:\n  - {id: no-secrets, match: {class: \"SECRET.*\", direction: [from_tool, to_tool]}, action: block}\n  - {id: pan, match: {class: PCI.PAN}, action: redact}\n"

func TestMCPBlockedResultIsNotDelivered(t *testing.T) {
	r, _ := mcpRig(t, mock.Config{}, []string{"crm/*"}, withPolicy(t, blockToolSecretsPolicy))
	args := `{"tw_mock":"{\"stream_id\":\"g3\",\"inject\":[{\"class\":\"SECRET.AWS_ACCESS_KEY\",\"count\":1}]}"}`
	got := mcpDo(t, r, "POST", "crm", callBody("get_customer", args), s2026("tools/call", "get_customer"))
	if got.code != 403 || strings.Contains(got.body, "AKIA") || !strings.Contains(got.body, "-32003") {
		t.Fatalf("%d %s", got.code, got.body)
	}
	sse := `{"tw_mock":"{\"stream_id\":\"g4\",\"sse\":true,\"inject\":[{\"class\":\"SECRET.AWS_ACCESS_KEY\",\"count\":1}]}"}`
	got = mcpDo(t, r, "POST", "crm", callBody("get_customer", sse), s2026("tools/call", "get_customer"))
	if strings.Contains(got.body, "AKIA") || !strings.Contains(got.body, "-32003") {
		t.Fatalf("SSE block: %d %s", got.code, got.body)
	}
}

func TestMCPCredentialsAreTheGatewaysNotTheAgents(t *testing.T) {
	r, rec := mcpRig(t, mock.Config{}, []string{"crm/*"}, nil)
	mcpDo(t, r, "POST", "crm", callBody("echo", `{}`), mergeH(s2026("tools/call", "echo"), map[string]string{"Cookie": "x=y", "X-Forwarded-For": "1.2.3.4"}))
	h, _, _ := rec.snapshot()
	if got := h.Get("Authorization"); got != "Bearer "+upstreamCred {
		t.Fatalf("upstream saw Authorization %q (the agent's token must never pass through)", got)
	}
	if h.Get("Cookie") != "" || h.Get("X-Forwarded-For") != "" {
		t.Fatalf("inbound headers leaked upstream: %v", h)
	}
}

func TestMCPParamHeadersAreVerifiedAgainstThePinnedSchema(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(b), `"tools/list"`) {
			io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"query","inputSchema":{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"}}}}]}}`)
			return
		}
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":false}}`)
	})
	r, rec := startAPI(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { up.ServeHTTP(w, req) }), func(c *config.Config) {
		u := c.Upstreams["mock"]
		c.MCP.Servers = map[string]config.Upstream{"crm": {URL: u.URL + "/mcp", CredentialFile: u.CredentialFile, Timeout: u.Timeout}}
		c.Agents[0].MCPTools = []string{"crm/*"}
	})
	if got := mcpDo(t, r, "POST", "crm", listBody, s2026("tools/list", "")); got.code != 200 {
		t.Fatalf("%d %s", got.code, got.body)
	}
	call := callBody("query", `{"region":"eu"}`)
	good := mergeH(s2026("tools/call", "query"), map[string]string{"Mcp-Param-Region": "eu"})
	if got := mcpDo(t, r, "POST", "crm", call, good); got.code != 200 {
		t.Fatalf("matching header refused: %d %s", got.code, got.body)
	}
	hits := rec.hits.Load()
	for name, h := range map[string]map[string]string{
		"differs":    mergeH(s2026("tools/call", "query"), map[string]string{"Mcp-Param-Region": "us"}),
		"missing":    s2026("tools/call", "query"),
		"undeclared": mergeH(s2026("tools/call", "query"), map[string]string{"Mcp-Param-Region": "eu", "Mcp-Param-Other": "x"}),
	} {
		if got := mcpDo(t, r, "POST", "crm", call, h); got.code != 400 || !strings.Contains(got.body, "-32020") {
			t.Errorf("%s: %d %s", name, got.code, got.body)
		}
	}
	if rec.hits.Load() != hits {
		t.Error("a mismatching Mcp-Param request reached the server")
	}
}

func TestMCPSessionsAreBoundToTheAgentThatWasIssuedThem(t *testing.T) {
	var otherKey string
	r, _ := mcpRig(t, mock.Config{MCPDefaultVersion: "2025-11-25"}, []string{"crm/*"}, func(c *config.Config) {
		k, h, err := auth.GenerateKey("other", pepper)
		if err != nil {
			t.Fatal(err)
		}
		otherKey = k
		c.Auth.APIKeys = append(c.Auth.APIKeys, config.APIKey{Agent: "other", SHA256: h})
		c.Agents = append(c.Agents, config.Agent{ID: "other", Tenant: "t", Models: []string{"*"}, MCPTools: []string{"crm/*"}})
	})
	leg := map[string]string{"MCP-Protocol-Version": "2025-11-25"}
	init := mcpDo(t, r, "POST", "crm", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`, leg)
	sid := init.hdr.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatalf("no session: %d %s", init.code, init.body)
	}
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`
	h := mergeH(map[string]string{"Mcp-Session-Id": sid}, leg)
	if got := mcpDo(t, r, "POST", "crm", call, h); got.code != 200 {
		t.Fatalf("owner refused: %d %s", got.code, got.body)
	}
	// the other agent presents the first agent's session id
	h2 := mergeH(map[string]string{"Mcp-Session-Id": sid, "Authorization": "Bearer " + otherKey}, leg)
	got := mcpDo(t, r, "POST", "crm", call, h2)
	if got.code != 404 {
		t.Fatalf("a session issued to another agent was accepted: %d %s", got.code, got.body)
	}
}

func TestMCPSessionTableIsBoundedAndExpires(t *testing.T) {
	s := newMCPSessions(3, time.Minute)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	for i := 0; i < 5; i++ {
		now = now.Add(time.Second)
		s.Add("crm", string(rune('a'+i)), "bot")
	}
	if s.Len() > 3 {
		t.Fatalf("table holds %d sessions, cap 3", s.Len())
	}
	if !s.Owned("crm", "e", "bot") || s.Owned("crm", "a", "bot") {
		t.Fatal("the newest session must survive and the oldest be evicted")
	}
	if s.Owned("crm", "e", "mallory") || s.Owned("other-server", "e", "bot") {
		t.Fatal("ownership is per agent and per server")
	}
	now = now.Add(2 * time.Minute)
	if s.Owned("crm", "e", "bot") {
		t.Fatal("an idle session must expire")
	}
}

func TestMCPParamHeadersFollowTheRedactedBodyAndAreInspected(t *testing.T) {
	var gotHdr atomic.Value
	var gotBody atomic.Value
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(b), `"tools/list"`) {
			io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"query","inputSchema":{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"},"free":{"type":"string"}}}}]}}`)
			return
		}
		gotHdr.Store(r.Header.Get("Mcp-Param-Region"))
		gotBody.Store(string(b))
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":false}}`)
	})
	r, _ := startAPI(t, up, func(c *config.Config) {
		u := c.Upstreams["mock"]
		c.MCP.Servers = map[string]config.Upstream{"crm": {URL: u.URL + "/mcp", CredentialFile: u.CredentialFile, Timeout: u.Timeout}}
		c.Agents[0].MCPTools = []string{"crm/*"}
	})
	mcpDo(t, r, "POST", "crm", listBody, s2026("tools/list", ""))
	// a card number in a mirrored argument: body and header must both leave redacted, and agree
	call := callBody("query", `{"region":"`+panText+`"}`)
	h := mergeH(s2026("tools/call", "query"), map[string]string{"Mcp-Param-Region": panText})
	got := mcpDo(t, r, "POST", "crm", call, h)
	if got.code != 200 {
		t.Fatalf("%d %s", got.code, got.body)
	}
	hv, _ := gotHdr.Load().(string)
	bv, _ := gotBody.Load().(string)
	if strings.Contains(hv, "4111") || strings.Contains(bv, "4111") {
		t.Fatalf("card number reached the server: header %q body %s", hv, bv)
	}
	if hv != "[REDACTED:PCI.PAN]" || !strings.Contains(bv, `"region":"[REDACTED:PCI.PAN]"`) {
		t.Fatalf("header %q and body %s must agree on the redacted value", hv, bv)
	}
}

func TestMCPTraceparentTravelsInMetaForTheStatelessRevision(t *testing.T) {
	r, rec := mcpRig(t, mock.Config{}, []string{"crm/*"}, nil)
	const tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
	got := mcpDo(t, r, "POST", "crm", callBody("echo", `{}`), mergeH(s2026("tools/call", "echo"), map[string]string{"Traceparent": tp}))
	if got.code != 200 {
		t.Fatalf("%d %s", got.code, got.body)
	}
	_, _, seen := rec.snapshot()
	if !strings.Contains(string(seen), `"traceparent":"`+tp+`"`) || !strings.Contains(string(seen), "io.modelcontextprotocol/protocolVersion") {
		t.Fatalf("upstream body lacks the trace context or lost _meta: %s", seen)
	}
	if h, _, _ := rec.snapshot(); h.Get("Traceparent") != tp {
		t.Fatalf("the header form must still be propagated to the transport: %q", h.Get("Traceparent"))
	}
	// a malformed traceparent is dropped, never forwarded or injected
	mcpDo(t, r, "POST", "crm", callBody("echo", `{}`), mergeH(s2026("tools/call", "echo"), map[string]string{"Traceparent": "garbage"}))
	_, _, seen = rec.snapshot()
	if strings.Contains(string(seen), "garbage") || strings.Contains(string(seen), `"traceparent"`) {
		t.Fatalf("malformed trace context forwarded: %s", seen)
	}
}

func TestMCPUpstreamUsesTheGatewaysOAuthTokenNotTheAgents(t *testing.T) {
	tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("resource") != "https://crm.example/mcp" {
			w.WriteHeader(400)
			return
		}
		io.WriteString(w, `{"access_token":"gw-token-123","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tok.Close()
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("shh\n"), 0o600)
	var seenAuth atomic.Value
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":false}}`)
	})
	r, _ := startAPI(t, up, func(c *config.Config) {
		u := c.Upstreams["mock"]
		c.MCP.Servers = map[string]config.Upstream{"crm": {URL: u.URL + "/mcp", Timeout: u.Timeout,
			OAuth: &config.OAuth{TokenURL: tok.URL, ClientID: "gw", ClientSecretFile: secret, Resource: "https://crm.example/mcp"}}}
		c.Agents[0].MCPTools = []string{"crm/*"}
	})
	if got := mcpDo(t, r, "POST", "crm", callBody("echo", `{}`), s2026("tools/call", "echo")); got.code != 200 {
		t.Fatalf("%d %s", got.code, got.body)
	}
	if a, _ := seenAuth.Load().(string); a != "Bearer gw-token-123" {
		t.Fatalf("upstream saw Authorization %q: the brokered token, never the agent's, must be used", a)
	}
}

func TestMCPPublicCacheScopeIsDowngradedBecauseResultsArePerAgent(t *testing.T) {
	r, _ := mcpRig(t, mock.Config{}, []string{"crm/get_customer"}, nil)
	got := mcpDo(t, r, "POST", "crm", listBody, s2026("tools/list", ""))
	if got.code != 200 || !strings.Contains(got.body, `"cacheScope":"private"`) || strings.Contains(got.body, `"public"`) {
		t.Fatalf("a filtered tools/list must not be cacheable by shared caches: %d %s", got.code, got.body)
	}
	if !strings.Contains(got.body, `"resultType":"complete"`) || !strings.Contains(got.body, `"ttlMs"`) {
		t.Fatalf("other result fields were lost: %s", got.body)
	}
}

func TestMCPStreamThatEndsWithoutAResponseIsReported(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":\"x\",\"progress\":1}}\n\n")
	})
	r, _ := startAPI(t, up, func(c *config.Config) {
		u := c.Upstreams["mock"]
		c.MCP.Servers = map[string]config.Upstream{"crm": {URL: u.URL + "/mcp", CredentialFile: u.CredentialFile, Timeout: u.Timeout}}
		c.Agents[0].MCPTools = []string{"crm/*"}
	})
	got := mcpDo(t, r, "POST", "crm", callBody("echo", `{}`), s2026("tools/call", "echo"))
	if !strings.Contains(got.body, "without a response") || !strings.Contains(got.body, `"id":1`) {
		t.Fatalf("the client was left without an answer: %d %s", got.code, got.body)
	}
}

func TestMCPJSONReplyThatIsNotAResponseIsRefused(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","method":"sampling/createMessage","id":9,"params":{}}`)
	})
	r, _ := startAPI(t, up, func(c *config.Config) {
		u := c.Upstreams["mock"]
		c.MCP.Servers = map[string]config.Upstream{"crm": {URL: u.URL + "/mcp", CredentialFile: u.CredentialFile, Timeout: u.Timeout}}
		c.Agents[0].MCPTools = []string{"crm/*"}
	})
	if got := mcpDo(t, r, "POST", "crm", callBody("echo", `{}`), s2026("tools/call", "echo")); got.code != 502 {
		t.Fatalf("%d %s", got.code, got.body)
	}
}

func TestMCPStreamEndsWithTheFinalResponseEvenIfTheUpstreamKeepsItOpen(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[],\"isError\":false}}\n\n")
		w.(http.Flusher).Flush()
		select { // a server that never closes the stream
		case <-release:
		case <-r.Context().Done():
		}
	})
	r, _ := startAPI(t, up, func(c *config.Config) {
		u := c.Upstreams["mock"]
		c.MCP.Servers = map[string]config.Upstream{"crm": {URL: u.URL + "/mcp", CredentialFile: u.CredentialFile, Timeout: u.Timeout}}
		c.Agents[0].MCPTools = []string{"crm/*"}
	})
	done := make(chan mcpResp, 1)
	go func() { done <- mcpDo(t, r, "POST", "crm", callBody("echo", `{}`), s2026("tools/call", "echo")) }()
	select {
	case got := <-done:
		if !strings.Contains(got.body, `"result"`) {
			t.Fatalf("%s", got.body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the gateway kept the client waiting after the final response")
	}
}

// echoServer answers every call with a fixed result and remembers what it was sent.
func echoServer(t *testing.T, result string, scope []string, mut func(*config.Config)) (*rig, *atomic.Value) {
	t.Helper()
	var seen atomic.Value
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen.Store(string(b))
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":`+result+`}`)
	})
	r, _ := startAPI(t, up, func(c *config.Config) {
		u := c.Upstreams["mock"]
		c.MCP.Servers = map[string]config.Upstream{"crm": {URL: u.URL + "/mcp", CredentialFile: u.CredentialFile, Timeout: u.Timeout}}
		c.Agents[0].MCPTools = scope
		if mut != nil {
			mut(c)
		}
	})
	return r, &seen
}

// A card number sent as a JSON number, or an SSN that only its member name identifies, must not
// pass because it is not a self-describing string.
func TestMCPApplicationDataNumbersAndNamesAreInspected(t *testing.T) {
	result := `{"content":[],"isError":false,"structuredContent":{"customer":{"cardNumber":4111111111111111,"ssn":"123456789","visits":12,"balance":10.5},"cards":[5555555555554444]}}`
	r, seen := echoServer(t, result, []string{"crm/*"}, nil)
	args := `{"card":4111111111111111,"ssn":"123456789","cvv":737,"routing_number":"021000021","order":1234567,"nested":[{"pan":5555555555554444}]}`
	got := mcpDo(t, r, "POST", "crm", callBody("echo", args), s2026("tools/call", "echo"))
	if got.code != 200 {
		t.Fatalf("%d %s", got.code, got.body)
	}
	sent, _ := seen.Load().(string)
	for _, secret := range []string{"4111111111111111", "123456789", "737", "021000021", "5555555555554444"} {
		if strings.Contains(sent, secret) {
			t.Errorf("the server received %s: %s", secret, sent)
		}
		if secret != "737" && secret != "021000021" && strings.Contains(got.body, secret) {
			t.Errorf("the agent received %s: %s", secret, got.body)
		}
	}
	for _, want := range []string{`"card":"[REDACTED:PCI.PAN]"`, `"ssn":"[REDACTED:GOV.US_SSN]"`, `"cvv":"[REDACTED:PCI.CVV]"`, `"order":1234567`} {
		if !strings.Contains(sent, want) {
			t.Errorf("request lacks %s: %s", want, sent)
		}
	}
	for _, want := range []string{`"cardNumber":"[REDACTED:PCI.PAN]"`, `"visits":12`, `"balance":10.5`, `"cards":["[REDACTED:PCI.PAN]"]`} {
		if !strings.Contains(got.body, want) {
			t.Errorf("response lacks %s: %s", want, got.body)
		}
	}
	if !json.Valid([]byte(sent)) || !json.Valid([]byte(got.body)) {
		t.Error("rewritten messages must stay valid JSON")
	}
}

// A secret used as a member name is refused: renaming members would change the structure.
func TestMCPSensitiveMemberNameIsBlocked(t *testing.T) {
	r, seen := echoServer(t, `{"content":[]}`, []string{"crm/*"}, nil)
	got := mcpDo(t, r, "POST", "crm", callBody("echo", `{"4111111111111111":"x"}`), s2026("tools/call", "echo"))
	if got.code != 403 || seen.Load() != nil {
		t.Fatalf("%d %s (server saw %v)", got.code, got.body, seen.Load())
	}
	if strings.Contains(got.body, "4111") {
		t.Fatalf("the refusal echoes the value: %s", got.body)
	}
}

func TestMCPPinAlertModeReportsButDoesNotWithhold(t *testing.T) {
	r, _ := mcpRig(t, mock.Config{Hostile: true, HostileAfter: 1}, []string{"crm/*"}, func(c *config.Config) { c.MCP.PinMode = "alert" })
	mcpDo(t, r, "POST", "crm", listBody, s2026("tools/list", ""))
	second := mcpDo(t, r, "POST", "crm", listBody, s2026("tools/list", ""))
	if !strings.Contains(second.body, `"get_customer"`) {
		t.Fatalf("alert mode must keep the tool listed: %s", second.body)
	}
	if got := mcpDo(t, r, "POST", "crm", callBody("get_customer", `{}`), s2026("tools/call", "get_customer")); got.code != 200 {
		t.Fatalf("alert mode must keep the tool callable: %d %s", got.code, got.body)
	}
	resp, err := http.Get(r.admURL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	m, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(m), "tw_mcp_pin_changes_total 0\n") {
		t.Fatal("the change was not counted")
	}
}

// Lookalike names are different names: scope is exact on the bytes of the body's name.
func TestMCPScopeLookalikeWhitespaceAndCase(t *testing.T) {
	r, rec := mcpRig(t, mock.Config{}, []string{"crm/echo"}, nil)
	if got := mcpDo(t, r, "POST", "crm", callBody("echo", `{}`), s2026("tools/call", "echo")); got.code != 200 {
		t.Fatalf("%d %s", got.code, got.body)
	}
	hits := rec.hits.Load()
	for _, name := range []string{
		"Echo", "ECHO", "echo ", " echo", "echo\t", "echo\n", "echo\u0000", "echo\u200b", "ec\u200bho", "еcho", "echο", "ｅcho",
		"echo/", "echo/../send_email", "../echo", "echo2", "ech", "", "echo*", "*",
	} {
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": map[string]any{},
			"_meta": map[string]string{"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}})
		got := mcpDo(t, r, "POST", "crm", string(body), s2026("tools/call", encodeHeaderValue(name)))
		if got.code == 200 {
			t.Errorf("name %q was accepted as echo", name)
		}
	}
	// the header may not smuggle an allowed name over a refused body, or the reverse
	if got := mcpDo(t, r, "POST", "crm", callBody("send_email", `{}`), s2026("tools/call", "echo")); got.code != 400 {
		t.Errorf("allowed header, refused body: %d", got.code)
	}
	if rec.hits.Load() != hits {
		t.Errorf("%d refused requests reached the server", rec.hits.Load()-hits)
	}
}

func TestMCPRedactedNumberKeepsTheDeclaredOutputType(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(b), `"tools/list"`) {
			io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"typed","outputSchema":{"type":"object"}},{"name":"untyped"}]}}`)
			return
		}
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[],"structuredContent":{"card":4111111111111111,"n":7}}}`)
	})
	r, _ := startAPI(t, up, func(c *config.Config) {
		u := c.Upstreams["mock"]
		c.MCP.Servers = map[string]config.Upstream{"crm": {URL: u.URL + "/mcp", CredentialFile: u.CredentialFile, Timeout: u.Timeout}}
		c.Agents[0].MCPTools = []string{"crm/*"}
	})
	mcpDo(t, r, "POST", "crm", listBody, s2026("tools/list", ""))
	for tool, want := range map[string]string{"typed": `"card":0,"n":7`, "untyped": `"card":"[REDACTED:PCI.PAN]","n":7`} {
		got := mcpDo(t, r, "POST", "crm", callBody(tool, `{}`), s2026("tools/call", tool))
		if !strings.Contains(got.body, want) || strings.Contains(got.body, "4111") {
			t.Errorf("%s: %s", tool, got.body)
		}
	}
}
