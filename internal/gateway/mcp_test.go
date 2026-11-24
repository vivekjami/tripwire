package gateway

import (
	"io"
	"net/http"
	"strings"
	"testing"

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
		"name differs":    s2026("tools/call", "send_email"),
		"method differs":  s2026("tools/list", "get_customer"),
		"name missing":    s2026("tools/call", ""),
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
