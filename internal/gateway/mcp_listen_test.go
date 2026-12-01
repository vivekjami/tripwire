package gateway

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/auth"
	"github.com/vivekjami/tripwire/internal/config"
)

const (
	legacyVer = "2025-11-25"
	card      = "4111 1111 1111 1111"
	initBody  = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`
)

// legacyServer is a scriptable 2025-11-25 server. post and get write the SSE bodies.
type legacyServer struct {
	mu      sync.Mutex
	seen    []http.Header // one per request
	methods []string
	post    func(w http.ResponseWriter, r *http.Request, body string)
	get     func(w http.ResponseWriter, r *http.Request)
}

func (s *legacyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.seen, s.methods = append(s.seen, r.Header.Clone()), append(s.methods, r.Method)
	s.mu.Unlock()
	switch {
	case strings.Contains(string(b), `"initialize"`):
		w.Header().Set("Mcp-Session-Id", "sess-1")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"s","version":"0"}}}`)
	case r.Method == http.MethodGet:
		s.get(w, r)
	default:
		s.post(w, r, string(b))
	}
}

func (s *legacyServer) last() (string, http.Header, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.methods)
	return s.methods[n-1], s.seen[n-1], n
}

func sseStart(w http.ResponseWriter) func(string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(200)
	fl := w.(http.Flusher)
	fl.Flush()
	return func(s string) { io.WriteString(w, s); fl.Flush() }
}

// legacyRig initialises a session and returns the headers a client then sends.
func legacyRig(t *testing.T, srv *legacyServer, mut func(*config.Config)) (*rig, map[string]string) {
	t.Helper()
	r, _ := startAPI(t, srv, func(c *config.Config) {
		u := c.Upstreams["mock"]
		c.MCP.Servers = map[string]config.Upstream{"crm": {URL: u.URL + "/mcp", CredentialFile: u.CredentialFile, Timeout: u.Timeout}}
		c.Agents[0].MCPTools = []string{"crm/echo"}
		if mut != nil {
			mut(c)
		}
	})
	got := mcpDo(t, r, "POST", "crm", initBody, map[string]string{"MCP-Protocol-Version": legacyVer})
	if got.code != 200 || got.hdr.Get("Mcp-Session-Id") != "sess-1" {
		t.Fatalf("initialize: %d %s", got.code, got.body)
	}
	return r, map[string]string{"MCP-Protocol-Version": legacyVer, "Mcp-Session-Id": "sess-1"}
}

const echoCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`

func result(text string) string {
	return `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":` + jstr(text) + `}],"isError":false}}`
}

// F-24 and resumption: the connection breaks in the middle of an event; the partial event never
// reaches the client; no response is invented; the client resumes with GET + Last-Event-ID,
// the server redelivers, and the event is inspected from scratch.
func TestMCPResumptionAfterABrokenStreamInspectsTheRedeliveryFromScratch(t *testing.T) {
	srv := &legacyServer{}
	srv.post = func(w http.ResponseWriter, _ *http.Request, _ string) {
		send := sseStart(w)
		send("id: s1-1\ndata:\n\n")
		send("id: s1-2\ndata: " + `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"p","progress":1,"message":"working"}}` + "\n\n")
		send("id: s1-3\ndata: " + result("card " + card)[:60]) // half an event, then the connection drops
		panic(http.ErrAbortHandler)
	}
	srv.get = func(w http.ResponseWriter, _ *http.Request) {
		send := sseStart(w)
		send("id: s1-3\nretry: 250\ndata: " + result("card "+card) + "\n\n")
	}
	r, h := legacyRig(t, srv, nil)

	first := mcpDo(t, r, "POST", "crm", echoCall, h)
	if first.code != 200 || !strings.Contains(first.body, "id: s1-2") {
		t.Fatalf("%d %q", first.code, first.body)
	}
	for _, forbidden := range []string{"4111", "s1-3", `"error"`, `"result"`} {
		if strings.Contains(first.body, forbidden) {
			t.Fatalf("the broken stream delivered %q: %q", forbidden, first.body)
		}
	}

	second := mcpDo(t, r, "GET", "crm", "", mergeH(map[string]string{"Last-Event-ID": "s1-2", "Accept": "text/event-stream"}, h))
	method, up, _ := srv.last()
	if method != "GET" || up.Get("Last-Event-Id") != "s1-2" || up.Get("Mcp-Session-Id") != "sess-1" || up.Get("Mcp-Protocol-Version") != legacyVer {
		t.Fatalf("upstream saw %s %v", method, up)
	}
	if up.Get("Authorization") != "Bearer "+upstreamCred {
		t.Fatalf("authorization upstream: %q", up.Get("Authorization"))
	}
	if second.code != 200 || !strings.Contains(second.body, "[REDACTED:PCI.PAN]") || strings.Contains(second.body, "4111") {
		t.Fatalf("redelivery: %d %q", second.code, second.body)
	}
	if !strings.Contains(second.body, "id: s1-3\nretry: 250\n") {
		t.Fatalf("a rewritten event must keep its id and retry lines: %q", second.body)
	}
}

// The polling pattern: the server closes the connection cleanly before the response.
func TestMCPServerMayCloseAResumableStreamEarly(t *testing.T) {
	srv := &legacyServer{post: func(w http.ResponseWriter, _ *http.Request, _ string) {
		sseStart(w)("id: a-1\nretry: 100\ndata:\n\n")
	}}
	r, h := legacyRig(t, srv, nil)
	got := mcpDo(t, r, "POST", "crm", echoCall, h)
	if got.code != 200 || got.body != "id: a-1\nretry: 100\ndata:\n\n" {
		t.Fatalf("a resumable stream closed early must be relayed as is: %d %q", got.code, got.body)
	}
}

// A policy change between the two connections applies to the redelivery: no stale decision.
func TestMCPRedeliveryIsJudgedUnderTheCurrentPolicy(t *testing.T) {
	policyFile := withPolicyFile(t, "version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN}, action: allow}\n")
	srv := &legacyServer{get: func(w http.ResponseWriter, _ *http.Request) {
		sseStart(w)("id: x-1\ndata: " + result("card "+card) + "\n\n")
	}}
	r, h := legacyRig(t, srv, func(c *config.Config) { c.Policy.File = policyFile })
	get := mergeH(map[string]string{"Last-Event-ID": "x-0"}, h)
	if got := mcpDo(t, r, "GET", "crm", "", get); !strings.Contains(got.body, "4111") {
		t.Fatalf("allowed by policy: %q", got.body)
	}
	if err := writeFileAndReload(t, r, policyFile, redactPolicy); err != nil {
		t.Fatal(err)
	}
	if got := mcpDo(t, r, "GET", "crm", "", get); strings.Contains(got.body, "4111") || !strings.Contains(got.body, "REDACTED") {
		t.Fatalf("redelivered under the new policy: %q", got.body)
	}
}

func TestMCPGetStreamIsBoundToTheAgentsSession(t *testing.T) {
	var otherKey string
	srv := &legacyServer{get: func(w http.ResponseWriter, _ *http.Request) { sseStart(w)(": open\n\n") }}
	r, h := legacyRig(t, srv, func(c *config.Config) {
		k, hash, err := auth.GenerateKey("other", pepper)
		if err != nil {
			t.Fatal(err)
		}
		otherKey = k
		c.Auth.APIKeys = append(c.Auth.APIKeys, config.APIKey{Agent: "other", SHA256: hash})
		c.Agents = append(c.Agents, config.Agent{ID: "other", Tenant: "t", Models: []string{"*"}, MCPTools: []string{"crm/*"}})
		c.MCP.AllowedOrigins = []string{"https://ok.example"}
	})
	if got := mcpDo(t, r, "GET", "crm", "", h); got.code != 200 || got.body != ": open\n\n" {
		t.Fatalf("owner: %d %q", got.code, got.body)
	}
	_, _, before := srv.last()
	for name, c := range map[string]struct {
		hdr  map[string]string
		code int
	}{
		"no session":              {map[string]string{"MCP-Protocol-Version": legacyVer}, 400},
		"another agent's session": {mergeH(map[string]string{"Authorization": "Bearer " + otherKey}, copyH(h)), 404},
		"another agent resuming":  {mergeH(map[string]string{"Authorization": "Bearer " + otherKey, "Last-Event-ID": "s1-1"}, copyH(h)), 404},
		"unknown session":         {mergeH(copyH(h), map[string]string{"Mcp-Session-Id": "nope"}), 404},
		"stateless revision":      {map[string]string{"MCP-Protocol-Version": "2026-07-28"}, 405},
		"unsupported revision":    {map[string]string{"MCP-Protocol-Version": "2024-11-05"}, 400},
		"no event-stream accept":  {mergeH(map[string]string{"Accept": "application/json"}, copyH(h)), 406},
		"bad origin":              {mergeH(map[string]string{"Origin": "https://evil.example"}, copyH(h)), 403},
		"oversized last event id": {mergeH(map[string]string{"Last-Event-ID": strings.Repeat("x", 2000)}, copyH(h)), 400},
	} {
		if got := mcpDo(t, r, "GET", "crm", "", c.hdr); got.code != c.code {
			t.Errorf("%s: %d, want %d (%s)", name, got.code, c.code, got.body)
		}
	}
	if _, _, after := srv.last(); after != before {
		t.Errorf("%d refused GETs reached the server", after-before)
	}
	if got := mcpDo(t, r, "DELETE", "crm", "", h); got.code != 405 || got.hdr.Get("Allow") != "GET, POST" {
		t.Errorf("DELETE: %d %q", got.code, got.hdr.Get("Allow"))
	}
}

func copyH(h map[string]string) map[string]string {
	c := map[string]string{}
	for k, v := range h {
		c[k] = v
	}
	return c
}

func TestMCPGetStreamMessagesAreInspectedAndResponsesNeedResumption(t *testing.T) {
	policyYAML := "version: 1\nrules:\n  - {id: no-keys, match: {class: \"SECRET.*\"}, action: block}\n  - {id: pan, match: {class: PCI.PAN, direction: [to_model, from_tool]}, action: redact}\n"
	srv := &legacyServer{get: func(w http.ResponseWriter, r *http.Request) {
		send := sseStart(w)
		send(": keep-alive\n\n")
		send("id: g-1\ndata: " + `{"jsonrpc":"2.0","id":"s-1","method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"summarise ` + card + `"}}]}}` + "\n\n")
		send("id: g-2\ndata: " + `{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"key AKIAIOSFODNN7EXAMPLE"}}` + "\n\n")
		send("id: g-3\ndata: " + `{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"after the block"}}` + "\n\n")
		send("id: g-4\ndata: " + result("unsolicited response") + "\n\n")
		send("id: g-5\ndata: " + `{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"never"}}` + "\n\n")
	}}
	r, h := legacyRig(t, srv, withPolicy(t, policyYAML))
	got := mcpDo(t, r, "GET", "crm", "", h)
	for _, forbidden := range []string{"4111", "AKIA", "unsolicited", "never"} {
		if strings.Contains(got.body, forbidden) {
			t.Errorf("delivered %q: %q", forbidden, got.body)
		}
	}
	for _, want := range []string{": keep-alive", "summarise [REDACTED:PCI.PAN]", "id: g-2\ndata: \n\n", "after the block"} {
		if !strings.Contains(got.body, want) {
			t.Errorf("missing %q: %q", want, got.body)
		}
	}
}

// A tools/list result replayed on a resumed stream is filtered like a live one.
func TestMCPReplayedToolListIsFilteredAndBlockedReplayGetsAnError(t *testing.T) {
	srv := &legacyServer{get: func(w http.ResponseWriter, _ *http.Request) {
		send := sseStart(w)
		send("id: r-1\ndata: " + `{"jsonrpc":"2.0","id":5,"result":{"tools":[{"name":"echo"},{"name":"send_email"}]}}` + "\n\n")
		send("id: r-2\ndata: " + `{"jsonrpc":"2.0","id":6,"result":{"content":[{"type":"text","text":"AKIAIOSFODNN7EXAMPLE"}]}}` + "\n\n")
	}}
	r, h := legacyRig(t, srv, withPolicy(t, "version: 1\nrules:\n  - {id: no-keys, match: {class: \"SECRET.*\"}, action: block}\n"))
	got := mcpDo(t, r, "GET", "crm", "", mergeH(map[string]string{"Last-Event-ID": "r-0"}, h))
	if !strings.Contains(got.body, `"echo"`) || strings.Contains(got.body, "send_email") {
		t.Errorf("replayed tools/list was not filtered: %q", got.body)
	}
	if strings.Contains(got.body, "AKIA") || !strings.Contains(got.body, `"id":6`) || !strings.Contains(got.body, "-32003") {
		t.Errorf("a blocked replayed response must be answered by an error with its id: %q", got.body)
	}
}

func TestMCPUpstreamRefusalsOfTheGetStream(t *testing.T) {
	status := http.StatusMethodNotAllowed
	srv := &legacyServer{}
	srv.get = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }
	r, h := legacyRig(t, srv, nil)
	if got := mcpDo(t, r, "GET", "crm", "", h); got.code != 405 {
		t.Fatalf("a server without a GET stream: %d %s", got.code, got.body)
	}
	status = http.StatusNotFound
	if got := mcpDo(t, r, "GET", "crm", "", h); got.code != 404 {
		t.Fatalf("expired session: %d %s", got.code, got.body)
	}
	_, _, before := srv.last()
	if got := mcpDo(t, r, "POST", "crm", echoCall, h); got.code != 404 {
		t.Fatalf("a session the server dropped must be forgotten: %d %s", got.code, got.body)
	}
	if _, _, after := srv.last(); after != before {
		t.Fatal("the forgotten session still reached the server")
	}
}

// A listening stream never ends by itself: it must not hold up shutdown, and it uses a stream slot.
func TestMCPListeningStreamRespectsTheStreamCapAndDrain(t *testing.T) {
	srv := &legacyServer{get: func(w http.ResponseWriter, r *http.Request) {
		sseStart(w)(": open\n\n")
		<-r.Context().Done()
	}}
	r, h := legacyRig(t, srv, func(c *config.Config) {
		c.Agents[0].Limits.ConcurrentStreams = 1
		c.Limits.DrainTimeout = 20 * time.Second
	})
	open := func(ctx context.Context) (*http.Response, error) {
		req, _ := http.NewRequestWithContext(ctx, "GET", r.dataURL+"/mcp/crm", nil)
		req.Header.Set("Authorization", "Bearer "+r.key)
		req.Header.Set("Accept", "text/event-stream")
		for k, v := range h {
			req.Header.Set(k, v)
		}
		return http.DefaultClient.Do(req)
	}
	first, err := open(context.Background())
	if err != nil || first.StatusCode != 200 {
		t.Fatalf("%v %v", first, err)
	}
	defer first.Body.Close()
	br := bufio.NewReader(first.Body)
	if line, _ := br.ReadString('\n'); line != ": open\n" {
		t.Fatalf("first line %q", line)
	}
	second, err := open(context.Background())
	if err != nil || second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second stream: %v %v", second, err)
	}
	second.Body.Close()
	start := time.Now()
	r.cancel() // shut the gateway down
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown waited for a listening stream")
	}
	t.Logf("drained in %v", time.Since(start))
}
