package query

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSavedQueriesAreStructurallySound(t *testing.T) {
	if err := Check(); err != nil {
		t.Fatal(err)
	}
	for name, sql := range Queries {
		if strings.Contains(sql, "'") && strings.Contains(strings.ToLower(sql), "tenant_id = '") {
			t.Errorf("%s: a tenant is pasted into the SQL instead of passed as a parameter", name)
		}
		if !strings.Contains(sql, "{tenant:String}") {
			t.Errorf("%s is not scoped to a tenant", name)
		}
	}
}

// fakeCH answers the edge queries from a small graph: crm -> email (external), crm -> notes, notes -> wiki.
func fakeCH(t *testing.T, requests *[]string) *httptest.Server {
	graph := map[string][]map[string]any{
		"crm":   {{"from_tool": "crm", "to_tool": "email", "tier": "external", "edge_kind": "exact", "action": "redact", "data_class": "PCI.PAN", "flows": 3, "sessions": 2}, {"from_tool": "crm", "to_tool": "notes", "tier": "internal", "edge_kind": "exact", "action": "allow", "data_class": "PII.CONTACT.EMAIL", "flows": 1, "sessions": 1}},
		"notes": {{"from_tool": "notes", "to_tool": "wiki", "tier": "internal", "edge_kind": "unknown_source", "action": "allow", "data_class": "PII.CONTACT.EMAIL", "flows": 1, "sessions": 1}},
		"email": nil, "wiki": nil,
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var tools []string
		_ = json.Unmarshal([]byte(r.URL.Query().Get("param_tools")), &tools)
		*requests = append(*requests, string(body[:min(40, len(body))])+" tools="+strings.Join(tools, ","))
		if r.URL.Query().Get("param_tenant") != "acme" {
			http.Error(w, "missing tenant", 400)
			return
		}
		for _, tool := range tools {
			for _, row := range graph[tool] {
				b, _ := json.Marshal(row)
				w.Write(append(b, '\n'))
			}
		}
	}))
}

func TestForwardWalkIsBoundedAndExpandsEachToolOnce(t *testing.T) {
	var reqs []string
	srv := fakeCH(t, &reqs)
	defer srv.Close()
	c := &Client{URL: srv.URL}
	sc := Scope{Tenant: "acme", Since: time.Now().Add(-time.Hour)}
	edges, err := c.Walk(context.Background(), sc, []string{"crm"}, true, 1)
	if err != nil || len(edges) != 2 || edges[0].Depth != 1 {
		t.Fatalf("depth 1: %+v %v", edges, err)
	}
	edges, err = c.Walk(context.Background(), sc, []string{"crm"}, true, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 3 {
		t.Fatalf("depth 3 should reach crm->email, crm->notes, notes->wiki: %+v", edges)
	}
	last := edges[len(edges)-1]
	if last.From != "notes" || last.To != "wiki" || last.Kind != "unknown_source" || last.Depth != 2 {
		t.Fatalf("%+v", last)
	}
	if !strings.Contains(Explain(last.Kind), "never saw it enter") {
		t.Fatal("an inferred edge must be explained as inferred")
	}
	if _, err := c.Walk(context.Background(), sc, []string{"crm"}, true, 99); err == nil {
		t.Fatal("an unbounded depth was accepted")
	}
	// a tenant is always sent, as a parameter, never in the SQL text
	for _, r := range reqs {
		if strings.Contains(r, "acme") {
			t.Fatalf("the tenant appears in the SQL text: %q", r)
		}
	}
}

func TestErrorsFromTheServerAreReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "Code: 60. DB::Exception: no table", 500) }))
	defer srv.Close()
	_, err := (&Client{URL: srv.URL}).Do(context.Background(), Queries["exfil"], Scope{Tenant: "t"}.params())
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("%v", err)
	}
}
