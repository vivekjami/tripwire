package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/vivekjami/tripwire/internal/lineage"
)

func TestApprovalsCommands(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/admin/approvals" {
			w.Write([]byte(`{"pending":[{"approval_id":"apr_1","agent":"bot","tool":"crm/send","class":"PCI.PAN","rule":"trifecta","expires":"soon"}]}`))
			return
		}
		w.Write([]byte(`{"state":"approved"}`))
	}))
	defer srv.Close()
	var out, errb bytes.Buffer
	if code := run([]string{"-admin", srv.URL, "-token", "tok", "approvals", "list"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "apr_1") || !strings.Contains(out.String(), "trifecta") {
		t.Fatalf("list: %d %q %q", code, out.String(), errb.String())
	}
	out.Reset()
	if code := run([]string{"-admin", srv.URL, "-token", "tok", "-why", "ok", "approvals", "approve", "apr_1"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "approved") {
		t.Fatalf("approve: %d %q %q", code, out.String(), errb.String())
	}
	if code := run([]string{"-admin", srv.URL, "-token", "bad", "approvals", "list"}, &out, &errb); code != 1 {
		t.Fatalf("a bad token must fail: %d", code)
	}
	if code := run([]string{"approvals"}, &out, &errb); code != 2 {
		t.Fatalf("usage: %d", code)
	}
}

func TestLineageCommandsAgainstAStandInServer(t *testing.T) {
	var gotParams []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		gotParams = append(gotParams, q.Get("param_tenant")+"|"+q.Get("param_tools")+"|"+q.Get("param_session"))
		w.Write([]byte(`{"from_tool":"crm","to_tool":"email","tier":"external","edge_kind":"exact","action":"redact","data_class":"PCI.PAN","flows":3,"sessions":2,"last_ts":"2026-12-02 05:00:00.000"}` + "\n"))
	}))
	defer srv.Close()
	var out, errb bytes.Buffer
	if code := run([]string{"lineage", "forward", "-ch", srv.URL, "-tenant", "acme", "-tool", "crm", "-depth", "1", "-explain"}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "email") || !strings.Contains(out.String(), "exact: the same fingerprint") {
		t.Fatalf("forward: %d %q %q", code, out.String(), errb.String())
	}
	out.Reset()
	if code := run([]string{"lineage", "exfil", "-ch", srv.URL, "-tenant", "acme", "-json"}, &out, &errb); code != 0 || !strings.Contains(out.String(), `"to_tool": "email"`) {
		t.Fatalf("exfil json: %d %q", code, out.String())
	}
	if code := run([]string{"lineage", "session", "-ch", srv.URL, "-tenant", "acme", "-session", "s1"}, &out, &errb); code != 0 {
		t.Fatalf("session: %d %q", code, errb.String())
	}
	if code := run([]string{"lineage", "forward", "-ch", srv.URL, "-tool", "crm"}, &out, &errb); code != 2 {
		t.Fatalf("a missing tenant must be refused: %d", code)
	}
	if code := run([]string{"lineage", "tag", "-ch", srv.URL, "-tenant", "acme", "-tag", "nothex"}, &out, &errb); code != 2 {
		t.Fatalf("a bad tag must be refused: %d", code)
	}
	if !strings.HasPrefix(gotParams[0], "acme|[\"crm\"]|") {
		t.Fatalf("parameters: %v", gotParams)
	}
}

func TestForgetRetiresAnEpoch(t *testing.T) {
	dir := t.TempDir()
	master := dir + "/m"
	os.WriteFile(master, bytes.Repeat([]byte{3}, 32), 0o600)
	kr, _ := lineage.OpenKeyring(bytes.Repeat([]byte{3}, 32), dir+"/kr.json")
	kr.CurrentEpoch("acme")
	var out, errb bytes.Buffer
	if code := run([]string{"lineage", "forget", "-tenant", "acme", "-epoch", "1", "-keyring", dir + "/kr.json", "-master-key-file", master}, &out, &errb); code != 0 {
		t.Fatalf("%d %q", code, errb.String())
	}
	kr2, _ := lineage.OpenKeyring(bytes.Repeat([]byte{3}, 32), dir+"/kr.json")
	if _, err := kr2.Key("acme", 1); err != lineage.ErrRetired {
		t.Fatalf("epoch 1 still derives: %v", err)
	}
}
