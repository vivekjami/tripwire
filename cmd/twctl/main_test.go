package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
