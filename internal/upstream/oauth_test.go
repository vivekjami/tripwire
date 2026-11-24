package upstream

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/config"
)

func oauthRig(t *testing.T, expiresIn string) (*Client, *atomic.Int64, *httptest.Server, *sync.Map) {
	t.Helper()
	var issued atomic.Int64
	seen := &sync.Map{}
	tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		n := issued.Add(1)
		seen.Store("grant", r.PostForm.Get("grant_type"))
		seen.Store("resource", r.PostForm.Get("resource"))
		seen.Store("scope", r.PostForm.Get("scope"))
		seen.Store("auth", r.Header.Get("Authorization"))
		time.Sleep(20 * time.Millisecond) // widen the single-flight window
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"access_token":"brokered-` + string(rune('0'+n)) + `","token_type":"Bearer","expires_in":` + expiresIn + `}`))
	}))
	t.Cleanup(tok.Close)
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("Authorization"))
		w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("s3cret\n"), 0o600)
	c, err := New("mcp:x", config.Upstream{URL: srv.URL, OAuth: &config.OAuth{TokenURL: tok.URL, ClientID: "gw", ClientSecretFile: secret, Scope: "tools.read", Resource: "https://mcp.example/"}}, "t")
	if err != nil {
		t.Fatal(err)
	}
	seen.Store("server", &got)
	return c, &issued, tok, seen
}

func call(t *testing.T, c *Client) string {
	t.Helper()
	resp, err := c.Do(context.Background(), Request{Method: "POST", Path: "/", Body: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Request.Header.Get("Authorization")
}

func TestOAuthClientCredentialsGrant(t *testing.T) {
	c, issued, _, seen := oauthRig(t, "3600")
	if got := call(t, c); got != "Bearer brokered-1" {
		t.Fatalf("upstream saw %q", got)
	}
	for k, want := range map[string]string{"grant": "client_credentials", "resource": "https://mcp.example/", "scope": "tools.read"} {
		if v, _ := seen.Load(k); v != want {
			t.Errorf("%s = %v, want %q", k, v, want)
		}
	}
	v, _ := seen.Load("auth")
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(v.(string), "Basic "))
	if string(raw) != "gw:s3cret" {
		t.Errorf("client authentication: %q", raw)
	}
	call(t, c)
	call(t, c)
	if issued.Load() != 1 {
		t.Fatalf("token was fetched %d times; it must be cached", issued.Load())
	}
}

func TestOAuthTokenRefreshesBeforeExpiryAndSingleFlights(t *testing.T) {
	c, issued, _, _ := oauthRig(t, "31") // 31 s lifetime minus the 30 s skew: valid for ~1 s
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); call(t, c) }()
	}
	wg.Wait()
	if issued.Load() != 1 {
		t.Fatalf("20 concurrent first calls fetched %d tokens", issued.Load())
	}
	time.Sleep(1100 * time.Millisecond)
	if got := call(t, c); got != "Bearer brokered-2" {
		t.Fatalf("expired token was reused: %q", got)
	}
}

func TestOAuthFailureIsNotSentAndNeverEchoesTheBody(t *testing.T) {
	tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte(`{"error":"invalid_client","detail":"secret-detail-xyz"}`))
	}))
	defer tok.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("request reached the server without a token") }))
	defer srv.Close()
	secret := filepath.Join(t.TempDir(), "s")
	os.WriteFile(secret, []byte("x"), 0o600)
	c, err := New("mcp:x", config.Upstream{URL: srv.URL, OAuth: &config.OAuth{TokenURL: tok.URL, ClientID: "gw", ClientSecretFile: secret}}, "t")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Do(context.Background(), Request{Method: "POST", Path: "/", Body: []byte("{}")})
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "secret-detail") {
		t.Fatalf("error %v", err)
	}
	if !strings.Contains(err.Error(), ErrNotSent.Error()) {
		t.Fatalf("a token failure must classify as not-sent: %v", err)
	}
}

func TestOAuthConfigIsValidatedAtStartup(t *testing.T) {
	if _, err := New("x", config.Upstream{URL: "http://127.0.0.1:1", OAuth: &config.OAuth{TokenURL: "ftp://x", ClientID: "a", ClientSecretFile: "/nonexistent"}}, "t"); err == nil {
		t.Fatal("bad token_url accepted")
	}
	if _, err := New("x", config.Upstream{URL: "http://127.0.0.1:1", OAuth: &config.OAuth{TokenURL: "https://x/token", ClientID: "a", ClientSecretFile: "/nonexistent"}}, "t"); err == nil {
		t.Fatal("missing secret file accepted")
	}
}
