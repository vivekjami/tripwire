package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/vivekjami/tripwire/internal/config"
)

// tokenSource implements the OAuth 2.0 client-credentials grant for an upstream
// (MCP authorization, RFC 6749 §4.4 with the RFC 8707 resource indicator). The
// gateway presents ITS OWN access token to the server; the agent's token is never
// forwarded (no passthrough). Tokens are cached until shortly before they expire;
// concurrent callers share one refresh.
type tokenSource struct {
	cfg    config.OAuth
	secret func() (string, error)
	hc     *http.Client
	now    func() time.Time

	mu      sync.Mutex
	tok     string
	expires time.Time
	refresh chan struct{} // closed when the in-flight refresh ends
	lastErr error
}

const (
	tokenSkew       = 30 * time.Second
	maxTokenBody    = 64 << 10
	defaultLifetime = 5 * time.Minute // when the server omits expires_in
)

func newTokenSource(c config.OAuth) (*tokenSource, error) {
	u, err := url.Parse(c.TokenURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("oauth: bad token_url %q", c.TokenURL)
	}
	ts := &tokenSource{cfg: c, now: time.Now, hc: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, DisableCompression: true}}}
	ts.secret = func() (string, error) {
		b, err := os.ReadFile(c.ClientSecretFile) //nolint:gosec // operator-supplied secret path
		if err != nil {
			return "", fmt.Errorf("oauth: client secret: %w", err)
		}
		s := strings.TrimSpace(string(b))
		if s == "" || strings.ContainsAny(s, "\r\n") {
			return "", errors.New("oauth: client secret file is empty or multi-line")
		}
		return s, nil
	}
	if _, err := ts.secret(); err != nil { // fail at startup, not on the first request
		return nil, err
	}
	return ts, nil
}

// Token returns a valid access token, refreshing when needed.
func (t *tokenSource) Token(ctx context.Context) (string, error) {
	for {
		t.mu.Lock()
		if t.tok != "" && t.now().Before(t.expires.Add(-tokenSkew)) {
			tok := t.tok
			t.mu.Unlock()
			return tok, nil
		}
		if t.refresh != nil { // someone else is refreshing: wait for them
			ch := t.refresh
			t.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		ch := make(chan struct{})
		t.refresh = ch
		t.mu.Unlock()

		tok, exp, err := t.fetch(ctx)

		t.mu.Lock()
		t.refresh = nil
		t.lastErr = err
		if err == nil {
			t.tok, t.expires = tok, exp
		}
		t.mu.Unlock()
		close(ch)
		if err != nil {
			return "", err
		}
		return tok, nil
	}
}

func (t *tokenSource) fetch(ctx context.Context) (string, time.Time, error) {
	secret, err := t.secret()
	if err != nil {
		return "", time.Time{}, err
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if t.cfg.Scope != "" {
		form.Set("scope", t.cfg.Scope)
	}
	if t.cfg.Resource != "" {
		form.Set("resource", t.cfg.Resource) // RFC 8707: bind the token to this server (audience)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(t.cfg.ClientID), url.QueryEscape(secret)) // RFC 6749 §2.3.1
	resp, err := t.hc.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("oauth: token request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenBody))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("oauth: token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("oauth: token endpoint answered %d", resp.StatusCode) // never echo the body
	}
	var tr struct {
		AccessToken string          `json:"access_token"`
		TokenType   string          `json:"token_type"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
	}
	if json.Unmarshal(body, &tr) != nil || tr.AccessToken == "" || strings.ContainsAny(tr.AccessToken, " \r\n") {
		return "", time.Time{}, errors.New("oauth: token response is not a usable access token")
	}
	if tr.TokenType != "" && !strings.EqualFold(tr.TokenType, "bearer") {
		return "", time.Time{}, fmt.Errorf("oauth: unsupported token_type %q", tr.TokenType)
	}
	life := defaultLifetime
	if len(tr.ExpiresIn) > 0 {
		var secs float64
		if json.Unmarshal(tr.ExpiresIn, &secs) == nil && secs > 0 && secs < 24*3600*7 {
			life = time.Duration(secs * float64(time.Second))
		}
	}
	return tr.AccessToken, t.now().Add(life), nil
}
