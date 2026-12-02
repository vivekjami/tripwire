package gateway

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/vivekjami/tripwire/internal/auth"
	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/policy"
	"github.com/vivekjami/tripwire/internal/vault"
)

// sessionID is the scope of tokens and (later) lineage: the X-Tripwire-Session header, else the MCP
// session id, else the agent. It is an interim until the session manager (WP4.1) resolves it from
// message history.
func sessionID(r *http.Request, ag *auth.Agent) string {
	if v := r.Header.Get("X-Tripwire-Session"); v != "" && len(v) <= 128 {
		return v
	}
	if v := r.Header.Get("Mcp-Session-Id"); v != "" && len(v) <= 128 {
		return v
	}
	return "agent:" + ag.ID
}

func newVault(c config.Vault, reg prometheus.Registerer) (*vault.Vault, error) {
	var v *vault.Vault
	if c.Enabled {
		b, err := os.ReadFile(c.MasterKeyFile) //nolint:gosec // operator-supplied path
		if err != nil {
			return nil, fmt.Errorf("inspect.vault.master_key_file: %w", err)
		}
		if t := strings.TrimSpace(string(b)); len(t) >= 64 {
			if raw, err := hex.DecodeString(t); err == nil {
				b = raw
			}
		}
		opt := vault.Options{TTL: c.TTL, MaxPerSession: c.MaxPerSession}
		if v, err = vault.New(b, opt); err != nil {
			return nil, fmt.Errorf("inspect.vault: %w", err)
		}
	}
	stat := func(f func(vault.Stats) int64) func() float64 {
		return func() float64 {
			if v == nil {
				return 0
			}
			return float64(f(v.Stats()))
		}
	}
	reg.MustRegister(
		prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "tw_vault_fallback_total", Help: "Tokenize decisions that fell back to redaction because the vault was down or full."}, stat(func(s vault.Stats) int64 { return s.Fallback })),
		prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "tw_token_unknown_total", Help: "Tokens presented that the vault does not know or that belong to another session (a spike is an enumeration or injection signal)."}, stat(func(s vault.Stats) int64 { return s.Unknown })),
		prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "tw_tokens_issued_total", Help: "Tokens issued by the vault."}, stat(func(s vault.Stats) int64 { return s.Issued })),
		prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "tw_tokens_revealed_total", Help: "Tokens replaced by their real value at tool egress."}, stat(func(s vault.Stats) int64 { return s.Revealed })),
	)
	if v != nil {
		go func() { // expire entries (and zero them) even when nothing is looked up
			for range time.Tick(time.Minute) {
				v.Sweep()
			}
		}()
	}
	return v, nil
}

// tokenizer returns the span tokenizer for one tenant and session, or nil without a vault.
func (in *inspection) tokenizer(tenant, session string) func(detect.Class, []byte) ([]byte, bool) {
	if in.vault == nil {
		return nil
	}
	return func(c detect.Class, value []byte) ([]byte, bool) {
		tok, err := in.vault.Tokenize(tenant, session, c.String(), value)
		if err != nil {
			return nil, false // the caller redacts: tokenize never falls back to letting a value through
		}
		return []byte(tok), true
	}
}

// detokenize replaces authorized tokens in a tool call's arguments with their real values. A token is
// replaced only if the vault knows it for this tenant and session AND the policy lets this tool receive
// that class. Everything else stays a token. It returns the new body and how many were replaced.
func (in *inspection) detokenize(body []byte, tool string, snap *policy.Snapshot, ag *auth.Agent, session string) ([]byte, int) {
	if in.vault == nil {
		return body, 0
	}
	at := bytes.Index(body, []byte(`"arguments"`))
	if at < 0 {
		return body, 0
	}
	toks := vault.Find(body[at:])
	if len(toks) == 0 {
		return body, 0
	}
	var out []byte
	last, n := 0, 0
	for _, t := range toks {
		s, e := at+t[0], at+t[1]
		class, err := in.vault.Class(ag.Tenant, session, string(body[s:e]))
		if err != nil {
			continue // unknown or foreign: counted by the vault, left as it is
		}
		if c, ok := detect.ClassByName(class); !ok || !snap.CanDetokenize(c, tool) {
			in.detok.WithLabelValues("denied").Inc()
			continue // the value is not even decrypted for a tool that may not have it
		}
		val, _, err := in.vault.Detokenize(ag.Tenant, session, string(body[s:e]))
		if err != nil {
			continue
		}
		esc, _ := json.Marshal(string(val))
		out = append(out, body[last:s]...)
		out = append(out, esc[1:len(esc)-1]...)
		last = e
		n++
		in.detok.WithLabelValues("revealed").Inc()
	}
	if n == 0 {
		return body, 0
	}
	return append(out, body[last:]...), n
}
