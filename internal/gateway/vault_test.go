package gateway

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/vault"
)

const tokenizePolicy = `version: 1
rules:
  - {id: tok, match: {class: PCI.PAN, direction: [from_tool, from_model]}, action: tokenize, detokenize_for: ["pay_*"]}
  - {id: red, match: {class: PCI.PAN, direction: [to_tool, to_model]}, action: redact}
`

func withVault(t *testing.T, policy string) func(*config.Config) {
	key := filepath.Join(t.TempDir(), "vault.key")
	if err := os.WriteFile(key, bytes.Repeat([]byte{9}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	return func(c *config.Config) {
		c.Policy.File = withPolicyFile(t, policy)
		c.Inspect.Vault = config.Vault{Enabled: true, MasterKeyFile: key}
	}
}

func tokenIn(t *testing.T, s string) string {
	t.Helper()
	f := vault.Find([]byte(s))
	if len(f) == 0 {
		t.Fatalf("no token in %s", s)
	}
	return s[f[0][0]:f[0][1]]
}

// The model sees a token; a tool cleared for the class receives the real value; any other tool, and any
// other session, receive the token.
func TestTokenizeRoundTripThroughMCP(t *testing.T) {
	result := `{"content":[{"type":"text","text":"card on file ` + panText + `"}],"isError":false}`
	r, seen := echoServer(t, result, []string{"crm/*"}, withVault(t, tokenizePolicy))
	call := func(tool, args string, hdr map[string]string) mcpResp {
		return mcpDo(t, r, "POST", "crm", callBody(tool, args), mergeH(s2026("tools/call", tool), hdr))
	}
	// 1. the tool result is tokenized for the model
	first := call("lookup", `{"id":"c17"}`, nil)
	if first.code != 200 || strings.Contains(first.body, "4111") {
		t.Fatalf("PAN reached the model: %d %s", first.code, first.body)
	}
	tok := tokenIn(t, first.body)
	if !strings.HasPrefix(tok, "tw_kp_") {
		t.Fatalf("token %q", tok)
	}
	// determinism: the same value comes back as the same token
	if again := call("lookup", `{"id":"c17"}`, nil); tokenIn(t, again.body) != tok {
		t.Fatalf("token changed between calls: %s vs %s", tokenIn(t, again.body), tok)
	}
	// 2. an authorized tool receives the real value
	call("pay_charge", `{"card":"`+tok+`","amount":5}`, nil)
	if got := seen.Load().(string); !strings.Contains(got, "4111 1111 1111 1111") || strings.Contains(got, tok) {
		t.Fatalf("authorized tool did not receive the real value: %s", got)
	}
	// 3. an unauthorized tool receives the token
	call("send_email", `{"body":"charge `+tok+`"}`, nil)
	if got := seen.Load().(string); strings.Contains(got, "4111") || !strings.Contains(got, tok) {
		t.Fatalf("unauthorized tool saw %s", got)
	}
	// 4. another session cannot redeem the token
	call("pay_charge", `{"card":"`+tok+`"}`, map[string]string{"X-Tripwire-Session": "someone-else"})
	if got := seen.Load().(string); strings.Contains(got, "4111") {
		t.Fatalf("a token was redeemed from another session: %s", got)
	}
	// 5. a raw card number sent to a tool is still redacted (the tool-direction rule), authorized or not
	call("pay_charge", `{"card":"`+panText+`"}`, nil)
	if got := seen.Load().(string); strings.Contains(got, "4111") {
		t.Fatalf("a raw PAN reached the tool: %s", got)
	}
	st := r.s.insp.vault.Stats()
	if st.Revealed != 1 || st.Unknown < 1 {
		t.Fatalf("vault counters %+v", st)
	}
}

// With the vault down a tokenize rule redacts: the value never gets through.
func TestVaultDownFallsBackToRedaction(t *testing.T) {
	result := `{"content":[{"type":"text","text":"card ` + panText + `"}],"isError":false}`
	r, _ := echoServer(t, result, []string{"crm/*"}, withVault(t, tokenizePolicy))
	r.s.insp.vault.SetDown(true)
	got := mcpDo(t, r, "POST", "crm", callBody("lookup", `{}`), s2026("tools/call", "lookup"))
	if strings.Contains(got.body, "4111") || !strings.Contains(got.body, "[REDACTED:PCI.PAN]") {
		t.Fatalf("down vault did not fall back to redaction: %s", got.body)
	}
	if r.s.insp.vault.Stats().Fallback < 1 {
		t.Fatal("fallback not counted")
	}
}

// Without a vault configured a tokenize rule redacts as well.
func TestTokenizeWithoutAVaultRedacts(t *testing.T) {
	result := `{"content":[{"type":"text","text":"card ` + panText + `"}],"isError":false}`
	r, _ := echoServer(t, result, []string{"crm/*"}, func(c *config.Config) { c.Policy.File = withPolicyFile(t, tokenizePolicy) })
	got := mcpDo(t, r, "POST", "crm", callBody("lookup", `{}`), s2026("tools/call", "lookup"))
	if strings.Contains(got.body, "4111") || !strings.Contains(got.body, "[REDACTED:PCI.PAN]") {
		t.Fatalf("expected redaction without a vault: %s", got.body)
	}
}
