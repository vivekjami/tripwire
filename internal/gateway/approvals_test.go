package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/config"
)

const approvalPolicy = `version: 1
rules:
  - {id: ssn-needs-approval, match: {class: GOV.US_SSN, direction: [to_tool], min_confidence: 90}, action: require_approval}
`

const ssnArgs = `{"note":"ssn 123-45-6789 for the filing"}`

func withApprovals(t *testing.T) func(*config.Config) {
	sum := sha256.Sum256([]byte("alice-secret"))
	return func(c *config.Config) {
		c.Policy.File = withPolicyFile(t, approvalPolicy)
		c.Inspect.Approvals = config.Approvals{Enabled: true, PendingTTL: time.Minute, GrantTTL: time.Minute,
			Approvers: []config.Approver{{Name: "alice", TokenSHA256: hex.EncodeToString(sum[:])}}}
	}
}

func admin(t *testing.T, r *rig, method, path, token, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, r.admURL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func approvalID(t *testing.T, body string) string {
	t.Helper()
	var e struct {
		Error struct {
			Code int `json:"code"`
			Data struct {
				ID string `json:"approval_id"`
			} `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil || e.Error.Code != CodeApprovalRequired || e.Error.Data.ID == "" {
		t.Fatalf("not an approval-required error: %s (%v)", body, err)
	}
	return e.Error.Data.ID
}

func TestRequireApprovalRetryWithGrant(t *testing.T) {
	r, seen := echoServer(t, `{"content":[],"isError":false}`, []string{"crm/*"}, withApprovals(t))
	call := func(args string, hdr map[string]string) mcpResp {
		return mcpDo(t, r, "POST", "crm", callBody("file_return", args), mergeH(s2026("tools/call", "file_return"), hdr))
	}
	// 1. denied, with an approval id the agent can show a human
	first := call(ssnArgs, nil)
	if first.code != 403 {
		t.Fatalf("%d %s", first.code, first.body)
	}
	id := approvalID(t, first.body)
	if s := seen.Load(); s != nil {
		t.Fatalf("a call waiting for approval reached the tool: %v", s)
	}
	// 2. an unapproved grant does not work
	if got := call(ssnArgs, map[string]string{"X-Tripwire-Grant": id}); got.code != 403 || !strings.Contains(got.body, "not approved") {
		t.Fatalf("a pending request was usable: %d %s", got.code, got.body)
	}
	// 3. only an authenticated approver can approve
	if code, _ := admin(t, r, "POST", "/admin/approvals/"+id+"/approve", "", `{}`); code != 401 {
		t.Fatalf("anonymous approve: %d", code)
	}
	if code, _ := admin(t, r, "POST", "/admin/approvals/"+id+"/approve", "wrong", `{}`); code != 401 {
		t.Fatalf("wrong token approve: %d", code)
	}
	if code, body := admin(t, r, "GET", "/admin/approvals", "alice-secret", ""); code != 200 || !strings.Contains(body, id) {
		t.Fatalf("pending list: %d %s", code, body)
	}
	if code, body := admin(t, r, "POST", "/admin/approvals/"+id+"/approve", "alice-secret", `{"justification":"customer asked"}`); code != 200 || !strings.Contains(body, `"approver":"alice"`) {
		t.Fatalf("approve: %d %s", code, body)
	}
	// 4. TOCTOU: altered arguments are refused, and do not burn the grant
	if got := call(`{"note":"ssn 123-45-6789 for the filing (different)"}`, map[string]string{"X-Tripwire-Grant": id}); got.code != 403 || !strings.Contains(got.body, "different call") {
		t.Fatalf("altered call accepted: %d %s", got.code, got.body)
	}
	// 5. the identical retry passes once; the SSN still reaches the tool (a human approved sending it)
	ok := call(ssnArgs, map[string]string{"X-Tripwire-Grant": id})
	if ok.code != 200 || !strings.Contains(seen.Load().(string), "123-45-6789") {
		t.Fatalf("approved retry: %d %s / %v", ok.code, ok.body, seen.Load())
	}
	// 6. one-time
	if got := call(ssnArgs, map[string]string{"X-Tripwire-Grant": id}); got.code != 403 || !strings.Contains(got.body, "already used") {
		t.Fatalf("a grant was reused: %d %s", got.code, got.body)
	}
	// a harmless call is unaffected
	if got := call(`{"note":"nothing sensitive"}`, nil); got.code != 200 {
		t.Fatalf("ordinary call: %d %s", got.code, got.body)
	}
}

func TestRequireApprovalDeniesWhenTheServiceIsDownOrOff(t *testing.T) {
	r, seen := echoServer(t, `{"content":[],"isError":false}`, []string{"crm/*"}, withApprovals(t))
	r.s.insp.appr.store.SetDown(true)
	got := mcpDo(t, r, "POST", "crm", callBody("file_return", ssnArgs), s2026("tools/call", "file_return"))
	if got.code != 403 || seen.Load() != nil || strings.Contains(got.body, "approval_id") {
		t.Fatalf("service down must deny: %d %s", got.code, got.body)
	}
	// approvals not enabled at all: a require_approval rule is a plain deny
	r2, seen2 := echoServer(t, `{"content":[],"isError":false}`, []string{"crm/*"}, func(c *config.Config) { c.Policy.File = withPolicyFile(t, approvalPolicy) })
	got = mcpDo(t, r2, "POST", "crm", callBody("file_return", ssnArgs), s2026("tools/call", "file_return"))
	if got.code != 403 || seen2.Load() != nil {
		t.Fatalf("approvals off must deny: %d %s", got.code, got.body)
	}
}

func TestDeniedRequestCannotBeUsed(t *testing.T) {
	r, seen := echoServer(t, `{"content":[],"isError":false}`, []string{"crm/*"}, withApprovals(t))
	first := mcpDo(t, r, "POST", "crm", callBody("file_return", ssnArgs), s2026("tools/call", "file_return"))
	id := approvalID(t, first.body)
	if code, _ := admin(t, r, "POST", "/admin/approvals/"+id+"/deny", "alice-secret", `{"justification":"no"}`); code != 200 {
		t.Fatalf("deny: %d", code)
	}
	got := mcpDo(t, r, "POST", "crm", callBody("file_return", ssnArgs), mergeH(s2026("tools/call", "file_return"), map[string]string{"X-Tripwire-Grant": id}))
	if got.code != 403 || seen.Load() != nil {
		t.Fatalf("denied request was used: %d %s", got.code, got.body)
	}
}
