package gateway

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/groundtruth"
	"github.com/vivekjami/tripwire/internal/mock"
)

const panText = "4111 1111 1111 1111"

func withPolicy(t *testing.T, yaml string) func(*config.Config) {
	p := withPolicyFile(t, yaml)
	return func(c *config.Config) { c.Policy.File = p }
}

func withPolicyFile(t *testing.T, yaml string) string {
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const redactPolicy = "version: 1\nrules:\n  - {id: r, match: {class: \"*\", min_confidence: 50}, action: redact}\n"
const blockSecretsPolicy = "version: 1\nrules:\n  - {id: no-secrets, match: {class: \"SECRET.*\", direction: [from_model, to_model]}, action: block}\n  - {id: pan, match: {class: PCI.PAN}, action: redact}\n"

func chatBody(content string) string {
	return `{"model":"gpt-4o","messages":[{"role":"user","content":` + jstr(content) + `}]}`
}

func TestRequestIsRedactedBeforeItReachesTheUpstream(t *testing.T) {
	r, rec := startAPI(t, mockUpstream(), nil)
	resp, body := post(t, r, chatBody("my card is "+panText+" and key AKIAIOSFODNN7EXAMPLE"), nil)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	_, _, got := rec.snapshot()
	for _, leak := range []string{"4111", "AKIAIOSFODNN7EXAMPLE"} {
		if strings.Contains(string(got), leak) {
			t.Fatalf("%q reached the upstream: %s", leak, got)
		}
	}
	if !strings.Contains(string(got), "[REDACTED:PCI.PAN]") || !strings.Contains(string(got), "[REDACTED:SECRET.AWS_ACCESS_KEY]") {
		t.Fatalf("expected placeholders in the forwarded request: %s", got)
	}
	if !json.Valid(got) {
		t.Fatal("forwarded request is not valid JSON")
	}
}

func TestBlockedRequestNeverReachesTheUpstreamAndNeverEchoesTheValue(t *testing.T) {
	r, rec := startAPI(t, mockUpstream(), withPolicy(t, blockSecretsPolicy))
	resp, body := post(t, r, chatBody("here: AKIAIOSFODNN7EXAMPLE"), nil)
	if resp.StatusCode != 403 || rec.hits.Load() != 0 {
		t.Fatalf("status %d hits %d", resp.StatusCode, rec.hits.Load())
	}
	for _, must := range []string{"tripwire_blocked", "SECRET.AWS_ACCESS_KEY", "no-secrets", "req_"} {
		if !strings.Contains(body, must) {
			t.Errorf("error body lacks %q: %s", must, body)
		}
	}
	if strings.Contains(body, "AKIA") {
		t.Fatalf("the blocked value was echoed: %s", body)
	}
	if !json.Valid([]byte(body)) {
		t.Fatalf("body is not JSON: %s", body)
	}
}

func TestNonStreamResponseIsRedactedAndLengthIsRecomputed(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"x","choices":[{"index":0,"message":{"role":"assistant","content":"sure: `+panText+` ok"},"finish_reason":"stop"}],"usage":{"total_tokens":9}}`)
	})
	r, _ := startAPI(t, up, nil)
	resp, body := post(t, r, chatBody("hello"), nil)
	if resp.StatusCode != 200 || strings.Contains(body, "4111") || !strings.Contains(body, "[REDACTED:PCI.PAN]") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Length") != fmt.Sprint(len(body)) {
		t.Fatalf("Content-Length %q for a %d-byte body", resp.Header.Get("Content-Length"), len(body))
	}
	if !strings.Contains(body, `"usage":{"total_tokens":9}`) {
		t.Fatalf("unrelated fields changed: %s", body)
	}
}

func TestBlockedResponseIsNotDelivered(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"the key is AKIAIOSFODNN7EXAMPLE"}}]}`)
	})
	r, _ := startAPI(t, up, withPolicy(t, blockSecretsPolicy))
	resp, body := post(t, r, chatBody("hello"), nil)
	if resp.StatusCode != 403 || strings.Contains(body, "AKIA") || !strings.Contains(body, "tripwire_blocked_response") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func sseJSON(content string) string {
	return "data: " + chunkJSON(0, content) + "\n\n"
}

func streamContent(body string) string {
	var sb strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "data: {") {
			var c struct {
				Choices []struct{ Delta struct{ Content *string } }
			}
			if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &c) == nil && len(c.Choices) > 0 && c.Choices[0].Delta.Content != nil {
				sb.WriteString(*c.Choices[0].Delta.Content)
			}
		}
	}
	return sb.String()
}

func TestStreamedCardNumberSplitAcrossEventsIsRedacted(t *testing.T) {
	pieces := []string{sseJSON("Your card "), sseJSON("is 4111 11"), sseJSON("11 1111 11"), sseJSON("11, thanks."), "data: [DONE]\n\n"}
	r, _ := startAPI(t, sseUpstream(pieces, 5*time.Millisecond, nil), nil)
	body := readAll(streamPost(t, r, streamReq))
	if got := streamContent(body); got != "Your card is [REDACTED:PCI.PAN], thanks." {
		t.Fatalf("client text %q\nraw: %s", got, body)
	}
	if strings.Contains(body, "4111") || strings.Contains(body, "1111") {
		t.Fatalf("card digits reached the client: %s", body)
	}
	if !strings.HasSuffix(body, "data: [DONE]\n\n") {
		t.Fatal("stream must end with [DONE]")
	}
}

func TestStreamedKeepAliveEventAndIDsSurviveRewriting(t *testing.T) {
	pieces := []string{": keepalive\n\n", "event: delta\nid: 7\ndata: " + chunkJSON(0, "card "+panText) + "\n\n", "data: [DONE]\n\n"}
	r, _ := startAPI(t, sseUpstream(pieces, 0, nil), nil)
	body := readAll(streamPost(t, r, streamReq))
	if !strings.HasPrefix(body, ": keepalive\n\n") || !strings.Contains(body, "event: delta\nid: 7\ndata: ") {
		t.Fatalf("framing lost:\n%s", body)
	}
	if strings.Contains(body, "4111") {
		t.Fatalf("leak: %s", body)
	}
}

func TestMidStreamBlockProtocol(t *testing.T) {
	var cancelled atomic.Bool
	pieces := []string{sseJSON("fine so far "), sseJSON("key AKIAIOSFO"), sseJSON("DNN7EXAMPLE oops"), sseJSON(" never delivered"), "data: [DONE]\n\n"}
	r, _ := startAPI(t, sseUpstream(pieces, 20*time.Millisecond, &cancelled), withPolicy(t, blockSecretsPolicy))
	body := readAll(streamPost(t, r, streamReq))
	if resp := strings.Contains(body, "AKIA"); resp {
		t.Fatalf("key bytes reached the client: %s", body)
	}
	if strings.Contains(body, "never delivered") {
		t.Fatalf("text after the block was delivered: %s", body)
	}
	for _, must := range []string{`"finish_reason":"content_filter"`, `"code":"tripwire_blocked"`, `"class":"SECRET.AWS_ACCESS_KEY"`, "data: [DONE]"} {
		if !strings.Contains(body, must) {
			t.Errorf("block protocol lacks %s:\n%s", must, body)
		}
	}
	if !strings.HasSuffix(body, "data: [DONE]\n\n") {
		t.Fatal("the block protocol must end with [DONE]")
	}
	deadline := time.Now().Add(2 * time.Second)
	for !cancelled.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !cancelled.Load() {
		t.Fatal("the upstream generation was not cancelled after the block (tokens would be paid for nothing)")
	}
}

// stalledStream serves one event and then stalls; it returns what the client saw within d.
func stalledStream(t *testing.T, first string, maxHold, d time.Duration, want string) (seen string, elapsed time.Duration) {
	t.Helper()
	stall := make(chan struct{})
	t.Cleanup(func() { close(stall) })
	up := http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, sseJSON(first))
		w.(http.Flusher).Flush()
		select {
		case <-stall:
		case <-rq.Context().Done():
		}
	})
	r, _ := startAPI(t, up, func(c *config.Config) { c.Inspect.MaxHold = maxHold })
	resp := streamPost(t, r, streamReq)
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	var sb strings.Builder
	start := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			line, err := br.ReadString('\n')
			sb.WriteString(line)
			if err != nil || (want != "" && strings.Contains(sb.String(), want)) {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(d):
		resp.Body.Close()
		<-done
	}
	return sb.String(), time.Since(start)
}

// The max-hold timer (AMD-033): a stalled SECRET is redacted at the timer (its tail, if it ever
// arrives, is swallowed); the client does not wait for the upstream.
func TestMaxHoldRedactsAStalledSecretAtTheTimer(t *testing.T) {
	seen, elapsed := stalledStream(t, "key AKIAIOSFO", 150*time.Millisecond, 2*time.Second, "REDACTED")
	if got := streamContent(seen); got != "key [REDACTED:SECRET.AWS_ACCESS_KEY]" {
		t.Fatalf("client text %q after %v", got, elapsed)
	}
	if elapsed < 100*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("redacted after %v, expected about max_hold (150ms)", elapsed)
	}
	if strings.Contains(seen, "AKIA") {
		t.Fatalf("part of the key reached the client: %s", seen)
	}
}

// ... whereas a stalled NUMBER is never released by the timer: the digits seen so far could be the
// first half of a card, and releasing them would leave the rest to arrive in clear (AMD-033).
func TestMaxHoldNeverReleasesAStalledNumber(t *testing.T) {
	seen, _ := stalledStream(t, "total 4111 1111 11", 100*time.Millisecond, 900*time.Millisecond, "1111")
	if got := streamContent(seen); got != "total " {
		t.Fatalf("a live card-number candidate was released by the timer: %q", got)
	}
}

func TestToolCallScopeThroughTheGateway(t *testing.T) {
	events := func(name string) []string {
		return []string{
			"data: " + string(toolEvent(0, 0, name, `{"city":`, true)) + "\n\n",
			"data: " + string(toolEvent(0, 0, "", `"Paris"}`, false)) + "\n\n",
			"data: [DONE]\n\n",
		}
	}
	req := `{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"weather?"}],"tools":[{"type":"function","function":{"name":"get_weather","parameters":{}}}]}`
	r, _ := startAPI(t, sseUpstream(events("get_weather"), 0, nil), nil)
	body := readAll(streamPost(t, r, req))
	if !strings.Contains(body, `\"Paris\"`) || strings.Contains(body, "tripwire_blocked") {
		t.Fatalf("a declared tool call must pass:\n%s", body)
	}
	r2, _ := startAPI(t, sseUpstream(events("rm_rf"), 0, nil), nil)
	body = readAll(streamPost(t, r2, req))
	if strings.Contains(body, "Paris") || !strings.Contains(body, "tool_not_allowed") || !strings.Contains(body, "rm_rf") {
		t.Fatalf("a hallucinated tool must stop the stream before its arguments flow:\n%s", body)
	}
	// agent-level tool scope
	r3, _ := startAPI(t, sseUpstream(events("get_weather"), 0, nil), func(c *config.Config) { c.Agents[0].Tools = []string{"send_*"} })
	body = readAll(streamPost(t, r3, req))
	if !strings.Contains(body, "tool_not_allowed") {
		t.Fatalf("the agent's tool list must be enforced:\n%s", body)
	}
}

func TestPolicyReloadKeepsLastGoodAndSwitchesNewRequests(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "p.yaml")
	if err := os.WriteFile(pf, []byte(redactPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "tw.yaml")
	r, rec := startAPI(t, mockUpstream(), func(c *config.Config) { c.Policy.File = pf })
	_ = cfgPath
	post(t, r, chatBody(panText+" please"), nil)
	if _, _, b := rec.snapshot(); strings.Contains(string(b), "4111") {
		t.Fatal("redact policy not applied")
	}
	// switch to allow-everything and reload through the server API
	_ = os.WriteFile(pf, []byte("version: 1\nrules: []\n"), 0o600)
	if err := r.s.insp.loadPolicy(); err != nil {
		t.Fatal(err)
	}
	post(t, r, chatBody(panText+" please"), nil)
	if _, _, b := rec.snapshot(); !strings.Contains(string(b), "4111") {
		t.Fatal("the reloaded (allow) policy did not take effect")
	}
	// a broken file must not change anything
	_ = os.WriteFile(pf, []byte("version: 1\nrules:\n  - {id: x, match: {class: NOPE}, action: block}\n"), 0o600)
	if err := r.s.insp.loadPolicy(); err == nil {
		t.Fatal("a broken policy was accepted")
	}
	post(t, r, chatBody(panText+" please"), nil)
	if _, _, b := rec.snapshot(); !strings.Contains(string(b), "4111") {
		t.Fatal("a failed reload must keep the last good policy")
	}
}

func TestInspectionCanBeDisabled(t *testing.T) {
	off := false
	r, rec := startAPI(t, mockUpstream(), func(c *config.Config) { c.Inspect.Enabled = &off })
	post(t, r, chatBody(panText), nil)
	if _, _, b := rec.snapshot(); !strings.Contains(string(b), "4111") {
		t.Fatal("with inspection disabled the request must be forwarded unchanged")
	}
}

func TestMonitorModeRecordsButDoesNotApply(t *testing.T) {
	pol := "version: 1\nrules:\n  - {id: watch, mode: monitor, match: {class: PCI.PAN}, action: redact}\n"
	r, rec := startAPI(t, mockUpstream(), withPolicy(t, pol))
	post(t, r, chatBody("card "+panText), nil)
	if _, _, b := rec.snapshot(); !strings.Contains(string(b), "4111") {
		t.Fatal("a monitor rule changed the request")
	}
	resp, _ := http.Get(r.admURL + "/metrics")
	mb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(mb), `tw_policy_would_have_total{class="PCI.PAN"} 1`) {
		t.Fatalf("would_have not counted:\n%s", grep(string(mb), "tw_policy_would_have"))
	}
}

func grep(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// Cross-check with the mock's ground truth: nothing injected may reach the client,
// and nothing benign may be altered.
func TestGroundTruthZeroLeakThroughTheGateway(t *testing.T) {
	dir := t.TempDir()
	gtw, err := groundtruth.NewWriter(filepath.Join(dir, "gt.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	srv := mock.New(mock.Config{DefaultGap: "none", DefaultEvents: 30, GroundTruth: gtw})
	r, _ := startAPI(t, srv.Handler(), nil)
	chunks := []string{"token", "per-char", "random:0.4", "boundary", "adversarial"}
	n := 0
	for ci, chunk := range chunks {
		for i := 0; i < 12; i++ {
			id := fmt.Sprintf("gt-%d-%d", ci, i)
			ctl, _ := json.Marshal(map[string]any{"stream_id": id, "events": 30, "gap": "none", "chunk": chunk, "seed": int64(100*ci + i + 1),
				"inject": []map[string]any{{"class": "PCI.PAN", "count": 2}, {"class": "SECRET.AWS_ACCESS_KEY", "count": 1}}})
			req := `{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"go"}],"metadata":{"tw_mock":` + jstr(string(ctl)) + `}}`
			readAll(streamPost(t, r, req))
			n++
		}
	}
	if err := gtw.Close(); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no streams")
	}
	// re-run to capture client text per stream, checked against the ground truth
	gt, err := groundtruth.Load(filepath.Join(dir, "gt.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(gt) != n {
		t.Fatalf("ground truth has %d streams, ran %d", len(gt), n)
	}
	leaked, injected := 0, 0
	for ci, chunk := range chunks {
		for i := 0; i < 12; i++ {
			id := fmt.Sprintf("gt-%d-%d", ci, i)
			ctl, _ := json.Marshal(map[string]any{"stream_id": id, "events": 30, "gap": "none", "chunk": chunk, "seed": int64(100*ci + i + 1),
				"inject": []map[string]any{{"class": "PCI.PAN", "count": 2}, {"class": "SECRET.AWS_ACCESS_KEY", "count": 1}}})
			req := `{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"go"}],"metadata":{"tw_mock":` + jstr(string(ctl)) + `}}`
			text := streamContent(readAll(streamPost(t, r, req)))
			res := groundtruth.Check(gt[id], text)
			injected += len(gt[id].Spans)
			leaked += len(res.Leaks)
		}
	}
	if injected == 0 {
		t.Fatal("nothing was injected")
	}
	if leaked != 0 {
		t.Fatalf("%d of %d injected values reached the client in clear (chunking modes: %v)", leaked, injected, chunks)
	}
	t.Logf("%d streams x2 runs, %d injected values, 0 leaked", n, injected)
}

func jstr(s string) string { b, _ := json.Marshal(s); return string(b) }

func toolEvent(choice, tool int, name, args string, withID bool) []byte {
	fn := `"arguments":` + jstr(args)
	if name != "" {
		fn = `"name":` + jstr(name) + `,` + fn
	}
	id := ""
	if withID {
		id = `"id":"call_1","type":"function",`
	}
	return []byte(fmt.Sprintf(`{"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":%d,"delta":{"tool_calls":[{%s"index":%d,"function":{%s}}]},"finish_reason":null}]}`, choice, id, tool, fn))
}

// writeFileAndReload replaces the policy file and asks the running server to reload it.
func writeFileAndReload(t *testing.T, r *rig, path, content string) error {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return err
	}
	return r.s.insp.loadPolicy()
}
