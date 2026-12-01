package gateway

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/config"
)

func respPost(t *testing.T, r *rig, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", r.dataURL+"/v1/responses", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+r.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func rEv(typ, data string) string { return "event: " + typ + "\ndata: " + data + "\n\n" }

func rDeltaEv(seq int, text string) string {
	return rEv("response.output_text.delta", fmt.Sprintf(`{"type":"response.output_text.delta","sequence_number":%d,"item_id":"msg_1","output_index":0,"content_index":0,"delta":%s}`, seq, jstr(text)))
}

func rDoneEv(seq int, text string) string {
	return rEv("response.output_text.done", fmt.Sprintf(`{"type":"response.output_text.done","sequence_number":%d,"item_id":"msg_1","output_index":0,"content_index":0,"text":%s}`, seq, jstr(text)))
}

func rCompletedEv(seq int, text string) string {
	return rEv("response.completed", fmt.Sprintf(`{"type":"response.completed","sequence_number":%d,"response":{"id":"resp_1","object":"response","status":"completed","output":[{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"output_text","text":%s}]}]}}`, seq, jstr(text)))
}

const respReq = `{"model":"gpt-4o","stream":true,"input":"hi"}`

func TestResponsesStreamRedactsDeltasAndFullTextEvents(t *testing.T) {
	full := "Your card is 4111 1111 1111 1111, thanks."
	pieces := []string{
		rDeltaEv(1, "Your card is 4111 11"), rDeltaEv(2, "11 1111 11"), rDeltaEv(3, "11, thanks."),
		rDoneEv(4, full), rCompletedEv(5, full),
	}
	r, _ := startAPI(t, sseUpstream(pieces, 5*time.Millisecond, nil), nil)
	resp := respPost(t, r, respReq)
	body := readAll(resp)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if strings.Contains(body, "4111") || strings.Contains(body, "1111") {
		t.Fatalf("card digits reached the client:\n%s", body)
	}
	if !strings.Contains(body, "[REDACTED:PCI.PAN]") || !strings.Contains(body, "response.completed") {
		t.Fatalf("expected redaction and the terminal event:\n%s", body)
	}
	if strings.Contains(body, "[DONE]") {
		t.Fatalf("a Responses stream has no [DONE]:\n%s", body)
	}
}

func TestResponsesStreamWithoutTerminalEventIsAnError(t *testing.T) {
	r, _ := startAPI(t, sseUpstream([]string{rDeltaEv(1, "partial")}, 0, nil), nil)
	body := readAll(respPost(t, r, respReq))
	if !strings.Contains(body, "upstream_incomplete") && !strings.Contains(body, "response.failed") {
		t.Fatalf("truncated upstream must be reported:\n%s", body)
	}
}

func TestResponsesMidStreamBlockEndsWithResponseFailed(t *testing.T) {
	pieces := []string{rDeltaEv(1, "fine "), rDeltaEv(2, "key AKIAIOSFO"), rDeltaEv(3, "DNN7EXAMPLE oops"), rDeltaEv(4, " never delivered")}
	r, _ := startAPI(t, sseUpstream(pieces, 20*time.Millisecond, nil), withPolicy(t, blockSecretsPolicy))
	body := readAll(respPost(t, r, respReq))
	if strings.Contains(body, "AKIA") || strings.Contains(body, "never delivered") {
		t.Fatalf("leak or post-block delivery:\n%s", body)
	}
	if !strings.Contains(body, "response.failed") || strings.Contains(body, "[DONE]") {
		t.Fatalf("block protocol must end with response.failed and no [DONE]:\n%s", body)
	}
}

func TestResponsesHostedMCPIsBlockedBeforeEgress(t *testing.T) {
	r, rec := startAPI(t, mockUpstream(), nil)
	resp := respPost(t, r, `{"model":"gpt-4o","input":"x","tools":[{"type":"mcp","server_label":"s","server_url":"https://example.invalid/mcp"}]}`)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || rec.hits.Load() != 0 || !strings.Contains(string(b), "hosted_mcp_blocked") {
		t.Fatalf("%d hits=%d %s", resp.StatusCode, rec.hits.Load(), b)
	}
}

func TestResponsesRequestIsRedactedBeforeEgress(t *testing.T) {
	r, rec := startAPI(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"resp_1","object":"response","status":"completed","output":[]}`)
	}), nil)
	resp := respPost(t, r, `{"model":"gpt-4o","input":"card `+panText+`"}`)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	_, path, got := rec.snapshot()
	if path != "/v1/responses" || strings.Contains(string(got), "4111") || !strings.Contains(string(got), "[REDACTED:PCI.PAN]") {
		t.Fatalf("path %q body %s", path, got)
	}
}

func TestResponsesHostedMCPPolicyIsPerAgent(t *testing.T) {
	body := `{"model":"gpt-4o","input":"x","tools":[{"type":"mcp","server_label":"s","server_url":"https://example.invalid/mcp"}]}`
	for _, c := range []struct {
		name, global, agent string
		want                int
	}{
		{"inherit block", "block", "", 403}, {"inherit allow", "allow", "", 200},
		{"agent allows", "block", "allow", 200}, {"agent blocks", "allow", "block", 403},
	} {
		t.Run(c.name, func(t *testing.T) {
			up := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"id":"resp_1","object":"response","status":"completed","output":[]}`)
			})
			r, rec := startAPI(t, up, func(cfg *config.Config) { cfg.Inspect.HostedMCP, cfg.Agents[0].HostedMCP = c.global, c.agent })
			resp := respPost(t, r, body)
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != c.want || (c.want == 403) != (rec.hits.Load() == 0) {
				t.Fatalf("status %d (want %d), upstream hits %d", resp.StatusCode, c.want, rec.hits.Load())
			}
		})
	}
}
