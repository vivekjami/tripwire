package gateway

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/detect"
)

// Failure matrix (ARCHITECTURE section 7.4): a detector panic fails the request or stream closed, the
// process survives, and the next request is unaffected.
func TestDetectorPanicFailsClosedAndTheProcessSurvives(t *testing.T) {
	detect.PanicInjector = func(text []byte) {
		if strings.Contains(string(text), "BOOM") {
			panic("injected detector panic")
		}
	}
	t.Cleanup(func() { detect.PanicInjector = nil })
	r, rec := startAPI(t, mockUpstream(), nil)

	// request path: 5xx tw_inspection_failed, nothing forwarded
	resp, body := post(t, r, chatBody("please BOOM now"), nil)
	if resp.StatusCode != 500 || !strings.Contains(body, "tw_inspection_failed") {
		t.Fatalf("request path: %d %s", resp.StatusCode, body)
	}
	if rec.hits.Load() != 0 {
		t.Fatal("a request whose inspection failed was forwarded")
	}
	// the very next request is fine
	if resp, body := post(t, r, chatBody("hello"), nil); resp.StatusCode != 200 {
		t.Fatalf("process did not recover: %d %s", resp.StatusCode, body)
	}

	// stream path: the stream is terminated with content_filter, and what follows the panic never leaks
	pieces := []string{sseJSON("fine so far "), sseJSON("then BOOM and "), sseJSON("4111 1111 1111 1111"), "data: [DONE]\n\n"}
	r2, _ := startAPI(t, sseUpstream(pieces, 5*time.Millisecond, nil), nil)
	out := readAll(streamPost(t, r2, streamReq))
	if !strings.Contains(out, "content_filter") || strings.Contains(out, "4111") {
		t.Fatalf("stream path: %s", out)
	}
	if v := counterValueByName(t, r2, "tw_detector_panics_total"); v < 1 {
		t.Fatalf("tw_detector_panics_total = %v", v)
	}
}

// counterValueByName reads a counter from the admin /metrics endpoint.
func counterValueByName(t *testing.T, r *rig, name string) float64 {
	t.Helper()
	code, body := admin(t, r, "GET", "/metrics", "", "")
	if code != 200 {
		t.Fatalf("metrics: %d", code)
	}
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, name+" ") {
			var v float64
			if _, err := fmt.Sscan(strings.TrimPrefix(l, name+" "), &v); err == nil {
				return v
			}
		}
	}
	t.Fatalf("metric %s not found", name)
	return 0
}
