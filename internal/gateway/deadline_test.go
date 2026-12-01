package gateway

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/config"
)

// The write deadline bounds a write to a slow client. It must not bound how long the model may
// think between two events: on HTTP/2 an armed deadline resets the stream when it expires, even
// though nothing is being written.
func TestUpstreamPauseLongerThanTheWriteDeadlineKeepsTheStream(t *testing.T) {
	pieces := []string{sseJSON("before "), sseJSON("after"), "data: [DONE]\n\n"}
	for _, proto := range []string{"h1", "h2c"} {
		t.Run(proto, func(t *testing.T) {
			r, _ := startAPI(t, sseUpstream(pieces, 900*time.Millisecond, nil), func(c *config.Config) {
				c.Listen.H2C = true
				c.Limits.WriteDeadline = 300 * time.Millisecond
			})
			client := http.DefaultClient
			if proto == "h2c" {
				p := new(http.Protocols)
				p.SetUnencryptedHTTP2(true)
				client = &http.Client{Transport: &http.Transport{Protocols: p}}
			}
			req, _ := http.NewRequest("POST", r.dataURL+"/v1/chat/completions", strings.NewReader(streamReq))
			req.Header.Set("Authorization", "Bearer "+r.key)
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if proto == "h2c" && resp.ProtoMajor != 2 {
				t.Fatalf("protocol %s", resp.Proto)
			}
			body, err := io.ReadAll(bufio.NewReader(resp.Body))
			if err != nil || !strings.HasSuffix(string(body), "data: [DONE]\n\n") || streamContent(string(body)) != "before after" {
				t.Fatalf("the stream did not survive a quiet upstream: err=%v body=%q", err, body)
			}
		})
	}
}
