package gateway

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/lineage"
	"github.com/vivekjami/tripwire/internal/mock"
)

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

// chatHistory builds a request with n turns of ~200 bytes each (cache-cold text), so the request
// body is a realistic multi-turn conversation of about n*200 bytes.
func chatHistory(r *rand.Rand, turns int, withCard bool) string {
	words := []string{"order", "refund", "ship", "invoice", "account", "update", "please", "check", "status", "thanks", "customer", "payment"}
	var sb strings.Builder
	sb.WriteString(`{"model":"gpt-4o","messages":[`)
	for i := 0; i < turns; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		var t strings.Builder
		for t.Len() < 190 {
			t.WriteString(words[r.IntN(len(words))])
			t.WriteByte(' ')
		}
		fmt.Fprintf(&t, "%d", r.Uint32())
		if withCard && i == turns-1 {
			t.WriteString(" card 4111 1111 1111 1111")
		}
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		fmt.Fprintf(&sb, `{"role":%q,"content":%s}`, role, jstr(t.String()))
	}
	sb.WriteString(`]}`)
	return sb.String()
}

// Phase 2 latency budget, request path: what the gateway adds to a non-stream request with
// inspection on (request scan + redaction before egress + response scan), measured from the
// gateway's own per-request ledger column (time minus the wait for the upstream).
// W1-lite is 5 K req/s; the run is open-loop (Poisson arrivals). Shape-only on this host.
// TW_LAT_REQS sets the request count; TW_LAT_RATE the arrival rate; TW_LAT_ASSERT=1 enforces p99 <= 3 ms.
func TestRequestPathAddedLatency(t *testing.T) {
	n, rate := envInt("TW_LAT_REQS", 3000), float64(envInt("TW_LAT_RATE", 2000))
	sink := &lineage.MemorySink{}
	srv := mock.New(mock.Config{DefaultGap: "none", DefaultEvents: 8})
	r, _ := startAPISink(t, sink, srv.Handler(), func(c *config.Config) {
		c.Lineage.FlushInterval = 50 * time.Millisecond
		c.Lineage.RingSize = 1 << 18
		c.Limits.GlobalInflight = 100000
	})
	rnd := rand.New(rand.NewPCG(1, 2))
	bodies := make([]string, 256)
	for i := range bodies {
		bodies[i] = chatHistory(rnd, 2+i%10, i%5 == 0) // 0.4-2 KB; 20% carry a card
	}
	tr := &http.Transport{MaxIdleConnsPerHost: 512}
	cl := &http.Client{Transport: tr}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 512)
	next := time.Now()
	for i := 0; i < n; i++ {
		next = next.Add(time.Duration(rnd.ExpFloat64() / rate * float64(time.Second)))
		if d := time.Until(next); d > 0 {
			time.Sleep(d)
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			req, _ := http.NewRequest("POST", r.dataURL+"/v1/chat/completions", strings.NewReader(bodies[i%len(bodies)]))
			req.Header.Set("Authorization", "Bearer "+r.key)
			req.Header.Set("Content-Type", "application/json")
			if resp, err := cl.Do(req); err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}(i)
	}
	wg.Wait()
	evs := waitEvents(t, sink, n)
	var added []uint32
	for _, e := range evs {
		if e.Request.Status == 200 {
			added = append(added, e.Request.TTotalAddedUS)
		}
	}
	t.Logf("%d requests at %.0f req/s offered, inspection on: gateway-added p50=%dµs p99=%dµs p99.9=%dµs max=%dµs (budget p99 <= 3000µs)",
		len(added), rate, pct(added, .5), pct(added, .99), pct(added, .999), pct(added, 1))
	if len(added) < n*9/10 {
		t.Fatalf("only %d of %d requests succeeded", len(added), n)
	}
	if os.Getenv("TW_LAT_ASSERT") == "1" && pct(added, .99) > 3000 {
		t.Fatalf("request-path p99 added %dµs exceeds the 3 ms budget", pct(added, .99))
	}
}

// Per-event added latency of the STREAM path with inspection on, excluding text hold-back:
// the time between an event being fully received and flushed (the tw_stream_event_added_seconds
// observation), read from the ledger as the per-request sum / events. Prose-only streams
// (nothing is held), so this is the inspector's own per-event cost. TW_LAT_ASSERT=1 enforces p99 <= 2 ms.
func TestStreamPerEventAddedLatency(t *testing.T) {
	n, rate := envInt("TW_LAT_STREAMS", 300), float64(envInt("TW_LAT_STREAM_RATE", 200))
	sink := &lineage.MemorySink{}
	srv := mock.New(mock.Config{DefaultGap: "const:5ms", DefaultEvents: 64})
	r, _ := startAPISink(t, sink, srv.Handler(), func(c *config.Config) {
		c.Lineage.FlushInterval = 50 * time.Millisecond
	})
	rnd := rand.New(rand.NewPCG(3, 4))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 1024)
	next := time.Now()
	for i := 0; i < n; i++ {
		next = next.Add(time.Duration(rnd.ExpFloat64() / rate * float64(time.Second)))
		if d := time.Until(next); d > 0 {
			time.Sleep(d)
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			spec := fmt.Sprintf(`{"stream_id":"lat-%d","events":64,"gap":"const:5ms","chunk":"token","seed":%d}`, i, i+1)
			readAll(streamPost(t, r, `{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"go"}],"metadata":{"tw_mock":`+jstr(spec)+`}}`))
		}(i)
	}
	wg.Wait()
	evs := waitEvents(t, sink, n)
	var perEvent, holds []uint32
	for _, e := range evs {
		q := e.Request
		if q.Stream && q.EventsOut > 0 {
			perEvent = append(perEvent, q.TTotalAddedUS/q.EventsOut)
			holds = append(holds, q.HoldbackP99US)
		}
	}
	t.Logf("%d streams x ~64 events at %.0f streams/s, inspection on, prose only: mean added per event p50=%dµs p99=%dµs max=%dµs; text hold max=%dµs (budget p99 <= 2000µs excluding hold-back)",
		len(perEvent), rate, pct(perEvent, .5), pct(perEvent, .99), pct(perEvent, 1), pct(holds, 1))
	if pct(holds, 1) != 0 {
		t.Fatalf("prose was held: %dµs", pct(holds, 1))
	}
	if os.Getenv("TW_LAT_ASSERT") == "1" && pct(perEvent, .99) > 2000 {
		t.Fatalf("stream per-event p99 added %dµs exceeds the 2 ms budget", pct(perEvent, .99))
	}
}
