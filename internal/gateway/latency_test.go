package gateway

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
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
	sink := &requestOnlySink{}
	srv := mock.New(mock.Config{DefaultGap: "none", DefaultEvents: 8})
	r, _ := startAPISink(t, sink, srv.Handler(), func(c *config.Config) {
		c.Lineage.FlushInterval = 50 * time.Millisecond
		c.Lineage.RingSize = 1 << 18
		c.Limits.GlobalInflight = 100000
		cascadeIfAsked(t, c)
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
	evs := waitEvents(t, &sink.MemorySink, n)
	var added []uint32
	codes := map[uint16]int{}
	for _, e := range evs {
		codes[e.Request.Status]++
		if e.Request.Status == 200 {
			added = append(added, e.Request.TTotalAddedUS)
		}
	}
	t.Logf("status codes: %v", codes)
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
	sink := &requestOnlySink{}
	srv := mock.New(mock.Config{DefaultGap: "const:5ms", DefaultEvents: 64})
	r, _ := startAPISink(t, sink, srv.Handler(), func(c *config.Config) {
		c.Lineage.FlushInterval = 50 * time.Millisecond
		cascadeIfAsked(t, c)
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
	evs := waitEvents(t, &sink.MemorySink, n)
	var perEvent, holds []uint32
	for _, e := range evs {
		q := e.Request
		if q.Stream && q.EventsOut > 0 {
			perEvent = append(perEvent, q.TTotalAddedUS/q.EventsOut)
			holds = append(holds, q.HoldbackP99US)
		}
	}
	// The real per-event distribution: the gateway's own histogram (received -> flushed), upper bounds of the
	// classic buckets that contain the quantile.
	p50, p99, p999, total := histQuantiles(t, r.admURL+"/metrics", "tw_stream_event_added_seconds")
	t.Logf("%d streams x ~64 events (%d events observed) at %.0f streams/s, inspection on, prose only: per-event added p50<=%.0fµs p99<=%.0fµs p99.9<=%.0fµs (bucket upper bounds); per-stream mean p99=%dµs; text hold max=%dµs (budget p99 <= 2000µs excluding hold-back)",
		len(perEvent), total, rate, p50*1e6, p99*1e6, p999*1e6, pct(perEvent, .99), pct(holds, 1))
	if os.Getenv("TW_LAT_ASSERT") == "1" && p99 > 0.002 {
		t.Fatalf("stream per-event p99 added <= %.0fµs exceeds the 2 ms budget", p99*1e6)
	}
	if pct(holds, 1) != 0 {
		t.Fatalf("prose was held: %dµs", pct(holds, 1))
	}
	if os.Getenv("TW_LAT_ASSERT") == "1" && pct(perEvent, .99) > 2000 {
		t.Fatalf("stream per-event p99 added %dµs exceeds the 2 ms budget", pct(perEvent, .99))
	}
}

// histQuantiles scrapes a classic Prometheus histogram and returns the upper bounds of the buckets
// holding p50, p99 and p99.9, and the observation count.
func histQuantiles(t *testing.T, url, name string) (p50, p99, p999 float64, total uint64) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	type bk struct {
		le float64
		n  uint64
	}
	var bs []bk
	for _, ln := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(ln, name+"_bucket{") {
			continue
		}
		i := strings.Index(ln, `le="`)
		j := strings.Index(ln[i+4:], `"`)
		le := ln[i+4 : i+4+j]
		f := 1e18
		if le != "+Inf" {
			f, _ = strconv.ParseFloat(le, 64)
		}
		n, _ := strconv.ParseUint(strings.Fields(ln)[len(strings.Fields(ln))-1], 10, 64)
		bs = append(bs, bk{f, n})
	}
	if len(bs) == 0 {
		t.Fatalf("no %s buckets in /metrics", name)
	}
	total = bs[len(bs)-1].n
	q := func(p float64) float64 {
		for _, x := range bs {
			if float64(x.n) >= p*float64(total) {
				return x.le
			}
		}
		return bs[len(bs)-1].le
	}
	return q(.5), q(.99), q(.999), total
}

// cascadeIfAsked (TW_LAT_CASCADE=1) turns on every Phase 3 and 4 feature that touches the data path, so the
// same latency tests measure the whole cascade: dictionary, labels, T3 with strict tail hold, decoding,
// names and addresses, injection defence, and lineage tagging with the session manager.
func cascadeIfAsked(t *testing.T, c *config.Config) {
	if os.Getenv("TW_LAT_CASCADE") != "1" {
		return
	}
	key := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(key, bytes.Repeat([]byte{4}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	only := os.Getenv("TW_LAT_ONLY") // diagnostic: t3, decode, pii, labels, injection, lineage
	on := func(name string) bool { return only == "" || only == name }
	c.Inspect.Stages = config.Stages{Labels: on("labels"), T3: config.T3{Enabled: on("t3") || on("decode"), StrictTailHold: on("t3"), Decode: on("decode")},
		PII: config.PII{Names: on("pii"), Addresses: on("pii")}}
	c.Inspect.Injection = config.Injection{Enabled: on("injection")}
	if on("lineage") {
		c.Lineage.Tagging = config.Tagging{Enabled: true, MasterKeyFile: key}
	}
}

// requestOnlySink keeps request events only. The latency tests read nothing else, and retaining every tag and
// flow event of a cascade run would grow the live heap and make the garbage collector's cost, not the
// gateway's, the thing being measured.
type requestOnlySink struct{ lineage.MemorySink }

func (s *requestOnlySink) WriteBatch(ctx context.Context, b []*lineage.Event) error {
	keep := make([]*lineage.Event, 0, len(b))
	for _, e := range b {
		if e.Kind == lineage.KindRequest {
			keep = append(keep, e)
		}
	}
	return s.MemorySink.WriteBatch(ctx, keep)
}
