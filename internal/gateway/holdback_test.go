package gateway

import (
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/lineage"
	"github.com/vivekjami/tripwire/internal/mock"
)

func pct(v []uint32, p float64) uint32 {
	if len(v) == 0 {
		return 0
	}
	s := append([]uint32(nil), v...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[min(len(s)-1, int(p*float64(len(s))))]
}

// Phase 2 exit criterion: "hold-back p99 on prose = 0, on candidate bytes <= one upstream
// inter-event gap [hypothesis; record actuals]". Measured through the lineage ledger columns the
// gateway really writes (holdback_p99_us = the longest time any text waited; held bytes max).
func TestHoldbackOnProseIsZeroAndCandidatesAreMeasured(t *testing.T) {
	const gap = 5 * time.Millisecond
	sink := &lineage.MemorySink{}
	srv := mock.New(mock.Config{DefaultGap: "const:5ms", DefaultEvents: 40})
	r, _ := startAPISink(t, sink, srv.Handler(), func(c *config.Config) {
		c.Lineage.FlushInterval = 20 * time.Millisecond
		c.Policy.File = withPolicyFile(t, redactPolicy)
	})
	run := func(inject bool, n int) {
		var wg sync.WaitGroup
		sem := make(chan struct{}, 16)
		for i := 0; i < n; i++ {
			wg.Add(1)
			sem <- struct{}{}
			go func(i int) {
				defer wg.Done()
				defer func() { <-sem }()
				spec := map[string]any{"stream_id": fmt.Sprintf("hb-%v-%d", inject, i), "events": 40, "gap": "const:5ms", "chunk": "token", "seed": int64(i + 1)}
				if inject {
					spec["inject"] = []map[string]any{{"class": "PCI.PAN", "count": 1}}
				}
				ctl, _ := json.Marshal(spec)
				req := `{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"go"}],"metadata":{"tw_mock":` + jstr(string(ctl)) + `}}`
				readAll(streamPost(t, r, req))
			}(i)
		}
		wg.Wait()
	}
	const n = 60
	run(false, n)
	prose := waitEvents(t, sink, n)
	run(true, n)
	all := waitEvents(t, sink, 2*n)
	cand := all[n:]
	var hp, hc []uint32
	for _, e := range prose {
		hp = append(hp, e.Request.HoldbackP99US)
	}
	for _, e := range cand {
		hc = append(hc, e.Request.HoldbackP99US)
	}
	t.Logf("prose streams (%d): longest text hold p99=%dµs max=%dµs", len(hp), pct(hp, .99), pct(hp, 1))
	t.Logf("PAN streams (%d, upstream gap %v): longest text hold p50=%dµs p99=%dµs max=%dµs", len(hc), gap, pct(hc, .5), pct(hc, .99), pct(hc, 1))
	if pct(hp, 1) != 0 {
		t.Fatalf("prose was held back: %dµs", pct(hp, 1))
	}
	if pct(hc, 1) == 0 {
		t.Fatalf("candidate streams never held anything: the measurement is vacuous")
	}
}
