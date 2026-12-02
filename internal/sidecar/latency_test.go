package sidecar

import (
	"os"
	"sort"
	"testing"
	"time"
)

// TestStage3LatencyGate measures the stage-3 call as the plan defines the gate: eight spans of 64 tokens
// (about 512 bytes each) over the Unix socket, p99 at most 3 ms. The number on a laptop is shape-only; the
// gate is judged on the rig. Under TW_SELFCHECK_RELAXED the bound is logged, not enforced.
func TestStage3LatencyGate(t *testing.T) {
	if raceOn {
		t.Skip("timing gates are measured without the race detector")
	}
	linear, err := LoadLinear("../../models/inject.json")
	if err != nil {
		t.Skip("models/inject.json not present")
	}
	c, _ := startServer(t, map[ModelID]Model{ModelSecret: SecretHeuristic{}, ModelInject: linear})
	items := make([][]byte, 8)
	for i := range items {
		b := make([]byte, 512)
		for j := range b {
			b[j] = byte('a' + (i+j)%26)
		}
		items[i] = b
	}
	for _, model := range []ModelID{ModelSecret, ModelInject} {
		lat := make([]time.Duration, 0, 3000)
		for i := 0; i < 3000; i++ {
			ctx, cancel := ctxIn(time.Second)
			t0 := time.Now()
			_, err := c.Classify(ctx, model, items)
			lat = append(lat, time.Since(t0))
			cancel()
			if err != nil {
				t.Fatal(err)
			}
		}
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		p50, p99 := lat[len(lat)/2], lat[len(lat)*99/100]
		t.Logf("model %d: 8 items x 512 B: p50 %v p99 %v (shape-only)", model, p50, p99)
		if p99 > 3*time.Millisecond && os.Getenv("TW_SELFCHECK_RELAXED") == "" {
			t.Errorf("model %d: p99 %v exceeds the 3 ms gate (set TW_SELFCHECK_RELAXED=1 on a noisy host)", model, p99)
		}
	}
}
