package gateway

import (
	"context"
	"fmt"
	"hash/maphash"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/vivekjami/tripwire/internal/cascade"
	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/sidecar"
)

// stage3 settles uncertain detections with the classifier sidecar, within a time budget, and falls back
// to the class's on_uncertain when it cannot (WP3.3, ADR-06). It runs on the request path only.
type stage3 struct {
	th     atomic.Pointer[cascade.Thresholds]
	gov    *cascade.Governor
	cl     *sidecar.Client
	budget time.Duration
	seed   maphash.Seed
	shard  atomic.Int64

	mu       sync.Mutex
	verdicts map[uint64]float32 // item hash -> score; reset when full

	calls    *prometheus.CounterVec // result
	degraded *prometheus.CounterVec // class
}

const verdictCap = 1 << 16

func newStage3(c config.Stage3, reg prometheus.Registerer) (*stage3, error) {
	calls := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_stage3_total", Help: "Stage-3 consultations by result."}, []string{"result"})
	degraded := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_stage3_degraded_total", Help: "Uncertain spans settled by on_uncertain because stage 3 could not be consulted, by class."}, []string{"class"})
	for _, r := range []string{"consulted", "cached", "skipped_budget", "unavailable", "deadline", "overloaded", "error"} {
		calls.WithLabelValues(r)
	}
	for _, cl := range detect.AllClasses() {
		degraded.WithLabelValues(cl.String())
	}
	reg.MustRegister(calls, degraded)
	if !c.Enabled {
		return nil, nil
	}
	th := cascade.DefaultThresholds()
	if c.ThresholdsFile != "" {
		var err error
		if th, err = cascade.LoadThresholds(c.ThresholdsFile); err != nil {
			return nil, fmt.Errorf("inspect.stage3.thresholds_file: %w", err)
		}
	}
	if c.Budget <= 0 {
		c.Budget = 6 * time.Millisecond
	}
	if c.BreakerFailures <= 0 {
		c.BreakerFailures = 5
	}
	if c.BreakerCooldown <= 0 {
		c.BreakerCooldown = 2 * time.Second
	}
	br := &cascade.Breaker{Failures: c.BreakerFailures, Cooldown: c.BreakerCooldown}
	s := &stage3{
		gov: &cascade.Governor{Breaker: br}, budget: c.Budget, seed: maphash.MakeSeed(), verdicts: map[uint64]float32{},
		cl:       &sidecar.Client{Path: c.Socket, Breaker: br},
		calls:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_stage3_total", Help: "Stage-3 consultations by result."}, []string{"result"}),
		degraded: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_stage3_degraded_total", Help: "Uncertain spans settled by on_uncertain because stage 3 could not be consulted, by class."}, []string{"class"}),
	}
	s.th.Store(th)
	return s, nil
}

// SetThresholds replaces the thresholds (calibration output) atomically.
func (s *Server) SetThresholds(t *cascade.Thresholds) {
	if s.insp != nil && s.insp.stage3 != nil {
		s.insp.stage3.th.Store(t)
	}
}

func modelFor(class string) sidecar.ModelID {
	switch class {
	case "SECRET.GENERIC", "SECRET.AWS_SECRET":
		return sidecar.ModelSecret
	case "PII.NAME", "PII.ADDRESS", "PII.ORG":
		return sidecar.ModelNER
	}
	return 0
}

// resolver returns the per-request resolver (the request's budget starts now).
func (s *stage3) resolver() *stage3Resolver {
	if s == nil {
		return nil
	}
	return &stage3Resolver{s: s, start: time.Now()}
}

type stage3Resolver struct {
	s     *stage3
	start time.Time
}

// Resolve implements inspect.Resolver.
func (r *stage3Resolver) Resolve(text []byte, dets []detect.Detection) []detect.Detection {
	s := r.s
	th := s.th.Load()
	var unc []int
	kept := dets[:0:0]
	idx := make([]int, 0, len(dets)) // positions in kept that are still undecided
	for _, d := range dets {
		name := d.Class.String()
		if !th.Has(name) {
			kept = append(kept, d)
			continue
		}
		switch th.Classify(name, float64(d.Conf)) {
		case cascade.Above:
			kept = append(kept, d)
		case cascade.Uncertain:
			idx = append(idx, len(kept))
			kept = append(kept, d)
			unc = append(unc, len(kept)-1)
		} // Below: dropped
	}
	if len(unc) == 0 {
		return kept
	}
	scores := make([]float32, len(unc))
	have := make([]bool, len(unc))
	type pending struct {
		model sidecar.ModelID
		item  []byte
		at    int
		key   uint64
	}
	var need []pending
	for i, k := range unc {
		d := kept[k]
		m := modelFor(d.Class.String())
		if m == 0 {
			continue
		}
		lo, hi := max(d.Start-96, 0), min(d.End+32, len(text))
		it := sidecar.Item(text[lo:d.Start], text[d.Start:d.End], text[d.End:hi])
		key := maphash.Bytes(s.seed, it) ^ uint64(m)
		s.mu.Lock()
		sc, ok := s.verdicts[key]
		s.mu.Unlock()
		if ok {
			scores[i], have[i] = sc, true
			s.calls.WithLabelValues("cached").Inc()
			continue
		}
		need = append(need, pending{model: m, item: it, at: i, key: key})
	}
	if len(need) > 0 {
		remaining := s.budget - time.Since(r.start)
		switch {
		case remaining <= 0 || !s.gov.Admit(cascade.Stage3, remaining):
			s.calls.WithLabelValues("skipped_budget").Inc()
		default:
			// one call per model, sharing the request's remaining budget
			ctx, cancel := context.WithDeadline(context.Background(), r.start.Add(s.budget))
			t0 := time.Now()
			byModel := map[sidecar.ModelID][]pending{}
			for _, p := range need {
				byModel[p.model] = append(byModel[p.model], p)
			}
			for m, ps := range byModel {
				items := make([][]byte, len(ps))
				for i, p := range ps {
					items[i] = p.item
				}
				got, err := s.cl.Classify(ctx, m, items)
				if err != nil {
					s.calls.WithLabelValues(callResult(err)).Inc()
					continue
				}
				s.calls.WithLabelValues("consulted").Inc()
				s.mu.Lock()
				if len(s.verdicts) > verdictCap {
					s.verdicts = map[uint64]float32{}
				}
				for i, p := range ps {
					scores[p.at], have[p.at] = got[i], true
					s.verdicts[p.key] = got[i]
				}
				s.mu.Unlock()
			}
			cancel()
			s.gov.Observe(cascade.Stage3, int(s.shard.Add(1)), time.Since(t0))
		}
	}
	out := kept[:0]
	drop := make(map[int]bool, len(unc))
	for i, k := range unc {
		d := kept[k]
		det, deg := th.Resolve(d.Class.String(), float64(d.Conf), have[i], float64(scores[i]))
		if deg {
			s.degraded.WithLabelValues(d.Class.String()).Inc()
		}
		if !det {
			drop[k] = true
		}
	}
	for k, d := range kept {
		if !drop[k] {
			out = append(out, d)
		}
	}
	_ = idx
	return out
}

func callResult(err error) string {
	switch err {
	case sidecar.ErrUnavailable:
		return "unavailable"
	case sidecar.ErrDeadline:
		return "deadline"
	case sidecar.ErrOverloaded:
		return "overloaded"
	}
	return "error"
}

// classifyInjection asks the sidecar's S3-INJECT model about nominated chunks. It returns nil when the
// governor skips the call or the sidecar fails: L2 then adds no evidence and the cheap layers stand alone.
func (s *stage3) classifyInjection(chunks []string) []float64 {
	if s == nil || !s.gov.Admit(cascade.Stage3, s.budget) {
		s.calls.WithLabelValues("skipped_budget").Inc()
		return nil
	}
	items := make([][]byte, len(chunks))
	for i, c := range chunks {
		items[i] = []byte(c)
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.budget)
	defer cancel()
	t0 := time.Now()
	got, err := s.cl.Classify(ctx, sidecar.ModelInject, items)
	s.gov.Observe(cascade.Stage3, int(s.shard.Add(1)), time.Since(t0))
	if err != nil {
		s.calls.WithLabelValues(callResult(err)).Inc()
		return nil
	}
	s.calls.WithLabelValues("consulted").Inc()
	out := make([]float64, len(got))
	for i, v := range got {
		out[i] = float64(v)
	}
	return out
}
