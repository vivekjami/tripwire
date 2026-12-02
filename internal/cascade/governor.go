package cascade

import (
	"sync"
	"sync/atomic"
	"time"
)

// Stage identifies a cascade stage that can be skipped.
type Stage uint8

// Stages that the governor controls (stage 1 always runs).
const (
	Stage2 Stage = iota
	Stage3
	numStages
)

const shards = 16

// ewma is an exponentially weighted moving average of durations in nanoseconds, kept in a few
// independent shards so that concurrent requests do not contend on one cache line. Each update is a
// single atomic store of the shard's own value; readers average the shards.
type ewma struct {
	v [shards]struct {
		ns  atomic.Int64
		pad [56]byte
	}
}

func (e *ewma) observe(shard int, d time.Duration, alpha float64) {
	s := &e.v[shard%shards].ns
	old := s.Load()
	if old == 0 {
		s.Store(int64(d))
		return
	}
	s.Store(int64(float64(old)*(1-alpha) + float64(d)*alpha))
}

func (e *ewma) value() time.Duration {
	var sum, n int64
	for i := range e.v {
		if x := e.v[i].ns.Load(); x != 0 {
			sum += x
			n++
		}
	}
	if n == 0 {
		return 0
	}
	return time.Duration(sum / n)
}

// Breaker is a circuit breaker for a dependency (the classifier sidecar): it opens after Failures
// consecutive failures, stays open for Cooldown, then lets one probe through (half-open).
type Breaker struct {
	Failures int
	Cooldown time.Duration
	Now      func() time.Time

	mu       sync.Mutex
	fails    int
	openedAt time.Time
	open     bool
	probing  bool
}

func (b *Breaker) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// Allow reports whether a call may be made now.
func (b *Breaker) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open {
		return true
	}
	if b.now().Sub(b.openedAt) >= b.Cooldown && !b.probing {
		b.probing = true
		return true
	}
	return false
}

// Report records a call outcome.
func (b *Breaker) Report(ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ok {
		b.fails, b.open, b.probing = 0, false, false
		return
	}
	b.fails++
	if b.probing || b.fails >= max(b.Failures, 1) {
		b.open, b.openedAt, b.probing = true, b.now(), false
	}
}

// Open reports whether the breaker is open.
func (b *Breaker) Open() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.open
}

// Governor decides whether a stage may run within the time left for a request. The rule: run a stage
// only if the remaining budget is at least Safety x its smoothed cost, and (for stage 3) the circuit
// breaker allows a call. It is monotone: more remaining budget never turns an admit into a skip.
type Governor struct {
	Alpha   float64 // EWMA weight of a new sample (default 0.1)
	Safety  float64 // multiplier on the estimate (default 2)
	Breaker *Breaker
	cost    [numStages]ewma

	skipped [numStages]atomic.Int64
	ran     [numStages]atomic.Int64
}

// Observe records how long a stage took. shard spreads concurrent writers (any small int, e.g. a
// request counter).
func (g *Governor) Observe(s Stage, shard int, d time.Duration) {
	a := g.Alpha
	if a <= 0 {
		a = 0.1
	}
	g.cost[s].observe(shard, d, a)
}

// Cost is the smoothed cost of a stage.
func (g *Governor) Cost(s Stage) time.Duration { return g.cost[s].value() }

// Admit reports whether stage s may run with remaining time left. A stage never seen before is
// admitted (its first run measures it).
func (g *Governor) Admit(s Stage, remaining time.Duration) bool {
	ok := true
	if s == Stage3 && g.Breaker != nil && !g.Breaker.Allow() {
		ok = false
	}
	if ok {
		k := g.Safety
		if k <= 0 {
			k = 2
		}
		if c := g.cost[s].value(); c > 0 && float64(remaining) < k*float64(c) {
			ok = false
		}
	}
	if ok {
		g.ran[s].Add(1)
	} else {
		g.skipped[s].Add(1)
	}
	return ok
}

// Stats returns how often a stage ran and how often it was skipped.
func (g *Governor) Stats(s Stage) (ran, skipped int64) { return g.ran[s].Load(), g.skipped[s].Load() }
