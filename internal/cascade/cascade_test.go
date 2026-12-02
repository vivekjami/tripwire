package cascade

import (
	"fmt"
	"math"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCombineIsMonotoneOrderFreeAndCapped(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 2000; i++ {
		ev := make([]float64, 1+r.Intn(5))
		for j := range ev {
			ev[j] = r.Float64()
		}
		base := Combine(0.99, ev...)
		more := Combine(0.99, append(append([]float64(nil), ev...), r.Float64())...)
		if more < base-1e-12 {
			t.Fatalf("adding evidence lowered the result: %v -> %v", base, more)
		}
		r.Shuffle(len(ev), func(a, b int) { ev[a], ev[b] = ev[b], ev[a] })
		if math.Abs(Combine(0.99, ev...)-base) > 1e-12 {
			t.Fatal("order matters")
		}
		if base > 0.99 || base < 0 {
			t.Fatalf("out of range: %v", base)
		}
	}
	if Combine(1, 0, 0, 0) != 0 || Combine(1, 0.5) != 0.5 || Combine(0.9, 1, 1) != 0.9 {
		t.Fatal("identities broken")
	}
}

func TestThresholdsParseAndResolve(t *testing.T) {
	th, err := ParseThresholds([]byte(`{"version":1,"default":{"tau_lo":85,"tau_hi":85,"on_uncertain":"act"},
	  "classes":{"PII.NAME":{"tau_lo":40,"tau_hi":80,"on_uncertain":"record"},"SECRET.GENERIC":{"tau_lo":50,"tau_hi":90,"on_uncertain":"act"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		class     string
		conf      float64
		consulted bool
		p3        float64
		det, deg  bool
	}{
		{"PII.NAME", 90, false, 0, true, false},
		{"PII.NAME", 20, false, 0, false, false},
		{"PII.NAME", 60, false, 0, false, true},      // uncertain, record: not acted on, degraded
		{"SECRET.GENERIC", 60, false, 0, true, true}, // uncertain, act
		{"PII.NAME", 60, true, 0.9, true, false},     // stage 3 confirms
		{"PII.NAME", 60, true, 0.1, false, false},    // stage 3 rejects
		{"PCI.PAN", 84, false, 0, false, false},      // default: below 85
		{"PCI.PAN", 85, false, 0, true, false},
	}
	for _, c := range cases {
		det, deg := th.Resolve(c.class, c.conf, c.consulted, c.p3)
		if det != c.det || deg != c.deg {
			t.Errorf("%+v: got det=%v deg=%v", c, det, deg)
		}
	}
	for _, bad := range []string{`{"default":{"tau_lo":90,"tau_hi":10,"on_uncertain":"act"}}`, `{"default":{"tau_lo":1,"tau_hi":2,"on_uncertain":"maybe"}}`, `{"default":{"tau_lo":1,"tau_hi":2,"on_uncertain":"act"},"classes":{"X":{"tau_lo":5,"tau_hi":200,"on_uncertain":"act"}}}`, `not json`} {
		if _, err := ParseThresholds([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// Admission is monotone in the remaining budget, for any recorded cost.
func TestAdmissionIsMonotoneInRemainingBudget(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	for i := 0; i < 200; i++ {
		g := &Governor{Safety: 1 + r.Float64()*3}
		for k := 0; k < 20; k++ {
			g.Observe(Stage3, k, time.Duration(100+r.Intn(5000))*time.Microsecond)
		}
		admitted := false
		for rem := time.Duration(0); rem < 40*time.Millisecond; rem += 50 * time.Microsecond {
			a := g.Admit(Stage3, rem)
			if admitted && !a {
				t.Fatalf("admitted at a smaller budget but skipped at %v (cost %v)", rem, g.Cost(Stage3))
			}
			admitted = admitted || a
		}
		if !admitted {
			t.Fatal("never admitted")
		}
	}
}

func TestBreakerOpensProbesAndCloses(t *testing.T) {
	now := time.Unix(0, 0)
	b := &Breaker{Failures: 3, Cooldown: time.Second, Now: func() time.Time { return now }}
	for i := 0; i < 2; i++ {
		b.Report(false)
	}
	if !b.Allow() {
		t.Fatal("opened too early")
	}
	b.Report(false)
	if b.Allow() || !b.Open() {
		t.Fatal("did not open after 3 failures")
	}
	now = now.Add(1100 * time.Millisecond)
	if !b.Allow() || b.Allow() {
		t.Fatal("half-open must let exactly one probe through")
	}
	b.Report(false) // the probe failed: open again
	if b.Allow() {
		t.Fatal("reopened breaker allowed a call")
	}
	now = now.Add(1100 * time.Millisecond)
	b.Allow()
	b.Report(true)
	if !b.Allow() || b.Open() {
		t.Fatal("did not close after a successful probe")
	}
}

// Slow-stage injection: stage 3 becomes slow; the governor stops calling it once the budget no longer
// covers its cost, so the simulated request p99 stays inside the SLO, and the degraded rate matches
// the fraction of uncertain spans that were not consulted.
func TestSlowStageIsSkippedAndTheSLOHolds(t *testing.T) {
	const slo = 10 * time.Millisecond
	g := &Governor{Safety: 2}
	r := rand.New(rand.NewSource(3))
	var lat []time.Duration
	degraded, uncertain := 0, 0
	for i := 0; i < 20000; i++ {
		base := time.Duration(200+r.Intn(300)) * time.Microsecond
		total := base
		slow := i >= 5000 // stage 3 degrades 5000 requests in: 30 ms per call
		cost := 2 * time.Millisecond
		if slow {
			cost = 30 * time.Millisecond
		}
		isUncertain := r.Intn(10) == 0
		if isUncertain {
			uncertain++
			if g.Admit(Stage3, slo-total) {
				total += cost
				g.Observe(Stage3, i, cost)
			} else {
				degraded++
			}
		}
		lat = append(lat, total)
	}
	// after the slowdown the governor must have learned: measure the tail of the slow phase only
	tail := lat[8000:]
	worst := time.Duration(0)
	over := 0
	for _, l := range tail {
		if l > slo {
			over++
		}
		worst = max(worst, l)
	}
	if frac := float64(over) / float64(len(tail)); frac > 0.001 {
		t.Fatalf("%.3f%% of requests exceeded the SLO after the governor adapted (worst %v)", frac*100, worst)
	}
	if degraded == 0 || degraded > uncertain {
		t.Fatalf("degraded=%d uncertain=%d", degraded, uncertain)
	}
	ran, skipped := g.Stats(Stage3)
	if skipped == 0 || ran == 0 {
		t.Fatalf("ran=%d skipped=%d", ran, skipped)
	}
}

// The offline calibration script writes a file this package accepts.
func TestCalibrationScriptOutputParses(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "dev.jsonl")
	var sb strings.Builder
	r := rand.New(rand.NewSource(4))
	for i := 0; i < 1000; i++ {
		lab := r.Intn(2)
		conf := 40 + 40*lab + r.Intn(20)
		fmt.Fprintf(&sb, "{\"class\":\"SECRET.GENERIC\",\"conf\":%d,\"label\":%d}\n", conf, lab)
	}
	if err := os.WriteFile(in, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "th.json")
	if b, err := exec.Command(py, "../../tools/calibrate.py", in, "-o", out).CombinedOutput(); err != nil {
		t.Fatalf("calibrate.py: %v\n%s", err, b)
	}
	th, err := LoadThresholds(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := th.For("SECRET.GENERIC"); got.TauHi < got.TauLo || got.TauHi == 0 {
		t.Fatalf("implausible thresholds %+v", got)
	}
}
