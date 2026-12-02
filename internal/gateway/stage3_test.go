package gateway

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/sidecar"
)

type fixedModel struct {
	score float32
	delay time.Duration
}

func (m fixedModel) Predict(items [][]byte, out []float32) {
	time.Sleep(m.delay)
	for i := range out {
		out[i] = m.score
	}
}
func (fixedModel) Card() sidecar.Card { return sidecar.Card{Name: "fixed"} }

func startSidecar(t *testing.T, m sidecar.Model) string {
	t.Helper()
	return startSidecarModel(t, sidecar.ModelSecret, m)
}

func startSidecarModel(t *testing.T, id sidecar.ModelID, m sidecar.Model) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "twclf.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &sidecar.Server{Models: map[sidecar.ModelID]sidecar.Model{id: m}}
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, l); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return sock
}

// SECRET.GENERIC at confidence 65 (a plain value after "password") is uncertain between 40 and 90.
const uncertainThresholds = `{"version":1,"default":{"tau_lo":85,"tau_hi":85,"on_uncertain":"act"},
 "classes":{"SECRET.GENERIC":{"tau_lo":40,"tau_hi":90,"on_uncertain":"%s"}}}`

func stage3Cfg(t *testing.T, sock, onUncertain string, budget time.Duration) func(*config.Config) {
	th := filepath.Join(t.TempDir(), "th.json")
	writeFile(t, th, strings.Replace(uncertainThresholds, "%s", onUncertain, 1))
	return func(c *config.Config) {
		c.Policy.File = withPolicyFile(t, redactPolicy)
		c.Inspect.Stages = config.Stages{T3: config.T3{Enabled: true, StrictTailHold: true}}
		c.Inspect.Stage3 = config.Stage3{Enabled: true, Socket: sock, ThresholdsFile: th, Budget: budget, BreakerFailures: 3, BreakerCooldown: time.Hour}
	}
}

func upstreamSaw(t *testing.T, rec *recorder, want string) bool {
	t.Helper()
	_, _, got := rec.snapshot()
	return strings.Contains(string(got), want)
}

func TestStage3ConfirmsAndRejectsUncertainSpans(t *testing.T) {
	const body = "the password=correct9horse is set"
	for _, c := range []struct {
		score    float32
		redacted bool
	}{{0.95, true}, {0.05, false}} {
		r, rec := startAPI(t, mockUpstream(), stage3Cfg(t, startSidecar(t, fixedModel{score: c.score}), "record", 50*time.Millisecond))
		post(t, r, chatBody(body), nil)
		if saw := upstreamSaw(t, rec, "correct9horse"); saw == c.redacted {
			t.Errorf("stage-3 score %v: value in upstream request = %v, want redacted=%v", c.score, saw, c.redacted)
		}
	}
}

func TestStage3UnavailableFallsBackToOnUncertain(t *testing.T) {
	for _, c := range []struct {
		onUncertain string
		redacted    bool
	}{{"act", true}, {"record", false}, {"allow", false}} {
		r, rec := startAPI(t, mockUpstream(), stage3Cfg(t, filepath.Join(t.TempDir(), "nobody-home.sock"), c.onUncertain, 20*time.Millisecond))
		resp, _ := post(t, r, chatBody("the password=correct9horse is set"), nil)
		if resp.StatusCode != 200 {
			t.Fatalf("a dead sidecar failed the request: %d", resp.StatusCode)
		}
		if saw := upstreamSaw(t, rec, "correct9horse"); saw == c.redacted {
			t.Errorf("on_uncertain=%s: value in upstream request = %v, want redacted=%v", c.onUncertain, saw, c.redacted)
		}
		if n := counterValue(r.s.insp.stage3.degraded.WithLabelValues("SECRET.GENERIC")); n < 1 {
			t.Errorf("on_uncertain=%s: degraded counter %v", c.onUncertain, n)
		}
	}
}

// A throttled sidecar must not drag requests past the budget: calls return at the deadline, the governor
// learns the cost, and later requests skip stage 3 entirely.
func TestStage3SlowSidecarIsBoundedAndGovernorLearns(t *testing.T) {
	r, _ := startAPI(t, mockUpstream(), stage3Cfg(t, startSidecar(t, fixedModel{score: 0.9, delay: 80 * time.Millisecond}), "act", 15*time.Millisecond))
	var worst time.Duration
	for i := 0; i < 8; i++ {
		t0 := time.Now()
		post(t, r, chatBody("the password=correct9horse"+string(rune('a'+i))+" is set"), nil)
		worst = max(worst, time.Since(t0))
	}
	if worst > 120*time.Millisecond { // generous: the budget is 15 ms, the rest is the mock upstream and host noise
		t.Fatalf("a slow sidecar held a request for %v", worst)
	}
	s3 := r.s.insp.stage3
	if counterValue(s3.calls.WithLabelValues("deadline")) < 1 {
		t.Error("no deadline result recorded")
	}
	// once the governor has seen the cost, it stops asking
	if counterValue(s3.calls.WithLabelValues("skipped_budget")) < 1 {
		t.Error("the governor never skipped stage 3 after it proved too slow")
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func counterValue(c prometheus.Counter) float64 {
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		return -1
	}
	return m.GetCounter().GetValue()
}
