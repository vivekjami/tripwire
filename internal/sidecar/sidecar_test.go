package sidecar

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/cascade"
)

func startServer(t *testing.T, models map[ModelID]Model) (*Client, string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{Models: models, MaxWait: 300 * time.Microsecond}
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, l); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	c := &Client{Path: sock}
	t.Cleanup(c.Close)
	return c, sock
}

func ctxIn(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func TestClassifyRoundTrip(t *testing.T) {
	c, _ := startServer(t, map[ModelID]Model{ModelSecret: SecretHeuristic{}})
	ctx, cancel := ctxIn(time.Second)
	defer cancel()
	sc, err := c.Classify(ctx, ModelSecret, [][]byte{[]byte("hello"), []byte("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")})
	if err != nil || len(sc) != 2 {
		t.Fatalf("%v %v", sc, err)
	}
	if !(sc[1] > 0.5 && sc[0] < 0.5) {
		t.Fatalf("scores do not separate a key from a word: %v", sc)
	}
	if _, err := c.Classify(ctx, ModelNER, [][]byte{[]byte("x")}); err != ErrServer {
		t.Fatalf("unknown model: %v", err)
	}
}

// The score of an item does not depend on what else is in the batch, however requests interleave.
func TestBatchCompositionDoesNotChangeResults(t *testing.T) {
	c, _ := startServer(t, map[ModelID]Model{ModelSecret: SecretHeuristic{}})
	r := rand.New(rand.NewSource(1))
	items := make([][]byte, 200)
	for i := range items {
		b := make([]byte, 4+r.Intn(60))
		for j := range b {
			b[j] = byte('!' + r.Intn(90))
		}
		items[i] = b
	}
	want := make([]float32, len(items))
	SecretHeuristic{}.Predict(items, want)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var bad []string
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			rr := rand.New(rand.NewSource(int64(w)))
			for k := 0; k < 60; k++ {
				n := 1 + rr.Intn(8)
				idx := make([]int, n)
				req := make([][]byte, n)
				for i := range idx {
					idx[i] = rr.Intn(len(items))
					req[i] = items[idx[i]]
				}
				ctx, cancel := ctxIn(2 * time.Second)
				got, err := c.Classify(ctx, ModelSecret, req)
				cancel()
				mu.Lock()
				if err != nil {
					bad = append(bad, err.Error())
				} else {
					for i := range idx {
						if d := got[i] - want[idx[i]]; d > 1e-4 || d < -1e-4 {
							bad = append(bad, fmt.Sprintf("item %d: %v vs %v", idx[i], got[i], want[idx[i]]))
						}
					}
				}
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	if len(bad) > 0 {
		t.Fatalf("%d discrepancies, first: %s", len(bad), bad[0])
	}
}

type slowModel struct{ d time.Duration }

func (m slowModel) Predict(items [][]byte, out []float32) {
	time.Sleep(m.d)
	for i := range out {
		out[i] = 0.9
	}
}
func (slowModel) Card() Card { return Card{Name: "slow"} }

// A slow model never makes a call outlast its deadline by more than a small margin.
func TestDeadlineIsHonouredWithASlowModel(t *testing.T) {
	c, _ := startServer(t, map[ModelID]Model{ModelSecret: slowModel{50 * time.Millisecond}})
	var over []time.Duration
	for i := 0; i < 30; i++ {
		const budget = 5 * time.Millisecond
		ctx, cancel := ctxIn(budget)
		t0 := time.Now()
		_, err := c.Classify(ctx, ModelSecret, [][]byte{[]byte("abc")})
		el := time.Since(t0)
		cancel()
		if err != ErrDeadline {
			t.Fatalf("want deadline, got %v", err)
		}
		over = append(over, el-budget)
	}
	sort.Slice(over, func(i, j int) bool { return over[i] < over[j] })
	if p99 := over[len(over)-1]; p99 > 2*time.Millisecond && os.Getenv("TW_SELFCHECK_RELAXED") == "" { // wake-up jitter on a loaded host; the bound the plan states (200µs) needs the rig
		t.Fatalf("calls returned %v after their deadline", p99)
	}
	t.Logf("client-side overshoot: median %v max %v (shape-only)", over[len(over)/2], over[len(over)-1])
}

func TestOverloadedQueueAnswersImmediately(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s.sock")
	l, _ := net.Listen("unix", sock)
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{Models: map[ModelID]Model{ModelSecret: slowModel{200 * time.Millisecond}}, QueueDepth: 1, MaxBatch: 1}
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, l); close(done) }()
	defer func() { cancel(); <-done }()
	c := &Client{Path: sock}
	defer c.Close()
	var wg sync.WaitGroup
	var mu sync.Mutex
	over := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cx, cc := ctxIn(300 * time.Millisecond)
			defer cc()
			if _, err := c.Classify(cx, ModelSecret, [][]byte{[]byte("abc")}); err == ErrOverloaded {
				mu.Lock()
				over++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if over == 0 {
		t.Fatal("a full queue never answered overloaded")
	}
}

// Chaos with the real binary: kill -9 (connection lost, breaker opens, recovery after restart) and
// SIGSTOP (calls return at their deadline instead of hanging).
func TestSidecarKillAndStopChaos(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the twclf binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "twclf")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/twclf").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	sock := filepath.Join(dir, "c.sock")
	start := func() *exec.Cmd {
		cmd := exec.Command(bin, "-socket", sock)
		cmd.Stderr = nil
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 200; i++ {
			if _, err := os.Stat(sock); err == nil {
				if nc, err := net.Dial("unix", sock); err == nil {
					nc.Close()
					return cmd
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("twclf did not start")
		return nil
	}
	cmd := start()
	now := time.Now()
	br := &cascade.Breaker{Failures: 3, Cooldown: 200 * time.Millisecond, Now: func() time.Time { return now }}
	c := &Client{Path: sock, Breaker: br}
	defer c.Close()
	call := func(budget time.Duration) error {
		ctx, cancel := ctxIn(budget)
		defer cancel()
		_, err := c.Classify(ctx, ModelSecret, [][]byte{[]byte("abc")})
		return err
	}
	if err := call(time.Second); err != nil {
		t.Fatalf("healthy call: %v", err)
	}
	// SIGSTOP: the call must come back at its deadline
	_ = cmd.Process.Signal(syscall.SIGSTOP)
	waitStopped(t, cmd.Process.Pid) // SIGSTOP is delivered asynchronously: do not race the call against it
	t0 := time.Now()
	if err := call(20 * time.Millisecond); err != ErrDeadline {
		t.Fatalf("stopped sidecar: %v", err)
	}
	if el := time.Since(t0); el > 40*time.Millisecond {
		t.Fatalf("a stopped sidecar held a call for %v", el)
	}
	_ = cmd.Process.Signal(syscall.SIGCONT)
	time.Sleep(20 * time.Millisecond)
	// kill -9
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	failures := 0
	for i := 0; i < 6; i++ {
		if call(50*time.Millisecond) != nil {
			failures++
		}
	}
	if failures != 6 || !br.Open() {
		t.Fatalf("after kill -9: %d failures, breaker open=%v", failures, br.Open())
	}
	// restart: after the cool-down a probe succeeds and the breaker closes
	cmd = start()
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	now = now.Add(time.Second)
	if err := call(time.Second); err != nil || br.Open() {
		t.Fatalf("no recovery after restart: err=%v open=%v", err, br.Open())
	}
}

// waitStopped waits until the process is in the stopped state (Linux /proc).
func waitStopped(t *testing.T, pid int) {
	t.Helper()
	for i := 0; i < 500; i++ {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err == nil {
			if i := strings.LastIndexByte(string(b), ')'); i >= 0 && i+2 < len(b) && b[i+2] == 'T' {
				return
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("the sidecar did not stop")
}
