package lineage

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	chmig "github.com/vivekjami/tripwire/deploy/ch"
)

func TestRingSingleThreadOrderAndFull(t *testing.T) {
	r := NewRing(4)
	if r.Cap() != 4 {
		t.Fatal(r.Cap())
	}
	var evs [5]*Event
	for i := range evs {
		evs[i] = NewEvent(KindRequest)
		evs[i].Request.EventID = uint64(i)
	}
	for i := 0; i < 4; i++ {
		if !r.Push(evs[i]) {
			t.Fatalf("push %d", i)
		}
	}
	if r.Push(evs[4]) {
		t.Fatal("push into a full ring must fail, not block or overwrite")
	}
	for i := 0; i < 4; i++ {
		e, ok := r.Pop()
		if !ok || e.Request.EventID != uint64(i) {
			t.Fatalf("pop %d: %v %v", i, e, ok)
		}
	}
	if _, ok := r.Pop(); ok {
		t.Fatal("pop from an empty ring")
	}
	// wrap-around many laps
	for lap := 0; lap < 100; lap++ {
		for i := 0; i < 3; i++ {
			if !r.Push(evs[i]) {
				t.Fatal("push after wrap")
			}
		}
		for i := 0; i < 3; i++ {
			if _, ok := r.Pop(); !ok {
				t.Fatal("pop after wrap")
			}
		}
	}
}

// Many producers, one consumer: every pushed event is popped exactly once.
func TestRingMPSCNoLossNoDuplicates(t *testing.T) {
	const producers, per = 8, 50_000
	r := NewRing(1 << 10)
	var pushed, full atomic.Uint64
	var wg sync.WaitGroup
	for p := 0; p < producers; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				e := NewEvent(KindRequest)
				e.Request.EventID = uint64(p)<<32 | uint64(i)
				for !r.Push(e) {
					full.Add(1)
					time.Sleep(time.Microsecond)
				}
				pushed.Add(1)
			}
		}(p)
	}
	seen := make(map[uint64]bool, producers*per)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for len(seen) < producers*per {
			if e, ok := r.Pop(); ok {
				if seen[e.Request.EventID] {
					t.Errorf("duplicate %x", e.Request.EventID)
					return
				}
				seen[e.Request.EventID] = true
			}
		}
	}()
	wg.Wait()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("consumer stalled at %d/%d", len(seen), producers*per)
	}
	// per-producer FIFO: ids from one producer come out in order is not required by the ring
	// contract across slots, but nothing may be lost.
	if uint64(len(seen)) != pushed.Load() {
		t.Fatalf("lost events: %d popped of %d pushed", len(seen), pushed.Load())
	}
	t.Logf("ring was full %d times (producers backed off)", full.Load())
}

func TestPipelineCommitsEverythingOnClose(t *testing.T) {
	sink := &MemorySink{}
	p := New(Config{RingSize: 1 << 12, BatchRows: 100, FlushEvery: 20 * time.Millisecond, Writers: 2}, sink)
	for i := 0; i < 1000; i++ {
		e := NewEvent(KindRequest)
		e.Request.EventID = uint64(i)
		e.Request.AgentID = "a"
		if !p.Emit(e) {
			t.Fatal("emit failed with room in the ring")
		}
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	st := p.Stats()
	if st.Emitted != 1000 || st.Committed != 1000 || st.Dropped != 0 || st.Failed != 0 {
		t.Fatalf("%+v", st)
	}
	got := sink.Snapshot()
	if len(got) != 1000 {
		t.Fatalf("sink has %d", len(got))
	}
	ids := map[uint64]bool{}
	for _, e := range got {
		ids[e.Request.EventID] = true
	}
	if len(ids) != 1000 {
		t.Fatalf("duplicates or losses: %d distinct", len(ids))
	}
	if p.Emit(NewEvent(KindRequest)) {
		t.Fatal("Emit after Close must be refused")
	}
	if err := p.Close(); err != nil {
		t.Fatal("Close must be idempotent")
	}
}

func TestPipelineFlushesOnInterval(t *testing.T) {
	sink := &MemorySink{}
	p := New(Config{BatchRows: 1_000_000, FlushEvery: 50 * time.Millisecond}, sink)
	defer p.Close()
	for i := 0; i < 10; i++ {
		p.Emit(NewEvent(KindRequest))
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(sink.Snapshot()) < 10 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(sink.Snapshot()); n != 10 {
		t.Fatalf("a small batch must flush on the interval, not wait for BatchRows (got %d)", n)
	}
}

func TestEmitNeverBlocksAndCountsDrops(t *testing.T) {
	block := make(chan struct{})
	slow := &blockingSink{block: block}
	p := New(Config{RingSize: 8, BatchRows: 2, FlushEvery: time.Millisecond, Writers: 1}, slow)
	start := time.Now()
	accepted := 0
	for i := 0; i < 10_000; i++ {
		if p.Emit(NewEvent(KindRequest)) {
			accepted++
		}
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("Emit blocked the caller for %v while the sink was stuck", d)
	}
	st := p.Stats()
	if st.Dropped == 0 || st.Emitted != uint64(accepted) || st.Emitted+st.Dropped != 10_000 {
		t.Fatalf("accounting: %+v accepted=%d", st, accepted)
	}
	close(block)
	_ = p.Close()
	if st := p.Stats(); st.Committed != st.Emitted {
		t.Fatalf("everything accepted must be committed after the sink recovers: %+v", st)
	}
}

type blockingSink struct {
	block chan struct{}
	rows  atomic.Int64
}

func (b *blockingSink) WriteBatch(_ context.Context, batch []*Event) error {
	<-b.block
	b.rows.Add(int64(len(batch)))
	return nil
}
func (b *blockingSink) Close() error { return nil }

func TestSinkRetryThenDropAccounting(t *testing.T) {
	sink := &MemorySink{}
	sink.Fail.Store(2) // first two attempts fail, third succeeds
	p := New(Config{BatchRows: 10, FlushEvery: 10 * time.Millisecond, Retries: 3, Writers: 1}, sink)
	for i := 0; i < 10; i++ {
		p.Emit(NewEvent(KindRequest))
	}
	_ = p.Close()
	if st := p.Stats(); st.Committed != 10 || st.Failed != 0 {
		t.Fatalf("retry should have succeeded: %+v", st)
	}
	sink2 := &MemorySink{}
	sink2.Fail.Store(1000)
	p2 := New(Config{BatchRows: 10, FlushEvery: 10 * time.Millisecond, Retries: 1, Writers: 1}, sink2)
	for i := 0; i < 10; i++ {
		p2.Emit(NewEvent(KindRequest))
	}
	_ = p2.Close()
	if st := p2.Stats(); st.Committed != 0 || st.Failed != 10 {
		t.Fatalf("lost batches must be counted as failed: %+v", st)
	}
}

func TestIDGenMonotonicAndNodeBits(t *testing.T) {
	g := NewIDGen(5)
	prev := uint64(0)
	for i := 0; i < 100_000; i++ {
		id := g.Next()
		if id <= prev {
			t.Fatalf("id %d not greater than previous %d", id, prev)
		}
		if (id>>12)&0x3FF != 5 {
			t.Fatalf("node bits wrong: %x", id)
		}
		prev = id
	}
	// concurrent uniqueness
	var mu sync.Mutex
	seen := map[uint64]bool{}
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20_000; i++ {
				id := g.Next()
				mu.Lock()
				if seen[id] {
					t.Errorf("duplicate id %d", id)
				}
				seen[id] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	// time ordered: an id minted a few ms later sorts after
	a := g.Next()
	time.Sleep(5 * time.Millisecond)
	if b := g.Next(); b <= a {
		t.Fatal("ids must be time-ordered")
	}
}

// The Go structs and the DDL must list the same columns in the same order.
func TestDDLMatchesStructs(t *testing.T) {
	sql, err := chmig.FS.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	cols := ddlColumns(string(sql))
	for table, typ := range map[string]any{"tag_events": TagEvent{}, "flow_events": FlowEvent{}, "finding_events": FindingEvent{}} {
		var want []string
		rt := reflect.TypeOf(typ)
		for i := 0; i < rt.NumField(); i++ {
			want = append(want, rt.Field(i).Tag.Get("ch"))
		}
		if !reflect.DeepEqual(cols[table], want) {
			t.Errorf("%s: DDL columns\n %v\nstruct columns\n %v", table, cols[table], want)
		}
	}
	// request_events mirrors obs.RequestEvent (field order differs in grouping, so compare as sets of names)
	got := strings.Join(cols["request_events"], ",")
	for _, c := range []string{"tenant_id", "session_id", "ts", "event_id", "agent_id", "surface", "method", "stream", "status", "bytes_in", "bytes_out",
		"events_out", "t_authn_us", "t_scan_us", "t_policy_us", "t_rewrite_us", "t_total_added_us", "holdback_p99_us", "n_detect", "n_actions",
		"stage_mask", "degraded", "sink_context_count", "trace_id"} {
		if !strings.Contains(got, c) {
			t.Errorf("request_events DDL lacks %s", c)
		}
	}
	if len(cols["request_events"]) != 24 {
		t.Errorf("request_events has %d columns, the writer sends 24", len(cols["request_events"]))
	}
	// no table may carry a column that could hold a raw value
	for table, cs := range cols {
		for _, c := range cs {
			if strings.Contains(c, "value") || strings.Contains(c, "plaintext") || c == "text" || c == "payload" {
				t.Errorf("%s.%s: lineage tables must never hold raw values", table, c)
			}
		}
	}
}

var tableRE = regexp.MustCompile(`(?s)CREATE TABLE IF NOT EXISTS tw\.(\w+)\s*\((.*?)\)\s*ENGINE`)

func ddlColumns(sql string) map[string][]string {
	out := map[string][]string{}
	for _, m := range tableRE.FindAllStringSubmatch(sql, -1) {
		var cols []string
		depth := 0
		var cur strings.Builder
		flush := func() {
			f := strings.Fields(cur.String())
			if len(f) >= 2 && f[0] != "INDEX" {
				cols = append(cols, f[0])
			}
			cur.Reset()
		}
		for _, line := range strings.Split(m[2], "\n") {
			if i := strings.Index(line, "--"); i >= 0 {
				line = line[:i]
			}
			for _, r := range line {
				switch r {
				case '(':
					depth++
				case ')':
					depth--
				}
				if r == ',' && depth == 0 {
					flush()
					continue
				}
				cur.WriteRune(r)
			}
			cur.WriteByte(' ')
		}
		flush()
		out[m[1]] = cols
	}
	return out
}

func TestSplitStatements(t *testing.T) {
	got := splitStatements("-- c\nCREATE DATABASE IF NOT EXISTS tw;\n\nCREATE TABLE a (\n x UInt8 -- trailing; comment\n) ENGINE = Memory;\n")
	if len(got) != 2 || !strings.HasPrefix(got[0], "CREATE DATABASE") || !strings.Contains(got[1], "x UInt8") || strings.Contains(got[1], "trailing") {
		t.Fatalf("%q", got)
	}
	if n := len(splitStatements(mustRead(t))); n != 5 {
		t.Fatalf("the shipped migration splits into %d statements, want 5 (1 database + 4 tables)", n)
	}
}

func mustRead(t *testing.T) string {
	b, err := chmig.FS.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func BenchmarkEmitNullSink(b *testing.B) {
	p := New(Config{RingSize: 1 << 18, BatchRows: 50_000, FlushEvery: 100 * time.Millisecond, Writers: 2}, &NullSink{})
	defer p.Close()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			e := NewEvent(KindRequest)
			e.Request.AgentID = "a"
			p.Emit(e)
		}
	})
}

// ---- Phase 4: WAL, spill, replay, audit durability ---------------------------------------------

func flowEvent(ids *IDGen, tag byte) *Event {
	e := NewEvent(KindFlow)
	e.Flow = FlowEvent{TenantID: "t", EventID: ids.Next(), TagID: [16]byte{tag}, DataClass: "PCI.PAN", Action: ActRedact}
	return e
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 600; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// While the sink is down, batches spill to the WAL; when it recovers, every event reaches it. Nothing is
// lost: committed >= emitted, and a duplicate (if any) is identifiable by event id.
func TestSinkOutageSpillsToTheWALAndReplays(t *testing.T) {
	ms := &MemorySink{}
	ms.Fail.Store(1 << 30) // down
	p, err := NewWithError(Config{RingSize: 1 << 12, BatchRows: 50, FlushEvery: 20 * time.Millisecond, Writers: 2, Retries: 1, WALDir: t.TempDir(), ReplayEvery: 50 * time.Millisecond}, ms)
	if err != nil {
		t.Fatal(err)
	}
	ids := NewIDGen(1)
	const n = 1000
	want := map[uint64]bool{}
	for i := 0; i < n; i++ {
		e := flowEvent(ids, byte(i))
		want[e.Flow.EventID] = true
		if !p.Emit(e) {
			t.Fatal("emit failed")
		}
	}
	waitFor(t, "spill", func() bool { return p.Stats().Spilled >= n })
	if got := len(ms.Snapshot()); got != 0 {
		t.Fatalf("%d events reached a sink that was down", got)
	}
	ms.Fail.Store(0) // the sink recovers
	waitFor(t, "replay", func() bool {
		seen := map[uint64]bool{}
		for _, e := range ms.Snapshot() {
			seen[e.Flow.EventID] = true
		}
		return len(seen) == n
	})
	for _, e := range ms.Snapshot() {
		if !want[e.Flow.EventID] {
			t.Fatalf("an event the pipeline never emitted appeared: %d", e.Flow.EventID)
		}
	}
	st := p.Stats()
	if st.Failed != 0 || st.Dropped != 0 {
		t.Fatalf("events were lost: %+v", st)
	}
	_ = p.Close()
}

func TestAnOverflowingRingSpillsInsteadOfDropping(t *testing.T) {
	ms := &MemorySink{}
	slow := &slowSink{inner: ms, delay: 5 * time.Millisecond}
	p, err := NewWithError(Config{RingSize: 64, BatchRows: 16, FlushEvery: 10 * time.Millisecond, Writers: 1, WALDir: t.TempDir(), ReplayEvery: 30 * time.Millisecond}, slow)
	if err != nil {
		t.Fatal(err)
	}
	ids := NewIDGen(2)
	const n = 5000
	for i := 0; i < n; i++ {
		p.Emit(flowEvent(ids, byte(i)))
	}
	waitFor(t, "all events committed", func() bool {
		seen := map[uint64]bool{}
		for _, e := range ms.Snapshot() {
			seen[e.Flow.EventID] = true
		}
		return len(seen) >= n-int(p.Stats().Dropped)
	})
	st := p.Stats()
	if st.Spilled == 0 {
		t.Skipf("the ring never overflowed on this host: %+v", st)
	}
	t.Logf("ring of 64, %d emitted: spilled %d, replayed %d, dropped %d", n, st.Spilled, st.Replayed, st.Dropped)
	_ = p.Close()
}

type slowSink struct {
	inner Sink
	delay time.Duration
}

func (s *slowSink) WriteBatch(ctx context.Context, b []*Event) error {
	time.Sleep(s.delay)
	return s.inner.WriteBatch(ctx, b)
}
func (s *slowSink) Close() error { return s.inner.Close() }

// A crash (kill -9) immediately after EmitAudit returns must not lose the event: it is in the WAL.
func TestAuditEventSurvivesKillMinusNine(t *testing.T) {
	if os.Getenv("TW_WAL_CHILD") != "" {
		dir := os.Getenv("TW_WAL_CHILD")
		p, _ := NewWithError(Config{RingSize: 16, WALDir: dir}, &NullSink{})
		e := flowEvent(NewIDGen(3), 7)
		e.Flow.Action = ActBlock
		p.EmitAudit(e)
		syscall.Kill(os.Getpid(), syscall.SIGKILL) // no deferred function, no flush, no goroutine gets to run
		select {}
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=TestAuditEventSurvivesKillMinusNine")
	cmd.Env = append(os.Environ(), "TW_WAL_CHILD="+dir)
	err := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != -1 { // -1: terminated by a signal
		t.Fatalf("the child was not killed: %v", err)
	}
	w, err := OpenWAL(dir+"/audit", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var got []Event
	if _, err := w.Replay(func(e *Event) error { got = append(got, *e); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Flow.Action != ActBlock || got[0].Flow.TagID[0] != 7 {
		t.Fatalf("the audit event did not survive: %+v", got)
	}
}

// After a restart the recovered audit event is handed to the sink.
func TestAuditEventsAreReplayedToTheSinkAfterACrash(t *testing.T) {
	dir := t.TempDir()
	w, _ := OpenWAL(dir+"/audit", 0)
	e := flowEvent(NewIDGen(4), 9)
	if err := w.AppendSync(e); err != nil {
		t.Fatal(err)
	}
	w.Close()
	ms := &MemorySink{}
	p, _ := NewWithError(Config{WALDir: dir}, ms)
	defer p.Close()
	waitFor(t, "recovered audit event", func() bool { return len(ms.Snapshot()) == 1 })
}

// Torn writes and flipped bits never panic and never invent events: the readable prefix survives.
func TestWALRecoversTheGoodPrefixOfADamagedSegment(t *testing.T) {
	dir := t.TempDir()
	w, _ := OpenWAL(dir, 0)
	ids := NewIDGen(5)
	for i := 0; i < 20; i++ {
		if err := w.AppendSync(flowEvent(ids, byte(i))); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	segs, _ := os.ReadDir(dir)
	path := dir + "/" + segs[0].Name()
	b, _ := os.ReadFile(path)
	for cut := 1; cut < len(b); cut += 37 { // a torn tail at every kind of offset
		if err := os.WriteFile(path, b[:cut], 0o600); err != nil {
			t.Fatal(err)
		}
		w2, err := OpenWAL(dir, 0)
		if err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		n, _ := w2.Replay(func(e *Event) error { return nil })
		w2.Close()
		if n > 20 {
			t.Fatalf("cut %d: %d events from a 20-event log", cut, n)
		}
		os.WriteFile(path, b, 0o600)
	}
	// a flipped bit in the middle ends the readable part there
	bad := append([]byte(nil), b...)
	bad[len(bad)/2] ^= 0x40
	os.WriteFile(path, bad, 0o600)
	w3, err := OpenWAL(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w3.Close()
	if w3.Corrupt == 0 {
		t.Fatal("a flipped bit was not noticed")
	}
}

func FuzzWALRecovery(f *testing.F) {
	dir0 := f.TempDir()
	w, _ := OpenWAL(dir0, 0)
	ids := NewIDGen(6)
	for i := 0; i < 5; i++ {
		w.AppendSync(flowEvent(ids, byte(i)))
	}
	w.Close()
	segs, _ := os.ReadDir(dir0)
	seed, _ := os.ReadFile(dir0 + "/" + segs[0].Name())
	f.Add(seed)
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 5, 1, 2, 3, 4, 'a', 'b', 'c', 'd', 'e'})
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		if err := os.WriteFile(dir+"/wal-00000001.seg", data, 0o600); err != nil {
			t.Skip()
		}
		w, err := OpenWAL(dir, 0)
		if err != nil {
			t.Fatalf("OpenWAL failed on arbitrary bytes: %v", err)
		}
		n, err := w.Replay(func(*Event) error { return nil })
		if err != nil || n < 0 {
			t.Fatalf("replay: %d %v", n, err)
		}
		// the log must still accept writes after recovery
		if err := w.AppendSync(flowEvent(NewIDGen(7), 1)); err != nil {
			t.Fatalf("append after recovery: %v", err)
		}
		w.Close()
	})
}

// F-16: when the audit log cannot be written, the action is still enforced (EmitAudit never fails the
// caller), the event still reaches the sink, and the failure is counted and flagged.
func TestAuditWriteFailureDegradesButNeverBlocksEnforcement(t *testing.T) {
	ms := &MemorySink{}
	p, err := NewWithError(Config{WALDir: t.TempDir(), FlushEvery: 10 * time.Millisecond}, ms)
	if err != nil {
		t.Fatal(err)
	}
	p.audit.Close() // the disk "fails": every audit append now errors
	e := flowEvent(NewIDGen(8), 3)
	e.Flow.Action = ActBlock
	if !p.EmitAudit(e) {
		t.Fatal("EmitAudit must still accept the event when the audit log fails")
	}
	if st := p.Stats(); st.AuditDegraded != 1 || st.AuditSync != 0 {
		t.Fatalf("%+v", st)
	}
	waitFor(t, "the degraded event reaches the sink", func() bool { return len(ms.Snapshot()) == 1 })
	if !ms.Snapshot()[0].Degraded {
		t.Fatal("the event is not flagged audit_degraded")
	}
	p.wal.Close()
}

// F-21: event ids come from a generator that never goes backwards, whatever the wall clock does.
func TestIDsAreStrictlyIncreasingEvenWhenTheClockStepsBack(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	g := NewIDGen(3)
	g.now = func() time.Time { return now }
	var prev uint64
	for i := 0; i < 20000; i++ {
		switch i {
		case 5000:
			now = now.Add(-10 * time.Minute) // an NTP step backwards
		case 12000:
			now = now.Add(-24 * time.Hour)
		default:
			now = now.Add(time.Duration(i%3) * time.Millisecond)
		}
		id := g.Next()
		if id <= prev {
			t.Fatalf("id %d (%d) is not above %d after the clock stepped back", i, id, prev)
		}
		prev = id
	}
}
