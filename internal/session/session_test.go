package session

import (
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"
)

func msgs(parts ...string) []string {
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = "user\x00" + p
	}
	return out
}

func TestResolutionOrderHeaderMCPHistoryNew(t *testing.T) {
	m := New(Limits{})
	a := m.Resolve(Input{Tenant: "t", Agent: "a", Header: "my-session"})
	b := m.Resolve(Input{Tenant: "t", Agent: "a", Header: "my-session", MCPSession: "x", History: msgs("hi")})
	if a.ID != b.ID || a.How != "header" {
		t.Fatalf("header must win and be stable: %+v %+v", a, b)
	}
	if o := m.Resolve(Input{Tenant: "other", Agent: "a", Header: "my-session"}); o.ID == a.ID {
		t.Fatal("two tenants share a session through the same header")
	}
	c := m.Resolve(Input{Tenant: "t", Agent: "a", MCPSession: "mcp-1"})
	d := m.Resolve(Input{Tenant: "t", Agent: "a", MCPSession: "mcp-1"})
	if c.ID != d.ID || c.How != "mcp" || c.ID == a.ID {
		t.Fatalf("mcp: %+v %+v", c, d)
	}
}

func TestHistoryChainKeepsOneSessionAsTheConversationGrows(t *testing.T) {
	m := New(Limits{})
	r1 := m.Resolve(Input{Tenant: "t", Agent: "a", History: msgs("sys", "q1")})
	r2 := m.Resolve(Input{Tenant: "t", Agent: "a", History: msgs("sys", "q1", "a1", "q2")})
	r3 := m.Resolve(Input{Tenant: "t", Agent: "a", History: msgs("sys", "q1", "a1", "q2", "a2", "q3")})
	if r1.How != "new" || r2.ID != r1.ID || r3.ID != r1.ID || r2.How != "history" {
		t.Fatalf("%+v %+v %+v", r1, r2, r3)
	}
	// an unrelated conversation is a different session; the same words under another tenant too
	if o := m.Resolve(Input{Tenant: "t", Agent: "a", History: msgs("sys", "other")}); o.ID == r1.ID {
		t.Fatal("unrelated conversations were merged")
	}
	if o := m.Resolve(Input{Tenant: "t2", Agent: "a", History: msgs("sys", "q1", "a1", "q2")}); o.ID == r1.ID {
		t.Fatal("conversations were merged across tenants")
	}
}

func TestEditedHistoryBranchesWithAParent(t *testing.T) {
	m := New(Limits{})
	base := m.Resolve(Input{Tenant: "t", Agent: "a", History: msgs("sys", "q1", "a1", "q2")})
	// the user edits q2 and continues: the shared prefix is shorter than what the session already saw
	br := m.Resolve(Input{Tenant: "t", Agent: "a", History: msgs("sys", "q1", "a1", "q2-edited")})
	if br.ID == base.ID || br.Parent != base.ID {
		t.Fatalf("no branch: %+v (base %+v)", br, base)
	}
	if m.Parent(br.ID) != base.ID {
		t.Fatal("parent not recorded")
	}
	// the original conversation still resolves to the original session
	if again := m.Resolve(Input{Tenant: "t", Agent: "a", History: msgs("sys", "q1", "a1", "q2", "a2", "q3")}); again.ID != base.ID {
		t.Fatalf("the original line was lost: %+v", again)
	}
}

func TestTruncatedOrSummarisedHistoryStartsANewSessionNotAnError(t *testing.T) {
	m := New(Limits{})
	a := m.Resolve(Input{Tenant: "t", Agent: "a", History: msgs("sys", "q1", "a1", "q2")})
	// a client that replaces the old turns with a summary: no known prefix
	b := m.Resolve(Input{Tenant: "t", Agent: "a", History: msgs("summary of the conversation so far", "q3")})
	if b.ID == a.ID || b.How != "new" {
		t.Fatalf("%+v", b)
	}
}

func TestIdleWindowIsTheLastResort(t *testing.T) {
	now := time.Unix(0, 0)
	m := New(Limits{IdleWindow: time.Minute})
	m.Now = func() time.Time { return now }
	a := m.Resolve(Input{Tenant: "t", Agent: "a"})
	now = now.Add(30 * time.Second)
	if b := m.Resolve(Input{Tenant: "t", Agent: "a"}); b.ID != a.ID || b.How != "idle" {
		t.Fatalf("%+v", b)
	}
	now = now.Add(2 * time.Minute)
	if c := m.Resolve(Input{Tenant: "t", Agent: "a"}); c.ID == a.ID {
		t.Fatal("the idle window never closed")
	}
	if d := m.Resolve(Input{Tenant: "t", Agent: "other-agent"}); d.ID == a.ID {
		t.Fatal("the idle window crossed agents")
	}
}

func TestTagIndexAndPredicatesPerSession(t *testing.T) {
	m := New(Limits{MaxTagsPerSess: 3})
	id := m.Resolve(Input{Tenant: "t", Agent: "a", Header: "s"}).ID
	for i := 0; i < 5; i++ {
		var tag [16]byte
		tag[0] = byte(i)
		m.AddTag("t", id, tag, TagInfo{Class: "PCI.PAN", Tool: fmt.Sprint("tool", i)})
	}
	var first, last [16]byte
	first[0], last[0] = 0, 4
	if _, ok := m.LookupTag("t", id, first); ok {
		t.Fatal("the oldest tag was kept beyond the per-session cap")
	}
	if info, ok := m.LookupTag("t", id, last); !ok || info.Tool != "tool4" {
		t.Fatalf("%+v %v", info, ok)
	}
	if _, ok := m.LookupTag("t", "other-session", last); ok {
		t.Fatal("tags leaked across sessions")
	}
	m.AddTagClass("t", id, "PCI.PAN")
	m.AddDestination("t", id, "evil.test")
	v := m.View("t", id)
	if !v.HasTagClass("PCI.PAN") || v.DistinctDestinations() != 1 || v.InjectionFlag() {
		t.Fatalf("%+v", v)
	}
}

// State loss (a restart) must not break requests: the next request just starts over.
func TestStateLossAndRebuild(t *testing.T) {
	m1 := New(Limits{})
	h := msgs("sys", "q1", "a1", "q2")
	a := m1.Resolve(Input{Tenant: "t", Agent: "a", History: h})
	m2 := New(Limits{}) // the gateway restarted
	b := m2.Resolve(Input{Tenant: "t", Agent: "a", History: h})
	c := m2.Resolve(Input{Tenant: "t", Agent: "a", History: append(h, "a2", "q3")})
	if a.ID == b.ID {
		t.Fatal("a new process produced the same id without having the state")
	}
	if b.ID != c.ID {
		t.Fatalf("the rebuilt state did not hold the conversation together: %+v %+v", b, c)
	}
}

func TestConcurrentResolutionOfOneConversation(t *testing.T) {
	m := New(Limits{})
	first := m.Resolve(Input{Tenant: "t", Agent: "a", History: msgs("sys", "q1")})
	var wg sync.WaitGroup
	ids := make([]string, 64)
	for i := range ids {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ids[i] = m.Resolve(Input{Tenant: "t", Agent: "a", History: msgs("sys", "q1", "a1", fmt.Sprint("q", i%2))}).ID
		}(i)
	}
	wg.Wait()
	// two different follow-ups (q0, q1) from the same prefix: each lands in the original session or a branch of it
	for _, id := range ids {
		if id != first.ID && m.Parent(id) != first.ID && m.Parent(id) == "" {
			t.Fatalf("a concurrent request got an unrelated session %s", id)
		}
	}
}

func TestTTLSweepAndLimits(t *testing.T) {
	now := time.Unix(0, 0)
	m := New(Limits{TTL: time.Minute, MaxSessions: 160})
	m.Now = func() time.Time { return now }
	for i := 0; i < 1000; i++ {
		m.Resolve(Input{Tenant: "t", Agent: "a", Header: fmt.Sprint("s", i)})
	}
	if st := m.Stats(); st.Sessions > 200 || st.Evicted == 0 {
		t.Fatalf("the table is not bounded: %+v", st)
	}
	now = now.Add(2 * time.Minute)
	if n := m.Sweep(); n == 0 || m.Stats().Sessions != 0 {
		t.Fatalf("sweep removed %d, %+v", n, m.Stats())
	}
}

// A million synthetic sessions must stay inside the byte budget (the plan's memory-ceiling test).
func TestMemoryCeilingUnderAMillionSessions(t *testing.T) {
	if testing.Short() {
		t.Skip("one million sessions")
	}
	const budget = 64 << 20
	m := New(Limits{MaxSessions: 10_000_000, MaxBytes: budget})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < 1_000_000; i++ {
		id := m.Resolve(Input{Tenant: "t", Agent: "a", Header: fmt.Sprint("s", i)}).ID
		m.AddTagClass("t", id, "PCI.PAN")
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	st := m.Stats()
	grown := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("1M sessions: %d kept, %d evicted, estimated %d MiB, heap grew %d MiB (budget %d MiB)", st.Sessions, st.Evicted, st.Bytes>>20, grown>>20, budget>>20)
	if st.Bytes > budget+budget/8 {
		t.Fatalf("estimated state %d bytes exceeds the %d budget", st.Bytes, budget)
	}
	if grown > 3*budget {
		t.Fatalf("real heap grew %d MiB for a %d MiB budget: the estimate is too optimistic", grown>>20, budget>>20)
	}
}
