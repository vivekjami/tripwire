package approvals

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newStore() (*Store, *time.Time) {
	now := time.Unix(1_000_000, 0)
	return &Store{Now: func() time.Time { return now }}, &now
}

func req(t *testing.T, s *Store, args string) Grant {
	t.Helper()
	h, err := CanonicalHash([]byte(args))
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.Request("agent1", "acme", "send_email", h, "PCI.PAN", "r1", 7)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func hash(t *testing.T, args string) string {
	h, err := CanonicalHash([]byte(args))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestCanonicalHashIgnoresFormattingAndOrderOnly(t *testing.T) {
	a := hash(t, `{"to":"a@x.com","body":"hi","n":1}`)
	b := hash(t, "{ \"n\": 1,\n \"body\": \"hi\", \"to\": \"a@x.com\" }")
	if a != b {
		t.Fatal("formatting changed the hash")
	}
	for _, other := range []string{`{"to":"a@x.com","body":"hi","n":2}`, `{"to":"a@x.org","body":"hi","n":1}`, `{"to":"a@x.com","body":"hi ","n":1}`, `{"to":"a@x.com","body":"hi","n":1.0}`} {
		if hash(t, other) == a {
			t.Fatalf("a different call hashes the same: %s", other)
		}
	}
	if _, err := CanonicalHash([]byte(`{bad`)); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

func TestApproveOnceAndOnlyOnce(t *testing.T) {
	s, _ := newStore()
	g := req(t, s, `{"to":"a@x.com"}`)
	if err := s.Consume(g.ID, "agent1", "send_email", g.ArgsHash, 7); err != ErrNotApproved {
		t.Fatalf("pending request consumed: %v", err)
	}
	if _, err := s.Approve(g.ID, "alice", "customer asked"); err != nil {
		t.Fatal(err)
	}
	if err := s.Consume(g.ID, "agent1", "send_email", g.ArgsHash, 7); err != nil {
		t.Fatalf("the approved retry was refused: %v", err)
	}
	if err := s.Consume(g.ID, "agent1", "send_email", g.ArgsHash, 7); err != ErrUsed {
		t.Fatalf("a grant was used twice: %v", err)
	}
}

// The grant is for exactly one call: any change after approval is refused (TOCTOU).
func TestAlteredCallsAreRefused(t *testing.T) {
	cases := map[string]func(g Grant) (agent, tool, hash string, ver uint32){
		"altered arguments": func(g Grant) (string, string, string, uint32) {
			return "agent1", "send_email", hash(t, `{"to":"evil@x.com"}`), 7
		},
		"another agent":   func(g Grant) (string, string, string, uint32) { return "agent2", "send_email", g.ArgsHash, 7 },
		"another tool":    func(g Grant) (string, string, string, uint32) { return "agent1", "delete_all", g.ArgsHash, 7 },
		"policy reloaded": func(g Grant) (string, string, string, uint32) { return "agent1", "send_email", g.ArgsHash, 8 },
	}
	for name, mod := range cases {
		s, _ := newStore()
		g := req(t, s, `{"to":"a@x.com"}`)
		s.Approve(g.ID, "alice", "")
		a, tool, h, v := mod(g)
		if err := s.Consume(g.ID, a, tool, h, v); err != ErrMismatch {
			t.Errorf("%s: %v", name, err)
		}
		// the failed attempt must not burn the grant: the genuine retry still works
		if err := s.Consume(g.ID, "agent1", "send_email", g.ArgsHash, 7); err != nil {
			t.Errorf("%s: the genuine retry failed afterwards: %v", name, err)
		}
	}
}

func TestExpiryAndDenial(t *testing.T) {
	s, now := newStore()
	s.PendingTTL, s.GrantTTL = time.Minute, time.Minute
	g := req(t, s, `{"a":1}`)
	*now = now.Add(2 * time.Minute)
	if _, err := s.Approve(g.ID, "alice", ""); err != ErrState {
		t.Fatalf("a stale request was approved: %v", err)
	}
	g = req(t, s, `{"a":2}`)
	s.Approve(g.ID, "alice", "")
	*now = now.Add(2 * time.Minute)
	if err := s.Consume(g.ID, "agent1", "send_email", g.ArgsHash, 7); err != ErrExpired && err != ErrUnknown {
		t.Fatalf("an expired grant was accepted: %v", err)
	}
	g = req(t, s, `{"a":3}`)
	if _, err := s.Deny(g.ID, "bob", "no"); err != nil {
		t.Fatal(err)
	}
	if err := s.Consume(g.ID, "agent1", "send_email", g.ArgsHash, 7); err != ErrNotApproved {
		t.Fatalf("a denied request was consumed: %v", err)
	}
}

func TestIdenticalOpenRequestsShareAnID(t *testing.T) {
	s, _ := newStore()
	a, b := req(t, s, `{"x":1}`), req(t, s, `{ "x" : 1 }`)
	if a.ID != b.ID || len(s.Pending()) != 1 {
		t.Fatalf("duplicate requests: %s %s pending=%d", a.ID, b.ID, len(s.Pending()))
	}
}

func TestServiceDownDenies(t *testing.T) {
	s, _ := newStore()
	g := req(t, s, `{"x":1}`)
	s.Approve(g.ID, "alice", "")
	s.SetDown(true)
	if _, err := s.Request("agent1", "acme", "t", "h", "c", "r", 1); err != ErrUnavailable {
		t.Fatalf("request while down: %v", err)
	}
	if err := s.Consume(g.ID, "agent1", "send_email", g.ArgsHash, 7); err != ErrUnavailable {
		t.Fatalf("consume while down: %v", err)
	}
}

func TestConcurrentConsumeSucceedsOnce(t *testing.T) {
	s, _ := newStore()
	g := req(t, s, `{"x":1}`)
	s.Approve(g.ID, "alice", "")
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.Consume(g.ID, "agent1", "send_email", g.ArgsHash, 7) == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d consumers succeeded", ok.Load())
	}
}

func TestAuditEventsAreEmitted(t *testing.T) {
	s, _ := newStore()
	var kinds []string
	s.OnEvent = func(e Event) { kinds = append(kinds, e.Kind) }
	g := req(t, s, `{"x":1}`)
	s.Approve(g.ID, "alice", "ok")
	s.Consume(g.ID, "agent1", "send_email", g.ArgsHash, 7)
	s.Consume(g.ID, "agent1", "send_email", g.ArgsHash, 7)
	want := []string{"requested", "approved", "consumed", "rejected"}
	if len(kinds) != len(want) {
		t.Fatalf("events %v", kinds)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("events %v, want %v", kinds, want)
		}
	}
}
