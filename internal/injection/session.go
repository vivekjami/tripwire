package injection

import (
	"sync"
	"time"
)

// SessionState is what the policy engine and the analyzer need to know about a session. The real
// implementation arrives with the session manager and lineage store (Phase 4, WP4.1 and WP4.7); this
// package ships an in-memory stand-in with the same interface so the rules and the scenario tests are
// real today.
type SessionState interface {
	SetInjectionFlag(tenant, session string, f Finding)
	AddTagClass(tenant, session, class string)
	AddDestination(tenant, session, dest string)
	View(tenant, session string) SessionView
}

// SessionView is the read side used by policy predicates.
type SessionView interface {
	InjectionFlag() bool
	HasTagClass(class string) bool
	DistinctDestinations() int
	// Flag returns the finding that set the injection flag (zero when none).
	Flag() (Finding, bool)
}

type sess struct {
	flag    *Finding
	classes map[string]bool
	dests   map[string]bool
	touched time.Time
}

// MemSessions is a bounded in-memory SessionState.
type MemSessions struct {
	Max int           // sessions kept (default 100 000); the least recently touched is dropped
	TTL time.Duration // idle lifetime (default 1h)
	Now func() time.Time

	mu sync.Mutex
	m  map[string]*sess
}

func (s *MemSessions) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *MemSessions) get(tenant, session string, create bool) *sess {
	if s.m == nil {
		s.m = map[string]*sess{}
	}
	k := tenant + "\x00" + session
	e := s.m[k]
	ttl := s.TTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	if e != nil && s.now().Sub(e.touched) > ttl {
		delete(s.m, k)
		e = nil
	}
	if e == nil && create {
		max := s.Max
		if max <= 0 {
			max = 100_000
		}
		if len(s.m) >= max { // drop the least recently touched
			var oldest string
			var ot time.Time
			for kk, v := range s.m {
				if oldest == "" || v.touched.Before(ot) {
					oldest, ot = kk, v.touched
				}
			}
			delete(s.m, oldest)
		}
		e = &sess{classes: map[string]bool{}, dests: map[string]bool{}}
		s.m[k] = e
	}
	if e != nil {
		e.touched = s.now()
	}
	return e
}

// SetInjectionFlag marks the session; the first finding is kept as the cause.
func (s *MemSessions) SetInjectionFlag(tenant, session string, f Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.get(tenant, session, true); e.flag == nil {
		e.flag = &f
	}
}

// AddTagClass records that sensitive data of a class entered the session.
func (s *MemSessions) AddTagClass(tenant, session, class string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.get(tenant, session, true).classes[class] = true
}

// AddDestination records a destination the session sent data to.
func (s *MemSessions) AddDestination(tenant, session, dest string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.get(tenant, session, true); len(e.dests) < 1024 {
		e.dests[dest] = true
	}
}

type memView struct {
	flag    *Finding
	classes map[string]bool
	dests   int
}

// View returns a point-in-time copy for one policy evaluation.
func (s *MemSessions) View(tenant, session string) SessionView {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.get(tenant, session, false)
	if e == nil {
		return memView{}
	}
	cl := make(map[string]bool, len(e.classes))
	for k := range e.classes {
		cl[k] = true
	}
	return memView{flag: e.flag, classes: cl, dests: len(e.dests)}
}

func (v memView) InjectionFlag() bool       { return v.flag != nil }
func (v memView) HasTagClass(c string) bool { return v.classes[c] }
func (v memView) DistinctDestinations() int { return v.dests }
func (v memView) Flag() (Finding, bool) {
	if v.flag == nil {
		return Finding{}, false
	}
	return *v.flag, true
}
