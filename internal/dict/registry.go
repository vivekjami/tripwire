package dict

import (
	"sync"
	"sync/atomic"
)

// Registry holds one published automaton per tenant. Publishing is a pointer swap, so
// a dictionary update never touches a stream that is already scanning: it keeps the
// automaton it started with (WP3.1 "dictionary update during streams").
type Registry struct {
	mu sync.Mutex
	m  map[string]*atomic.Pointer[Automaton]
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{m: map[string]*atomic.Pointer[Automaton]{}} }

// Publish atomically replaces the tenant's automaton (nil removes it).
func (r *Registry) Publish(tenant string, a *Automaton) {
	r.mu.Lock()
	p := r.m[tenant]
	if p == nil {
		p = new(atomic.Pointer[Automaton])
		r.m[tenant] = p
	}
	r.mu.Unlock()
	p.Store(a)
}

// Get returns the tenant's current automaton, or nil.
func (r *Registry) Get(tenant string) *Automaton {
	r.mu.Lock()
	p := r.m[tenant]
	r.mu.Unlock()
	if p == nil {
		return nil
	}
	return p.Load()
}

// SessionSet is a small, per-session set of literals (values already seen and tagged in
// this session). It is copy-on-write: Add builds a new automaton off to the side and
// swaps it in, so concurrent scanners are never blocked and never see a half-built set.
// Above 32 literals the same automaton is used; the "small-set trie" is just its dense form.
type SessionSet struct {
	mu    sync.Mutex
	terms []Term
	cur   atomic.Pointer[Automaton]
	opts  Options
	max   int
}

// NewSessionSet returns a set holding at most max literals (the oldest are dropped).
func NewSessionSet(max int, opts Options) *SessionSet {
	return &SessionSet{opts: opts, max: max}
}

// Add inserts a literal if it is new. It returns whether the set changed.
func (s *SessionSet) Add(t Term) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.terms {
		if e == t {
			return false, nil
		}
	}
	next := append(append([]Term(nil), s.terms...), t)
	if s.max > 0 && len(next) > s.max {
		next = next[len(next)-s.max:]
	}
	a, err := Build(next, s.opts)
	if err != nil {
		return false, err
	}
	s.terms = next
	s.cur.Store(a)
	return true, nil
}

// Automaton returns the current automaton (nil while the set is empty).
func (s *SessionSet) Automaton() *Automaton { return s.cur.Load() }

// Len is the number of literals.
func (s *SessionSet) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.terms)
}
