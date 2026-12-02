// Package approvals implements require_approval in its retry_with_grant mode (WP3.6, ADR-23): a denied
// call leaves a pending request; a human approves it; the agent's identical retry passes exactly once.
//
// A grant is bound to (agent, tool, sha256 of the canonical arguments, policy version). Changing any
// argument after approval, retrying as another agent or tool, retrying after a policy reload, retrying
// twice, or retrying after the grant expired is refused. Approval decisions are audit events.
package approvals

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Errors returned by Consume (and Approve/Deny).
var (
	ErrUnavailable = errors.New("approvals: service unavailable")
	ErrUnknown     = errors.New("approvals: unknown grant")
	ErrNotApproved = errors.New("approvals: grant is not approved")
	ErrUsed        = errors.New("approvals: grant already used")
	ErrExpired     = errors.New("approvals: grant expired")
	ErrMismatch    = errors.New("approvals: grant is for a different call")
	ErrState       = errors.New("approvals: request is not pending")
)

// State of a request.
type State string

// States.
const (
	Pending  State = "pending"
	Approved State = "approved"
	Denied   State = "denied"
	Used     State = "used"
)

// Grant is a request and, once approved, the permission.
type Grant struct {
	ID            string    `json:"approval_id"`
	State         State     `json:"state"`
	Agent         string    `json:"agent"`
	Tenant        string    `json:"tenant"`
	Tool          string    `json:"tool"`
	ArgsHash      string    `json:"args_sha256"`
	PolicyVersion uint32    `json:"policy_version"`
	Class         string    `json:"class"`
	Rule          string    `json:"rule"`
	Created       time.Time `json:"created"`
	Expires       time.Time `json:"expires"`
	Approver      string    `json:"approver,omitempty"`
	Justification string    `json:"justification,omitempty"`
}

// Event is an audit record of a decision.
type Event struct {
	Time  time.Time
	Kind  string // requested | approved | denied | consumed | rejected
	Grant Grant
	Why   string
}

// Store keeps requests and grants in memory.
type Store struct {
	PendingTTL time.Duration // how long a request waits for a human (default 15 min)
	GrantTTL   time.Duration // how long an approval stays usable (default 5 min)
	Max        int           // requests held (default 10 000)
	Now        func() time.Time
	// OnEvent receives every audit event (the gateway logs it and notifies the webhook). It must not block.
	OnEvent func(Event)

	mu     sync.Mutex
	grants map[string]*Grant
	byKey  map[string]string // dedupe key of an open request -> id
	down   atomic.Bool
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// SetDown simulates an outage of the approval service: requests and consumes fail, so require_approval denies.
func (s *Store) SetDown(d bool) { s.down.Store(d) }

func (s *Store) init() {
	if s.grants == nil {
		s.grants = map[string]*Grant{}
		s.byKey = map[string]string{}
	}
}

func (s *Store) emit(kind string, g *Grant, why string) {
	if s.OnEvent != nil {
		s.OnEvent(Event{Time: s.now(), Kind: kind, Grant: *g, Why: why})
	}
}

// CanonicalHash is the sha256 of the arguments as canonical JSON (object keys sorted, no insignificant
// whitespace), so a retry that differs only in formatting is the same call and nothing else is.
func CanonicalHash(rawJSON []byte) (string, error) {
	var v any
	dec := json.NewDecoder(bytesReader(rawJSON))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return "", err
	}
	b, err := json.Marshal(v) // map keys are sorted by encoding/json
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func newID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "apr_" + hex.EncodeToString(b[:]), nil
}

// Request records that a call needs approval and returns the request. An identical open request (same
// agent, tool, arguments, policy version) is returned again instead of creating another.
func (s *Store) Request(agent, tenant, tool, argsHash, class, rule string, ver uint32) (Grant, error) {
	if s.down.Load() {
		return Grant{}, ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.sweepLocked()
	key := agent + "\x00" + tool + "\x00" + argsHash + "\x00" + string(rune(ver))
	if id, ok := s.byKey[key]; ok {
		if g := s.grants[id]; g != nil && (g.State == Pending || g.State == Approved) {
			return *g, nil
		}
	}
	max := s.Max
	if max <= 0 {
		max = 10000
	}
	if len(s.grants) >= max {
		return Grant{}, ErrUnavailable
	}
	id, err := newID()
	if err != nil {
		return Grant{}, ErrUnavailable
	}
	ttl := s.PendingTTL
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	g := &Grant{ID: id, State: Pending, Agent: agent, Tenant: tenant, Tool: tool, ArgsHash: argsHash, PolicyVersion: ver,
		Class: class, Rule: rule, Created: s.now(), Expires: s.now().Add(ttl)}
	s.grants[id] = g
	s.byKey[key] = id
	s.emit("requested", g, "")
	return *g, nil
}

// Approve lets the call through once, within the grant TTL.
func (s *Store) Approve(id, approver, justification string) (Grant, error) {
	return s.decide(id, approver, justification, true)
}

// Deny closes a request.
func (s *Store) Deny(id, approver, justification string) (Grant, error) {
	return s.decide(id, approver, justification, false)
}

func (s *Store) decide(id, approver, why string, approve bool) (Grant, error) {
	if s.down.Load() {
		return Grant{}, ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	g := s.grants[id]
	if g == nil {
		return Grant{}, ErrUnknown
	}
	if g.State != Pending || !s.now().Before(g.Expires) {
		return *g, ErrState
	}
	g.Approver, g.Justification = approver, why
	if !approve {
		g.State = Denied
		s.emit("denied", g, why)
		return *g, nil
	}
	ttl := s.GrantTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	g.State, g.Expires = Approved, s.now().Add(ttl)
	s.emit("approved", g, why)
	return *g, nil
}

// Consume spends a grant for exactly this call. It succeeds once.
func (s *Store) Consume(id, agent, tool, argsHash string, ver uint32) error {
	if s.down.Load() {
		return ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	g := s.grants[id]
	if g == nil {
		return ErrUnknown
	}
	reject := func(err error) error { s.emit("rejected", g, err.Error()); return err }
	switch {
	case g.State == Used:
		return reject(ErrUsed)
	case g.State != Approved:
		return reject(ErrNotApproved)
	case !s.now().Before(g.Expires):
		return reject(ErrExpired)
	case g.Agent != agent || g.Tool != tool || g.ArgsHash != argsHash || g.PolicyVersion != ver:
		return reject(ErrMismatch)
	}
	g.State = Used
	s.emit("consumed", g, "")
	return nil
}

// Pending lists open requests, oldest first.
func (s *Store) Pending() []Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.sweepLocked()
	var out []Grant
	for _, g := range s.grants {
		if g.State == Pending {
			out = append(out, *g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// sweepLocked drops finished and expired entries.
func (s *Store) sweepLocked() {
	now := s.now()
	for id, g := range s.grants {
		if g.State == Used || g.State == Denied || !now.Before(g.Expires) {
			delete(s.grants, id)
		}
	}
	for k, id := range s.byKey {
		if s.grants[id] == nil {
			delete(s.byKey, k)
		}
	}
}
