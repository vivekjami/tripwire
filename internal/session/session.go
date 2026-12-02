// Package session resolves which session a request belongs to and keeps the per-session state that
// lineage and policy read (WP4.1, ADR-20): the tags seen, whether an injection was seen, the classes of data
// handled and the destinations written to. It implements injection.SessionState, replacing the in-memory
// stand-in used in Phase 3.
//
// Resolution order, first match wins: an explicit X-Tripwire-Session header; an MCP session id; the longest
// known prefix of the conversation's message-hash chain (so a client that resends its history keeps one
// session, and an edited history branches into a child session with parent_session set); the idle window
// (same tenant and agent seen within IdleWindow); otherwise a new session.
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/vivekjami/tripwire/internal/dict"
	"github.com/vivekjami/tripwire/internal/injection"
)

// Limits bound the state; every limit is enforced, none is advisory.
type Limits struct {
	MaxSessions    int           // sessions kept (default 200 000); least recently used are evicted
	MaxBytes       int64         // estimated state budget (default 256 MiB); least recently used are evicted
	TTL            time.Duration // idle lifetime (default 1h)
	MaxTagsPerSess int           // tags kept per session (default 2048); beyond it the oldest is dropped
	MaxDestsPerSes int           // destinations remembered per session (default 256)
	IdleWindow     time.Duration // 0 disables the idle-window fallback
}

func (l *Limits) defaults() {
	if l.MaxSessions == 0 {
		l.MaxSessions = 200_000
	}
	if l.MaxBytes == 0 {
		l.MaxBytes = 256 << 20
	}
	if l.TTL == 0 {
		l.TTL = time.Hour
	}
	if l.MaxTagsPerSess == 0 {
		l.MaxTagsPerSess = 2048
	}
	if l.MaxDestsPerSes == 0 {
		l.MaxDestsPerSes = 256
	}
}

// TagInfo is what the session remembers about a tag: where the value entered.
type TagInfo struct {
	Class      string
	Epoch      uint16
	SourceKind uint8
	Server     string
	Tool       string
	CallHash   uint64
	FirstSeen  time.Time
}

type sess struct {
	id         string
	parent     string
	tenant     string
	touched    time.Time
	flag       *injection.Finding
	classes    map[string]bool
	dests      map[string]bool
	tags       map[[16]byte]TagInfo
	tagOrder   [][16]byte
	lits       *dict.SessionSet // values seen in this session that stream text is matched against (in memory only)
	chainLen   int              // messages in the longest history chain registered for this session
	bytes      int64
	prev, next *sess // LRU list
}

// Manager is safe for concurrent use. Sessions live in shards (short lock holds, per-shard LRU eviction);
// the history-chain index is global, bounded, and evicts in insertion order.
type Manager struct {
	lim    Limits
	Now    func() time.Time
	shards [shardCount]*shard

	chainMu   sync.Mutex
	chain     map[[32]byte]string // chain hash (with tenant) -> session id
	chainFIFO [][32]byte
	chainCap  int

	idleMu sync.Mutex
	idle   map[string]string // tenant\x00agent -> session id
}

const shardCount = 16

type shard struct {
	mu         sync.Mutex
	byID       map[string]*sess
	head, tail *sess // head = most recently used
	bytes      int64
	evicted    int64
}

// New returns a manager; the limits are shared out evenly between the shards.
func New(l Limits) *Manager {
	l.defaults()
	m := &Manager{lim: l, Now: time.Now, chain: map[[32]byte]string{}, idle: map[string]string{}, chainCap: max(l.MaxSessions*4, 1024)}
	for i := range m.shards {
		m.shards[i] = &shard{byID: map[string]*sess{}}
	}
	return m
}

func (m *Manager) shardFor(id string) *shard {
	h := uint32(2166136261)
	for i := 0; i < len(id); i++ {
		h ^= uint32(id[i])
		h *= 16777619
	}
	return m.shards[h%shardCount]
}

// Input is what resolution may use.
type Input struct {
	Tenant, Agent string
	Header        string   // X-Tripwire-Session
	MCPSession    string   // Mcp-Session-Id
	History       []string // role+"\x00"+content of each message, oldest first (chat requests)
}

// Resolved is the outcome.
type Resolved struct {
	ID     string
	Parent string // set when the history branched from an earlier session
	How    string // header | mcp | history | idle | new
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func sum(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func chainHashes(tenant string, history []string) [][32]byte {
	out := make([][32]byte, len(history))
	prev := sha256.Sum256([]byte("chain\x00" + tenant))
	for i, msg := range history {
		h := sha256.New()
		h.Write(prev[:])
		h.Write([]byte(msg))
		copy(prev[:], h.Sum(nil))
		out[i] = prev
	}
	return out
}

// Resolve finds or creates the session of a request and registers its history chain.
func (m *Manager) Resolve(in Input) Resolved {
	now := m.Now()
	explicit := func(prefix, how, v string) Resolved {
		id := prefix + hex.EncodeToString(sum(in.Tenant + "\x00" + v))[:30]
		sh := m.shardFor(id)
		sh.mu.Lock()
		m.getLocked(sh, id, in.Tenant, "", now)
		sh.mu.Unlock()
		return Resolved{ID: id, How: how}
	}
	if in.Header != "" {
		return explicit("h", "header", in.Header)
	}
	if in.MCPSession != "" {
		return explicit("m", "mcp", in.MCPSession)
	}
	var hs [][32]byte
	if len(in.History) > 0 {
		hs = chainHashes(in.Tenant, in.History)
	}
	// the longest known proper prefix of the conversation identifies the session
	for k := len(hs) - 1; k >= 0; k-- {
		m.chainMu.Lock()
		id, ok := m.chain[hs[k]]
		m.chainMu.Unlock()
		if !ok {
			continue
		}
		sh := m.shardFor(id)
		sh.mu.Lock()
		s := sh.byID[id]
		if s == nil || m.expired(s, now) {
			sh.mu.Unlock()
			continue
		}
		if s.chainLen > k+1 { // the history was cut back and continued differently: a branch
			sh.mu.Unlock()
			child := newID()
			csh := m.shardFor(child)
			csh.mu.Lock()
			c := m.getLocked(csh, child, in.Tenant, id, now)
			c.chainLen = len(hs)
			csh.mu.Unlock()
			m.registerChain(hs, child)
			return Resolved{ID: child, Parent: id, How: "history"}
		}
		s.chainLen = len(hs)
		m.touchLocked(sh, s, now)
		sh.mu.Unlock()
		m.registerChain(hs, id)
		return Resolved{ID: id, How: "history"}
	}
	if m.lim.IdleWindow > 0 {
		key := in.Tenant + "\x00" + in.Agent
		m.idleMu.Lock()
		id, ok := m.idle[key]
		m.idleMu.Unlock()
		if ok {
			sh := m.shardFor(id)
			sh.mu.Lock()
			if s := sh.byID[id]; s != nil && now.Sub(s.touched) <= m.lim.IdleWindow {
				m.touchLocked(sh, s, now)
				sh.mu.Unlock()
				m.registerChain(hs, id)
				return Resolved{ID: id, How: "idle"}
			}
			sh.mu.Unlock()
		}
	}
	id := newID()
	sh := m.shardFor(id)
	sh.mu.Lock()
	s := m.getLocked(sh, id, in.Tenant, "", now)
	s.chainLen = len(hs)
	sh.mu.Unlock()
	m.registerChain(hs, id)
	if m.lim.IdleWindow > 0 {
		m.idleMu.Lock()
		if len(m.idle) > m.chainCap {
			m.idle = map[string]string{}
		}
		m.idle[in.Tenant+"\x00"+in.Agent] = id
		m.idleMu.Unlock()
	}
	return Resolved{ID: id, How: "new"}
}

func (m *Manager) registerChain(hs [][32]byte, id string) {
	if len(hs) == 0 {
		return
	}
	m.chainMu.Lock()
	for _, h := range hs {
		if _, ok := m.chain[h]; !ok {
			m.chainFIFO = append(m.chainFIFO, h)
		}
		m.chain[h] = id
	}
	for len(m.chainFIFO) > m.chainCap { // bounded: forget the oldest prefixes
		delete(m.chain, m.chainFIFO[0])
		m.chainFIFO = m.chainFIFO[1:]
	}
	m.chainMu.Unlock()
}

func (m *Manager) expired(s *sess, now time.Time) bool { return now.Sub(s.touched) > m.lim.TTL }

// ---- shard internals ---------------------------------------------------------------------------

const baseBytes = 320 // fixed cost estimate per session

func (m *Manager) getLocked(sh *shard, id, tenant, parent string, now time.Time) *sess {
	if s := sh.byID[id]; s != nil {
		if m.expired(s, now) { // an idle session that expired starts over under the same id
			m.removeLocked(sh, s)
		} else {
			m.touchLocked(sh, s, now)
			return s
		}
	}
	s := &sess{id: id, parent: parent, tenant: tenant, touched: now, bytes: baseBytes}
	sh.byID[id] = s
	sh.bytes += s.bytes
	m.pushFront(sh, s)
	m.evictLocked(sh)
	return s
}

func (m *Manager) pushFront(sh *shard, s *sess) {
	s.prev, s.next = nil, sh.head
	if sh.head != nil {
		sh.head.prev = s
	}
	sh.head = s
	if sh.tail == nil {
		sh.tail = s
	}
}

func (m *Manager) unlink(sh *shard, s *sess) {
	if s.prev != nil {
		s.prev.next = s.next
	} else if sh.head == s {
		sh.head = s.next
	}
	if s.next != nil {
		s.next.prev = s.prev
	} else if sh.tail == s {
		sh.tail = s.prev
	}
	s.prev, s.next = nil, nil
}

func (m *Manager) touchLocked(sh *shard, s *sess, now time.Time) {
	s.touched = now
	if sh.head != s {
		m.unlink(sh, s)
		m.pushFront(sh, s)
	}
}

func (m *Manager) removeLocked(sh *shard, s *sess) {
	m.unlink(sh, s)
	delete(sh.byID, s.id)
	sh.bytes -= s.bytes
}

// evictLocked drops least-recently-used sessions until the shard is inside its share of both limits.
func (m *Manager) evictLocked(sh *shard) {
	maxS, maxB := m.lim.MaxSessions/shardCount, m.lim.MaxBytes/shardCount
	if maxS < 1 {
		maxS = 1
	}
	for (len(sh.byID) > maxS || sh.bytes > maxB) && sh.tail != nil && sh.tail != sh.head {
		m.removeLocked(sh, sh.tail)
		sh.evicted++
	}
}

func (s *sess) grow(sh *shard, n int64) { s.bytes += n; sh.bytes += n }

// ---- SessionState (injection) and the tag index --------------------------------------------------

var _ injection.SessionState = (*Manager)(nil)

func (m *Manager) with(tenant, id string, create bool, f func(sh *shard, s *sess)) {
	sh := m.shardFor(id)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	now := m.Now()
	s := sh.byID[id]
	if s != nil && m.expired(s, now) {
		m.removeLocked(sh, s)
		s = nil
	}
	if s == nil {
		if !create {
			return
		}
		s = m.getLocked(sh, id, tenant, "", now)
	} else {
		m.touchLocked(sh, s, now)
	}
	f(sh, s)
	m.evictLocked(sh)
}

// SetInjectionFlag marks the session; the first finding is kept as the cause.
func (m *Manager) SetInjectionFlag(tenant, id string, f injection.Finding) {
	m.with(tenant, id, true, func(sh *shard, s *sess) {
		if s.flag == nil {
			s.flag = &f
			s.grow(sh, 256)
		}
	})
}

// AddTagClass records that sensitive data of a class entered the session.
func (m *Manager) AddTagClass(tenant, id, class string) {
	m.with(tenant, id, true, func(sh *shard, s *sess) {
		if s.classes == nil {
			s.classes = map[string]bool{}
		}
		if !s.classes[class] {
			s.classes[class] = true
			s.grow(sh, int64(48+len(class)))
		}
	})
}

// AddDestination records a destination the session sent data to.
func (m *Manager) AddDestination(tenant, id, dest string) {
	m.with(tenant, id, true, func(sh *shard, s *sess) {
		if s.dests == nil {
			s.dests = map[string]bool{}
		}
		if !s.dests[dest] && len(s.dests) < m.lim.MaxDestsPerSes {
			s.dests[dest] = true
			s.grow(sh, int64(48+len(dest)))
		}
	})
}

// AddTag remembers a tag in the session so a later sighting of the same value can be linked to it.
func (m *Manager) AddTag(tenant, id string, tag [16]byte, info TagInfo) (added bool) {
	m.with(tenant, id, true, func(sh *shard, s *sess) {
		if s.tags == nil {
			s.tags = map[[16]byte]TagInfo{}
		}
		if _, ok := s.tags[tag]; ok {
			return
		}
		if len(s.tagOrder) >= m.lim.MaxTagsPerSess { // bounded: forget the oldest tag
			old := s.tagOrder[0]
			s.tagOrder = s.tagOrder[1:]
			delete(s.tags, old)
			s.grow(sh, -120)
		}
		s.tags[tag] = info
		s.tagOrder = append(s.tagOrder, tag)
		s.grow(sh, 120)
		added = true
	})
	return added
}

// LookupTag finds a tag among those the session has seen.
func (m *Manager) LookupTag(tenant, id string, tag [16]byte) (TagInfo, bool) {
	var info TagInfo
	var ok bool
	m.with(tenant, id, false, func(_ *shard, s *sess) { info, ok = s.tags[tag] })
	return info, ok
}

// Parent returns the session a branched session continued from ("" for none).
func (m *Manager) Parent(id string) string {
	sh := m.shardFor(id)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if s := sh.byID[id]; s != nil {
		return s.parent
	}
	return ""
}

type view struct {
	flag    *injection.Finding
	classes map[string]bool
	dests   int
}

// View returns a point-in-time copy for one policy evaluation.
func (m *Manager) View(tenant, id string) injection.SessionView {
	var v view
	m.with(tenant, id, false, func(_ *shard, s *sess) {
		v.flag, v.dests = s.flag, len(s.dests)
		v.classes = make(map[string]bool, len(s.classes))
		for c := range s.classes {
			v.classes[c] = true
		}
	})
	return v
}

func (v view) InjectionFlag() bool       { return v.flag != nil }
func (v view) HasTagClass(c string) bool { return v.classes[c] }
func (v view) DistinctDestinations() int { return v.dests }
func (v view) Flag() (injection.Finding, bool) {
	if v.flag == nil {
		return injection.Finding{}, false
	}
	return *v.flag, true
}

// Stats reports the table's size.
type Stats struct {
	Sessions int
	Bytes    int64
	Evicted  int64
	Chain    int
}

// Stats returns the current size.
func (m *Manager) Stats() Stats {
	var st Stats
	for _, sh := range m.shards {
		sh.mu.Lock()
		st.Sessions += len(sh.byID)
		st.Bytes += sh.bytes
		st.Evicted += sh.evicted
		sh.mu.Unlock()
	}
	m.chainMu.Lock()
	st.Chain = len(m.chain)
	m.chainMu.Unlock()
	return st
}

// Sweep removes expired sessions and returns how many.
func (m *Manager) Sweep() int {
	now, n := m.Now(), 0
	for _, sh := range m.shards {
		sh.mu.Lock()
		for _, s := range sh.byID {
			if m.expired(s, now) {
				m.removeLocked(sh, s)
				n++
			}
		}
		sh.mu.Unlock()
	}
	return n
}

// MaxLiteralsPerSession bounds the values a session remembers for matching (the small-set trie of the plan
// is the dense form of the same automaton).
const MaxLiteralsPerSession = 256

// AddLiteral remembers a value (in memory, for the session's life) so that later text in the same session is
// matched against it: a value the session has seen enter is recognised again whatever shape it takes. id is
// reported back with a match. The value is never written anywhere else.
func (m *Manager) AddLiteral(tenant, id string, termID uint32, text string) {
	if len(text) < 4 || len(text) > dict.MaxTermLen {
		return
	}
	m.with(tenant, id, true, func(sh *shard, s *sess) {
		if s.lits == nil {
			s.lits = dict.NewSessionSet(MaxLiteralsPerSession, dict.Options{Fold: true, WordBound: true})
			s.grow(sh, 4096)
		}
		_, _ = s.lits.Add(dict.Term{Text: text, ID: termID})
	})
}

// Literals returns the session's current literal automaton, or nil.
func (m *Manager) Literals(tenant, id string) *dict.Automaton {
	var a *dict.Automaton
	m.with(tenant, id, false, func(_ *shard, s *sess) {
		if s.lits != nil {
			a = s.lits.Automaton()
		}
	})
	return a
}
