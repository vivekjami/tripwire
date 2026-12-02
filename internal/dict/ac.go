// Package dict is the Stage-2 dictionary engine: a resumable Aho-Corasick
// automaton (WP3.1, ADR-24). Matching is restartable at any chunk boundary
// (chunk invariance, like internal/detect) and the matcher state serializes.
//
// Two table forms share one trie and one output representation:
//
//   - dense: a full DFA over byte classes, one table lookup per byte. Used while
//     states <= Options.DenseMaxStates (default 10 000, ADR-24) and the table fits
//     Options.MaxBytes;
//   - sparse: compressed trie edges (sorted CSR) plus failure links, ~17 bytes per
//     state. Used for large dictionaries. This replaces the plan's double-array form
//     (AMD-039): same purpose and the same interface, simpler to build from sorted
//     terms in bounded memory.
//
// Semantics, fixed so a reference implementation can be compared exactly:
//
//   - a term matches at every position where its bytes occur (overlaps and
//     nested terms are all reported), in order of END offset, ties by longer term
//     first then by id;
//   - with Fold, ASCII letters compare case-insensitively (non-ASCII bytes are
//     compared as is; callers fold Unicode before building);
//   - with WordBound, a match counts only if the byte before it and the byte
//     after it are not word bytes ([A-Za-z0-9_] or any byte >= 0x80), or the
//     match touches the start/end of the stream. The right-hand check needs one
//     byte of look-ahead, so such a match is reported when the next byte arrives
//     or at the final call.
package dict

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

// MaxTermLen bounds term length; longer terms are rejected at build time.
const MaxTermLen = 255

const ringSize = 256 // > MaxTermLen so the byte before any match start is retained

// Options configure a build.
type Options struct {
	Fold           bool // ASCII case-insensitive
	WordBound      bool // matches must sit on word boundaries
	MaxStates      int  // build fails above this many states (0 = 32M)
	MaxBytes       int  // build fails above this table size (0 = 1 GiB)
	DenseMaxStates int  // dense form up to this many states (0 = 10 000; <0 forces sparse)
}

// Match is one dictionary hit. Start/End are absolute stream offsets ([Start,End)).
type Match struct {
	Start, End int64
	ID         uint32
}

type output struct {
	id  uint32
	len uint16
}

// Automaton is immutable after Build and safe for concurrent use; all
// per-stream state lives in State.
type Automaton struct {
	opts    Options
	classOf [256]uint8 // byte -> equivalence class (0 = byte in no term)
	nClass  int

	// trie (sparse CSR): edges of state s are edgeC/edgeTo[edgeStart[s]:edgeStart[s+1]], sorted by class
	edgeStart []int32
	edgeC     []uint8
	edgeTo    []int32
	fail      []int32
	rootNext  [256]int32 // by class
	dense     []int32    // [state*nClass+class]; nil in sparse form

	// outputs: terms ending exactly at s; dlink skips to the nearest suffix state with outputs
	outStart []int32
	outs     []output
	dlink    []int32 // -1 = none
	depth    []uint8 // length of the path to each state (<= MaxTermLen)

	maxLen int
	nTerms int
}

// Errors.
var (
	ErrTooManyStates = errors.New("dict: state cap exceeded")
	ErrTooLarge      = errors.New("dict: table size cap exceeded")
	ErrTermLen       = errors.New("dict: term empty or longer than MaxTermLen")
)

// Term is one dictionary entry.
type Term struct {
	Text string
	ID   uint32
}

func isWord(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_' || b >= 0x80
}

func fold(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 32
	}
	return b
}

type keyed struct {
	key []byte // class-mapped bytes
	out output
}

// Build compiles terms. Duplicate (text,id) pairs are collapsed; the same text
// with different ids reports every id.
func Build(terms []Term, opts Options) (*Automaton, error) {
	if opts.MaxStates == 0 {
		opts.MaxStates = 32 << 20
	}
	if opts.MaxBytes == 0 {
		opts.MaxBytes = 1 << 30
	}
	if opts.DenseMaxStates == 0 {
		opts.DenseMaxStates = 10_000
	}
	var used [256]bool
	for _, t := range terms {
		if len(t.Text) == 0 || len(t.Text) > MaxTermLen {
			return nil, fmt.Errorf("%w: %q", ErrTermLen, clip(t.Text))
		}
		for i := 0; i < len(t.Text); i++ {
			b := t.Text[i]
			if opts.Fold {
				b = fold(b)
			}
			used[b] = true
		}
	}
	a := &Automaton{opts: opts}
	var classID [256]int
	n := 1
	for b := 0; b < 256; b++ {
		if used[b] {
			classID[b] = n
			n++
		}
	}
	if n > 256 {
		return nil, fmt.Errorf("dict: %d byte classes exceed 255; enable Fold or avoid using every byte value", n-1)
	}
	a.nClass = n
	for b := 0; b < 256; b++ {
		c := b
		if opts.Fold {
			c = int(fold(byte(b)))
		}
		a.classOf[b] = uint8(classID[c])
	}

	// Class-mapped keys, sorted, so the trie is built in one pass without maps.
	ks := make([]keyed, len(terms))
	arena := make([]byte, 0, 16*len(terms))
	for i, t := range terms {
		start := len(arena)
		for j := 0; j < len(t.Text); j++ {
			arena = append(arena, a.classOf[t.Text[j]])
		}
		ks[i] = keyed{key: arena[start:len(arena):len(arena)], out: output{id: t.ID, len: uint16(len(t.Text))}}
		if len(t.Text) > a.maxLen {
			a.maxLen = len(t.Text)
		}
	}
	sort.Slice(ks, func(i, j int) bool {
		if c := compareBytes(ks[i].key, ks[j].key); c != 0 {
			return c < 0
		}
		return ks[i].out.id < ks[j].out.id
	})
	a.nTerms = len(terms)

	// Trie in DFS preorder: node 0 is the root.
	parent := []int32{-1}
	pclass := []uint8{0}
	termNode := make([]int32, len(ks))
	path := []int32{0} // path[d] = node at depth d for the previous key
	var prev []byte
	for i, k := range ks {
		l := 0
		for l < len(prev) && l < len(k.key) && prev[l] == k.key[l] {
			l++
		}
		path = path[:l+1]
		for d := l; d < len(k.key); d++ {
			if len(parent) >= opts.MaxStates {
				return nil, ErrTooManyStates
			}
			id := int32(len(parent))
			parent = append(parent, path[d])
			pclass = append(pclass, k.key[d])
			path = append(path, id)
		}
		termNode[i] = path[len(k.key)]
		prev = k.key
	}
	S := len(parent)

	// CSR edges: children of a node appear in sorted order in creation order.
	a.edgeStart = make([]int32, S+1)
	for v := 1; v < S; v++ {
		a.edgeStart[parent[v]+1]++
	}
	for s := 0; s < S; s++ {
		a.edgeStart[s+1] += a.edgeStart[s]
	}
	a.edgeC = make([]uint8, S-1)
	a.edgeTo = make([]int32, S-1)
	fill := append([]int32(nil), a.edgeStart[:S]...)
	for v := 1; v < S; v++ {
		p := parent[v]
		a.edgeC[fill[p]] = pclass[v]
		a.edgeTo[fill[p]] = int32(v)
		fill[p]++
	}
	parent, pclass, fill = nil, nil, nil

	// Outputs per node (CSR), de-duplicated; within a node ids are ascending.
	cnt := make([]int32, S+1)
	for i := range ks {
		cnt[termNode[i]+1]++
	}
	for s := 0; s < S; s++ {
		cnt[s+1] += cnt[s]
	}
	raw := make([]output, len(ks))
	pos := append([]int32(nil), cnt[:S]...)
	for i, k := range ks {
		v := termNode[i]
		raw[pos[v]] = k.out
		pos[v]++
	}
	a.outStart = make([]int32, S+1)
	a.outs = raw[:0:len(raw)]
	for s := 0; s < S; s++ {
		a.outStart[s] = int32(len(a.outs))
		for j := cnt[s]; j < cnt[s+1]; j++ {
			if j > cnt[s] && raw[j] == raw[j-1] {
				continue
			}
			a.outs = append(a.outs, raw[j])
		}
	}
	a.outStart[S] = int32(len(a.outs))
	ks, termNode, arena = nil, nil, nil

	// Failure links by BFS (shallower states first).
	a.fail = make([]int32, S)
	a.dlink = make([]int32, S)
	a.depth = make([]uint8, S)
	order := make([]int32, 0, S)
	for e := a.edgeStart[0]; e < a.edgeStart[1]; e++ {
		a.rootNext[a.edgeC[e]] = a.edgeTo[e]
		a.depth[a.edgeTo[e]] = 1
		order = append(order, a.edgeTo[e])
	}
	for qi := 0; qi < len(order); qi++ {
		s := order[qi]
		for e := a.edgeStart[s]; e < a.edgeStart[s+1]; e++ {
			c, t := a.edgeC[e], a.edgeTo[e]
			a.depth[t] = a.depth[s] + 1
			f := a.fail[s]
			for {
				if x, ok := a.edge(f, c); ok {
					a.fail[t] = x
					break
				}
				if f == 0 {
					a.fail[t] = 0
					break
				}
				f = a.fail[f]
			}
			order = append(order, t)
		}
	}
	a.dlink[0] = -1
	for _, s := range order { // fail[s] is shallower, so its dlink is already set
		f := a.fail[s]
		if a.outStart[f+1] != a.outStart[f] {
			a.dlink[s] = f
		} else {
			a.dlink[s] = a.dlink[f]
		}
	}

	// Dense DFA when small enough.
	if opts.DenseMaxStates > 0 && S <= opts.DenseMaxStates && S*n*4 <= opts.MaxBytes {
		a.dense = make([]int32, S*n)
		copy(a.dense[:n], a.rootNext[:n])
		for _, s := range order {
			f := a.fail[s]
			copy(a.dense[int(s)*n:int(s)*n+n], a.dense[int(f)*n:int(f)*n+n])
			for e := a.edgeStart[s]; e < a.edgeStart[s+1]; e++ {
				a.dense[int(s)*n+int(a.edgeC[e])] = a.edgeTo[e]
			}
		}
	}
	if a.Bytes() > opts.MaxBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrTooLarge, a.Bytes())
	}
	return a, nil
}

func compareBytes(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return len(a) - len(b)
}

// edge finds the child of s on class c.
func (a *Automaton) edge(s int32, c uint8) (int32, bool) {
	if s == 0 {
		t := a.rootNext[c]
		return t, t != 0
	}
	lo, hi := int(a.edgeStart[s]), int(a.edgeStart[s+1])
	for hi-lo > 8 {
		m := (lo + hi) >> 1
		if a.edgeC[m] < c {
			lo = m + 1
		} else {
			hi = m
		}
	}
	for ; lo < hi; lo++ {
		if a.edgeC[lo] == c {
			return a.edgeTo[lo], true
		}
		if a.edgeC[lo] > c {
			break
		}
	}
	return 0, false
}

func clip(s string) string {
	if len(s) > 24 {
		return s[:24] + "..."
	}
	return s
}

// States reports the number of states.
func (a *Automaton) States() int { return len(a.edgeStart) - 1 }

// Terms reports the number of terms compiled.
func (a *Automaton) Terms() int { return a.nTerms }

// MaxLen is the longest term.
func (a *Automaton) MaxLen() int { return a.maxLen }

// Dense reports whether the dense DFA form is in use.
func (a *Automaton) Dense() bool { return a.dense != nil }

// Bytes estimates the heap held by the tables.
func (a *Automaton) Bytes() int {
	return len(a.dense)*4 + len(a.edgeStart)*4 + len(a.edgeC) + len(a.edgeTo)*4 +
		len(a.fail)*4 + len(a.dlink)*4 + len(a.depth) + len(a.outStart)*4 + len(a.outs)*8
}

// State is the resumable matcher state: the automaton state, the stream
// position and the last bytes (for the left word-boundary check). The zero
// State is the start of a stream.
type State struct {
	s       int32
	pos     int64
	ring    [ringSize]byte
	pending []pend // matches ending at pos that await the right boundary
}

type pend struct {
	start int64
	id    uint32
}

// Pos returns the number of bytes consumed.
func (st *State) Pos() int64 { return st.pos }

// Clone copies the state.
func (st State) Clone() State {
	c := st
	c.pending = append([]pend(nil), st.pending...)
	return c
}

// InTerm reports whether the matcher is away from the root, i.e. a term may be
// in progress or a match awaits its right boundary. T2 hold-back holds only
// while this is true.
func (a *Automaton) InTerm(st *State) bool { return st.s != 0 || len(st.pending) > 0 }

// Depth is the number of most recent bytes that may still be the start of a term: the
// longest suffix of the text so far that is a prefix of some term. Everything older can
// no longer take part in a match.
func (a *Automaton) Depth(st *State) int { return int(a.depth[st.s]) }

// PendingFrom returns the smallest start offset among matches that await their right
// word boundary, or -1 when there are none.
func (st *State) PendingFrom() int64 {
	m := int64(-1)
	for _, p := range st.pending {
		if m < 0 || p.start < m {
			m = p.start
		}
	}
	return m
}

func (a *Automaton) step(s int32, c uint8) int32 {
	if a.dense != nil {
		return a.dense[int(s)*a.nClass+int(c)]
	}
	for {
		if t, ok := a.edge(s, c); ok {
			return t
		}
		if s == 0 {
			return 0
		}
		s = a.fail[s]
	}
}

// Feed consumes p and appends every completed match to dst. When final is true
// pending right-boundary matches are resolved against end-of-stream.
func (a *Automaton) Feed(st *State, p []byte, final bool, dst []Match) []Match {
	wb := a.opts.WordBound
	s := st.s
	for i := 0; i < len(p); i++ {
		b := p[i]
		if wb && len(st.pending) > 0 {
			if !isWord(b) {
				for _, pm := range st.pending {
					dst = append(dst, Match{Start: pm.start, End: st.pos, ID: pm.id})
				}
			}
			st.pending = st.pending[:0]
		}
		s = a.step(s, a.classOf[b])
		st.ring[st.pos&(ringSize-1)] = b
		st.pos++
		for o := s; o > 0; o = a.dlink[o] {
			lo, hi := a.outStart[o], a.outStart[o+1]
			if lo == hi {
				continue
			}
			for _, ot := range a.outs[lo:hi] {
				start := st.pos - int64(ot.len)
				if wb {
					if start > 0 && isWord(st.ring[(start-1)&(ringSize-1)]) {
						continue
					}
					st.pending = append(st.pending, pend{start: start, id: ot.id})
					continue
				}
				dst = append(dst, Match{Start: start, End: st.pos, ID: ot.id})
			}
		}
	}
	st.s = s
	if final && wb {
		for _, pm := range st.pending {
			dst = append(dst, Match{Start: pm.start, End: st.pos, ID: pm.id})
		}
		st.pending = st.pending[:0]
	}
	return dst
}

// MarshalState serializes a State (only the bytes that can still matter).
func (a *Automaton) MarshalState(st *State) []byte {
	keep := int64(a.maxLen + 1)
	if st.pos < keep {
		keep = st.pos
	}
	out := make([]byte, 0, 24+int(keep)+12*len(st.pending))
	out = binary.AppendVarint(out, int64(st.s))
	out = binary.AppendVarint(out, st.pos)
	out = binary.AppendUvarint(out, uint64(keep))
	for o := st.pos - keep; o < st.pos; o++ {
		out = append(out, st.ring[o&(ringSize-1)])
	}
	out = binary.AppendUvarint(out, uint64(len(st.pending)))
	for _, p := range st.pending {
		out = binary.AppendVarint(out, p.start)
		out = binary.AppendUvarint(out, uint64(p.id))
	}
	return out
}

// UnmarshalState parses a serialized State for this automaton and rejects
// anything inconsistent with it.
func (a *Automaton) UnmarshalState(b []byte) (State, error) {
	var st State
	bad := errors.New("dict: bad state encoding")
	s, n := binary.Varint(b)
	if n <= 0 || s < 0 || int(s) >= a.States() {
		return st, bad
	}
	b = b[n:]
	st.s = int32(s)
	pos, n := binary.Varint(b)
	if n <= 0 || pos < 0 {
		return st, bad
	}
	st.pos, b = pos, b[n:]
	tl, n := binary.Uvarint(b)
	if n <= 0 || tl > uint64(a.maxLen+1) || tl > uint64(st.pos) || uint64(len(b)-n) < tl {
		return st, bad
	}
	b = b[n:]
	for i := uint64(0); i < tl; i++ {
		o := st.pos - int64(tl) + int64(i)
		st.ring[o&(ringSize-1)] = b[i]
	}
	b = b[tl:]
	pc, n := binary.Uvarint(b)
	if n <= 0 || pc > 1<<16 {
		return st, bad
	}
	b = b[n:]
	for i := uint64(0); i < pc; i++ {
		ps, n := binary.Varint(b)
		if n <= 0 || ps < 0 || ps > st.pos {
			return st, bad
		}
		b = b[n:]
		id, n := binary.Uvarint(b)
		if n <= 0 || id > 1<<32-1 {
			return st, bad
		}
		b = b[n:]
		st.pending = append(st.pending, pend{start: ps, id: uint32(id)})
	}
	if len(b) != 0 {
		return st, bad
	}
	return st, nil
}

// Seed returns a State positioned after prefix, at the root, without reporting matches in
// prefix. A scan that restarts from a held boundary uses it so the word-boundary check at the
// first byte sees the byte before it.
func (a *Automaton) Seed(prefix []byte) State {
	var st State
	if len(prefix) > ringSize {
		prefix = prefix[len(prefix)-ringSize:]
	}
	for _, b := range prefix {
		st.ring[st.pos&(ringSize-1)] = b
		st.pos++
	}
	return st
}
