package detect

// This file is the T1 scanner contract (ARCHITECTURE §6.3, AMD-034): detection over decoded
// text that can stop at any byte and resume later from a small saved state.
//
// The contract is "restartable window", not "byte-incremental": the caller keeps the bytes the
// scanner has not consumed and passes them again, extended, on the next call. Everything the
// scanner needs to know about the text it HAS consumed is in State. Nothing about a partial
// match is stored, so a saved state is tiny, copyable and cannot disagree with the held bytes.

// Span is one detection, with offsets into the window passed to Feed.
type Span = Detection

// State is what a Scanner remembers between calls: the context to the left of the first byte
// it has not consumed. It is a value; copy it freely. The zero value is the start of a text.
type State struct {
	ring      [ringKeep]byte // the last consumed bytes: the keyword-context window
	ringLen   uint8
	prevAlnum bool // the last consumed token was alphanumeric (no token boundary on the left)
	prevDigit bool // ... and it was a digit (the restart is inside a digit group)
}

func (s *State) push(p []byte) {
	if len(p) >= ringKeep {
		copy(s.ring[:], p[len(p)-ringKeep:])
		s.ringLen = ringKeep
		return
	}
	n := int(s.ringLen)
	if n+len(p) > ringKeep {
		drop := n + len(p) - ringKeep
		n = copy(s.ring[:], s.ring[drop:n])
	}
	n += copy(s.ring[n:], p)
	s.ringLen = uint8(n)
}

// Scanner finds sensitive spans in text delivered in arbitrary pieces.
type Scanner interface {
	// Feed examines window: the bytes a previous call did not consume, followed by any new
	// ones. It returns the spans that are final (offsets into window, in order, valid until the
	// next call) and safeUpTo: window[:safeUpTo] can no longer be part of an open candidate and
	// is now consumed. The caller passes window[safeUpTo:] again next time. final says that no
	// more text follows, in which case every candidate is decided.
	Feed(window []byte, final bool) (done []Span, safeUpTo int)
	// Header reports that the last Feed stopped at a private-key header: window[safeUpTo:
	// safeUpTo+n] is "-----BEGIN ... PRIVATE KEY-----". The caller decides what to do with the
	// block that follows, and consumes the header with Skip.
	Header() (n int, ok bool)
	// Skip consumes bytes that the caller handled itself (a private-key header or block): they
	// become keyword context, and the next byte starts at a token boundary.
	Skip(p []byte)
	// Save returns the state; Restore replaces it.
	Save() State
	Restore(State)
}

// T1 is the structural-tier scanner: digit runs with checksum validators, prefix secrets, JWT,
// IBAN, private-key headers, with keyword context. The zero value is ready to use. It is not
// safe for concurrent use.
type T1 struct {
	w  scanner // scratch space, rebuilt by every Feed
	st State
}

var _ Scanner = (*T1)(nil)

// Feed implements Scanner.
func (t *T1) Feed(window []byte, final bool) ([]Span, int) {
	if PanicInjector != nil {
		PanicInjector(window)
	}
	t.w.scan(window, t.st.ring[:t.st.ringLen], final, t.st.prevAlnum, t.st.prevDigit)
	safe := t.w.safe
	if n := len(t.w.dets); n > 0 && safe < t.w.dets[n-1].End {
		safe = t.w.dets[n-1].End // cannot happen: safe is at or after every finalized detection
	}
	t.st.push(window[:safe])
	t.st.prevAlnum, t.st.prevDigit = t.w.prevAlnum, t.w.prevDigit
	return t.w.dets, safe
}

// Header implements Scanner.
func (t *T1) Header() (int, bool) {
	if t.w.pem == nil {
		return 0, false
	}
	return t.w.pem.hdrEnd - t.w.pem.start, true
}

// Skip implements Scanner.
func (t *T1) Skip(p []byte) {
	t.st.push(p)
	t.st.prevAlnum, t.st.prevDigit = false, false
	t.w.pem = nil
}

// Save implements Scanner.
func (t *T1) Save() State { return t.st }

// Restore implements Scanner.
func (t *T1) Restore(s State) {
	t.st = s
	t.w.pem = nil
}

// insideToken records that the bytes just handled outside the scanner end inside a token (the
// continuation of a secret the max-hold timer cut short).
func (t *T1) insideToken() { t.st.prevAlnum, t.st.prevDigit = true, false }
