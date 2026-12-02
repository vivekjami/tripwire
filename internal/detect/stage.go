package detect

import "github.com/vivekjami/tripwire/internal/dict"

// This file is the chained-stage contract (WP3.1/3.2, ADR-24, AMD-040).
//
// T1 (stream.go) is the strict structural tier. Everything else - session literals and tenant
// dictionaries (T2), emails, phones, URL credentials, keyword-context secrets, encoded tokens
// (T3) - runs as a StageStream chained AFTER the T1 stream: T1's output is the stage's input.
// Each stage is a deterministic function of the text it sees, independent of how that text is
// fragmented (T2) or best-effort with a measured leak (T3), so the pair is as split-invariant as
// its parts. Detections of a stage carry offsets into the stage's INPUT text (T1's output), which
// differs from the original text wherever T1 redacted something.

// stagePrefix is how many already-consumed bytes a stage scanner may look back at.
const stagePrefix = 64

// StageScanner finds spans in a window of text delivered piecewise. It must be a pure function
// of (prefix, w, final): the stream passes the bytes it has not consumed again, extended.
type StageScanner interface {
	// Scan examines w, preceded by prefix (up to stagePrefix consumed bytes, oldest first). It
	// returns final spans in order and non-overlapping, each with End <= safe, and safe: the
	// bytes w[:safe] can no longer take part in an open candidate. final says no more text
	// follows. A T3 span may start before w (Start < 0): those bytes were already emitted and are
	// counted as a stream leak, never redacted.
	Scan(prefix, w []byte, final bool) (spans []Span, safe int)
}

// Leak records that part of a value had already left the gateway when its anchor arrived.
type Leak struct {
	Class Class
	Bytes int // how many bytes of the value were emitted before it was recognised
	At    int // absolute offset (in the stage's input) of the value's start
}

// StageStream applies one StageScanner to text arriving in fragments.
type StageStream struct {
	sc  StageScanner
	dec Decider

	pending []byte
	base    int
	ctx     []byte // the last <= stagePrefix consumed bytes
	scratch []byte

	next    *StageStream // optional later stage
	blocked bool
	// Dets are final detections with offsets into the stage's input text.
	Dets []Detection
	// Leaks lists T3 values that were partly emitted before recognition.
	Leaks []Leak
	// HeldMax is the largest number of bytes ever held after a Feed.
	HeldMax int
}

// NewStageStream returns a stage over sc whose decisions come from dec.
func NewStageStream(sc StageScanner, dec Decider) *StageStream {
	return &StageStream{sc: sc, dec: dec}
}

// Then makes n the stage that receives this stage's output and returns n, so stages chain:
// head.Then(b).Then(c).
func (s *StageStream) Then(n *StageStream) *StageStream { s.next = n; return n }

// emit passes released bytes on to the next stage, or appends them.
func (s *StageStream) emit(out, p []byte) []byte {
	if len(p) == 0 {
		return out
	}
	if s.next == nil {
		return append(out, p...)
	}
	out, err := s.next.Feed(p, out)
	if err != nil {
		s.blocked = true
	}
	return out
}

// Reset prepares the stage (and the stages after it) for a new text.
func (s *StageStream) Reset(dec Decider) {
	if s.next != nil {
		s.next.Reset(dec)
	}
	s.dec = dec
	s.pending, s.ctx, s.Dets, s.Leaks = s.pending[:0], s.ctx[:0], s.Dets[:0], s.Leaks[:0]
	s.base, s.blocked, s.HeldMax = 0, false, 0
}

// Held is the number of bytes currently held back.
func (s *StageStream) Held() int { return len(s.pending) }

// Feed adds p and appends everything that can be released to out.
func (s *StageStream) Feed(p, out []byte) ([]byte, error) {
	if s.blocked {
		return out, ErrBlocked
	}
	s.pending = append(s.pending, p...)
	return s.drain(out, false)
}

// Flush ends the text: everything held is decided and released.
func (s *StageStream) Flush(out []byte) ([]byte, error) {
	if s.blocked {
		return out, ErrBlocked
	}
	out, err := s.drain(out, true)
	if err != nil {
		return out, err
	}
	if s.next != nil {
		return s.next.Flush(out)
	}
	return out, nil
}

// Release is the max-hold timer: held bytes are decided as if the text ended here, but the stream
// goes on. A T2 literal still partly received is released as it stands (AMD-040).
func (s *StageStream) Release(out []byte) ([]byte, error) {
	if s.blocked {
		return out, ErrBlocked
	}
	out, err := s.drain(out, true)
	if err != nil {
		return out, err
	}
	if s.next != nil {
		return s.next.Release(out)
	}
	return out, nil
}

func (s *StageStream) drain(out []byte, final bool) ([]byte, error) {
	out, err := s.drain1(out, final)
	if err == nil && s.blocked {
		err = ErrBlocked
	}
	return out, err
}

func (s *StageStream) drain1(out []byte, final bool) ([]byte, error) {
	if len(s.pending) == 0 {
		return out, nil
	}
	spans, safe := s.sc.Scan(s.ctx, s.pending, final)
	if final {
		safe = len(s.pending)
	}
	cur := 0
	for _, d := range spans {
		start := d.Start
		if start < cur {
			start = cur // never rewind: bytes before cur are already emitted
		}
		if d.Start < 0 {
			s.Leaks = append(s.Leaks, Leak{Class: d.Class, Bytes: -d.Start, At: s.base + d.Start})
		}
		if d.End > safe || d.End <= start {
			continue // scanner contract violation: ignore rather than corrupt the text
		}
		dd := Detection{Class: d.Class, Start: s.base + start, End: s.base + d.End, Conf: d.Conf}
		out = s.emit(out, s.pending[cur:start])
		dec := s.dec.Decide(dd)
		if o, ok := s.dec.(Observer); ok {
			o.Observe(dd, s.pending[start:d.End])
		}
		s.Dets = append(s.Dets, dd)
		switch dec.Action {
		case Block:
			s.blocked = true
			s.pending = s.pending[:0]
			return out, ErrBlocked
		case Redact:
			s.scratch = dec.Render(s.scratch[:0], d.Class, s.pending[start:d.End])
			out = s.emit(out, s.scratch)
		default:
			out = s.emit(out, s.pending[start:d.End])
		}
		cur = d.End
	}
	if cur < safe {
		out = s.emit(out, s.pending[cur:safe])
	}
	s.ctx = append(s.ctx, s.pending[:safe]...)
	if len(s.ctx) > stagePrefix {
		s.ctx = append(s.ctx[:0], s.ctx[len(s.ctx)-stagePrefix:]...)
	}
	s.base += safe
	s.pending = s.pending[:copy(s.pending, s.pending[safe:])]
	if len(s.pending) > s.HeldMax {
		s.HeldMax = len(s.pending)
	}
	return out, nil
}

// LiteralStage is the T2 scanner: a dictionary (tenant terms, phrase tables) or the session's
// known values. Hold-back is only while the automaton is inside a possible term.
type LiteralStage struct {
	Auto *dict.Automaton
	// Prefilter, when set, lets a window that cannot contain any term skip the automaton.
	Prefilter *dict.Prefilter
	ClassOf   func(id uint32) Class // nil: every term is CustomDict
	Conf      uint8                 // 0 means 90
}

var _ StageScanner = (*LiteralStage)(nil)

// Scan implements StageScanner.
func (l *LiteralStage) Scan(prefix, w []byte, final bool) ([]Span, int) {
	if l.Auto == nil {
		return nil, len(w)
	}
	if l.Prefilter != nil && !l.Prefilter.MayMatch(w) {
		// No term occurs in w. Only the last three bytes can start one that is still incomplete, so the
		// automaton need only look at those to know how many bytes to hold.
		cut := max(len(w)-3, 0)
		st := l.Auto.Seed(append(append([]byte(nil), prefix...), w[:cut]...))
		l.Auto.Feed(&st, w[cut:], final, nil)
		if final {
			return nil, len(w)
		}
		return nil, len(w) - l.Auto.Depth(&st)
	}
	st := l.Auto.Seed(prefix)
	ms := l.Auto.Feed(&st, w, final, nil)
	safe := len(w)
	if !final {
		safe = len(w) - l.Auto.Depth(&st)
		if pf := st.PendingFrom(); pf >= 0 {
			if p := int(pf) - len(prefix); p < safe {
				safe = p
			}
		}
	}
	// A completed match that straddles the safe point must stay whole: lower the safe point to its
	// start, and repeat, because that can expose another match.
	for changed := !final; changed; {
		changed = false
		for _, m := range ms {
			if ms, me := int(m.Start)-len(prefix), int(m.End)-len(prefix); ms < safe && me > safe {
				safe, changed = ms, true
			}
		}
	}
	sortMatches(ms)
	conf := l.Conf
	if conf == 0 {
		conf = 90
	}
	var out []Span
	last := 0
	for _, m := range ms {
		s, e := int(m.Start)-len(prefix), int(m.End)-len(prefix)
		if e > safe || s < last {
			continue
		}
		cl := CustomDict
		if l.ClassOf != nil {
			cl = l.ClassOf(m.ID)
		}
		out = append(out, Span{Class: cl, Start: s, End: e, Conf: conf})
		last = e
	}
	return out, safe
}

// sortMatches orders by start, then longer first, then id (leftmost-longest selection).
func sortMatches(ms []dict.Match) {
	less := func(a, b dict.Match) bool {
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		if a.End != b.End {
			return a.End > b.End
		}
		return a.ID < b.ID
	}
	for i := 1; i < len(ms); i++ { // insertion sort: the slice is almost sorted by end
		for j := i; j > 0 && less(ms[j], ms[j-1]); j-- {
			ms[j], ms[j-1] = ms[j-1], ms[j]
		}
	}
}
