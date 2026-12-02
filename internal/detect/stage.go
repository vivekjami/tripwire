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

// Reset prepares the stage for a new text.
func (s *StageStream) Reset(dec Decider) {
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
	return s.drain(out, true)
}

// Release is the max-hold timer: held bytes are decided as if the text ended here, but the stream
// goes on. A T2 literal still partly received is released as it stands (AMD-040).
func (s *StageStream) Release(out []byte) ([]byte, error) { return s.Flush(out) }

func (s *StageStream) drain(out []byte, final bool) ([]byte, error) {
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
		out = append(out, s.pending[cur:start]...)
		dec := s.dec.Decide(dd)
		s.Dets = append(s.Dets, dd)
		switch dec.Action {
		case Block:
			s.blocked = true
			s.pending = s.pending[:0]
			return out, ErrBlocked
		case Redact:
			if dec.Replacement != nil {
				out = append(out, dec.Replacement...)
			} else {
				out = RenderReplacement(out, d.Class, dec.Style, s.pending[start:d.End])
			}
		default:
			out = append(out, s.pending[start:d.End]...)
		}
		cur = d.End
	}
	if cur < safe {
		out = append(out, s.pending[cur:safe]...)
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
	Auto    *dict.Automaton
	ClassOf func(id uint32) Class // nil: every term is CustomDict
	Conf    uint8                 // 0 means 90
}

var _ StageScanner = (*LiteralStage)(nil)

// Scan implements StageScanner.
func (l *LiteralStage) Scan(prefix, w []byte, final bool) ([]Span, int) {
	if l.Auto == nil {
		return nil, len(w)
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
