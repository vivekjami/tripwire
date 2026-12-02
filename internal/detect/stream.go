package detect

import (
	"errors"
	"unicode/utf8"
)

// Action is what to do with a detected span.
type Action uint8

// Actions (ARCHITECTURE §7.1).
const (
	Pass   Action = iota // leave the bytes as they are (allow / monitor)
	Redact               // replace the span with Replacement
	Block                // terminate the stream; nothing held or later is emitted
)

// Style is how a redaction is rendered when no explicit Replacement is given.
type Style uint8

// Redaction styles. Every rendering is free of newlines and of SSE/JSON control
// characters, and the label rendering contains no digits, so it cannot be
// detected again (idempotence is tested).
const (
	StyleLabel     Style = iota // [REDACTED:PCI.PAN]
	StyleMask                   // one '*' per character of the span (at most 64)
	StyleMaskLast4              // '*' for all but the last four characters
)

// Decision is the policy outcome for one detection.
type Decision struct {
	Action      Action
	Style       Style  // used when Replacement is nil
	Replacement []byte // for Redact: the text emitted instead (no newlines, JSON-safe once escaped)
	// Tokenize, when set on a Redact decision, produces the replacement from the span's text (a
	// reversible token). When it reports false (vault down or full) the span is redacted with the
	// label instead: tokenization never falls back to letting the value through.
	Tokenize func(c Class, value []byte) ([]byte, bool)
	// Approval marks a Block that a human grant can lift (require_approval).
	Approval bool
}

// Render appends what replaces a redacted span: the explicit Replacement, a token, or the label.
func (d Decision) Render(dst []byte, c Class, span []byte) []byte {
	if d.Replacement != nil {
		return append(dst, d.Replacement...)
	}
	if d.Tokenize != nil {
		if tok, ok := d.Tokenize(c, span); ok {
			return append(dst, tok...)
		}
	}
	return RenderReplacement(dst, c, d.Style, span)
}

// RenderReplacement appends the replacement for a redacted span.
func RenderReplacement(dst []byte, c Class, st Style, span []byte) []byte {
	switch st {
	case StyleMask, StyleMaskLast4:
		n := 0
		for i := 0; i < len(span); {
			_, w := decodeRuneLen(span[i:])
			i += w
			n++
		}
		if n > 64 {
			n = 64
		}
		keep := 0
		if st == StyleMaskLast4 && n > 4 {
			keep = 4
		}
		for i := 0; i < n-keep; i++ {
			dst = append(dst, '*')
		}
		if keep > 0 {
			return append(dst, lastRunes(span, keep)...)
		}
		return dst
	}
	dst = append(dst, "[REDACTED:"...)
	dst = append(dst, c.String()...)
	return append(dst, ']')
}

// Decider turns detections into decisions. It is called once per final
// detection, in text order, from the goroutine that feeds the stream.
type Decider interface {
	Decide(d Detection) Decision
}

// Observer is optionally implemented by a Decider that wants the text of what it just decided about.
// Observe is called right after Decide for the same detection, with the span's bytes BEFORE any
// replacement; value is valid only during the call and must not be retained or logged. Lineage uses it
// to fingerprint values without any other code path ever holding them.
type Observer interface {
	Observe(d Detection, value []byte)
}

// DeciderFunc adapts a function.
type DeciderFunc func(Detection) Decision

// Decide implements Decider.
func (f DeciderFunc) Decide(d Detection) Decision { return f(d) }

// ErrBlocked is returned by Feed/Flush after a Block decision.
var ErrBlocked = errors.New("detect: stream blocked by policy")

// Stream is the hold-back engine for ONE text stream (a chat choice, a
// Responses output item, a tool-call argument stream). Text goes in through
// Feed in arbitrary fragments; text that can no longer be part of a live
// candidate comes out, with detections applied. Bytes that might still be the
// start of a strict-tier match are held until the candidate resolves, on Flush,
// or when ForceResolve is called by the max-hold timer.
//
// Output and detections are independent of how the input was fragmented
// (see doc.go); that is the contract the split harness enforces.
type Stream struct {
	sc  T1 // the detector; its State is the context left of pending[0]
	dec Decider

	pending []byte // decoded bytes not yet emitted (the held bytes plus the newest fragment)
	base    int    // absolute offset of pending[0]

	// private-key block suppression
	inBlock bool
	blk     blockState

	// cont is set when the max-hold timer cut a secret short: the bytes that continue it are
	// swallowed (they belong to a value that has already been replaced or blocked).
	cont *truncSecret

	blocked bool
	// Dets accumulates final detections (absolute offsets). The caller may truncate it.
	Dets []Detection

	// OnEmit, when set, is called with every chunk appended to the output, in
	// order, immediately before the next Decide call. Callers use it to track
	// context about the OUTPUT text (e.g. whether a JSON string is open).
	OnEmit func([]byte)

	// HeldMax is the largest number of bytes ever held back after a Feed.
	HeldMax int

	chain *StageStream // optional later stage: this stream's output is its input
	// Emitted counts the bytes this stream (and its chained stages) has released so far. The caller compares it between
	// calls to see whether the held region has moved on (so a text always holding "the last word" is not mistaken for
	// one that has been held for a long time).
	Emitted int
	scratch []byte
}

// Chain makes c the next stage: everything this stream emits goes through it. OnEmit then sees
// the chain's output, which is what the caller finally emits. Pass nil to remove it.
func (s *Stream) Chain(c *StageStream) { s.chain = c }

// StageDets returns the chained stage's detections (offsets into the stage's input).
func (s *Stream) StageDets() []Detection {
	var out []Detection
	for c := s.chain; c != nil; c = c.next {
		out = append(out, c.Dets...)
	}
	return out
}

// StageLeaks returns the chained stage's T3 leaks.
func (s *Stream) StageLeaks() []Leak {
	var out []Leak
	for c := s.chain; c != nil; c = c.next {
		out = append(out, c.Leaks...)
	}
	return out
}

type blockState struct {
	start    int    // absolute offset of "-----BEGIN"
	consumed int    // body bytes consumed so far (after the header)
	tail     []byte // last <= 64 body bytes, to match an END marker split across fragments
	hdrEnd   int    // absolute offset just after the BEGIN header
}

// NewStream returns a stream whose detections are resolved by dec.
func NewStream(dec Decider) *Stream { return &Stream{dec: dec} }

// Reset clears all state so the Stream can be reused for a new text.
func (s *Stream) Reset(dec Decider) {
	s.dec = dec
	if s.chain != nil {
		s.chain.Reset(dec)
	}
	s.Emitted = 0
	s.pending, s.Dets = s.pending[:0], s.Dets[:0]
	s.sc.Restore(State{})
	s.base, s.inBlock, s.blocked, s.HeldMax = 0, false, false, 0
	s.cont = nil
	s.blk = blockState{tail: s.blk.tail[:0]}
}

// Held returns how many bytes are currently held back.
func (s *Stream) Held() int {
	n := len(s.pending)
	for c := s.chain; c != nil; c = c.next {
		n += len(c.pending)
	}
	return n
}

// Offset is the absolute number of text bytes consumed (emitted, suppressed or held).
func (s *Stream) Offset() int { return s.base + len(s.pending) }

// Feed adds a fragment of decoded text and appends the releasable text to out.
func (s *Stream) Feed(p []byte, out []byte) ([]byte, error) {
	if s.blocked {
		return out, ErrBlocked
	}
	if s.cont != nil {
		p = s.swallowContinuation(p)
	}
	s.pending = append(s.pending, p...)
	return s.drain(out, false)
}

// swallowContinuation drops the leading bytes of p that continue a secret the timer cut short.
func (s *Stream) swallowContinuation(p []byte) []byte {
	c := s.cont
	n := 0
	for n < len(p) && n < c.remain && c.set[p[n]] {
		n++
	}
	c.remain -= n
	s.base += n
	if n < len(p) || c.remain == 0 { // something else follows (or the format cannot be longer): the secret is over
		s.cont = nil
	}
	switch {
	case c.remain == 0:
		s.sc.Skip(nil) // complete: whatever follows starts at a boundary, like after any reported value
	case n > 0:
		s.sc.insideToken()
	}
	return p[n:]
}

// Flush ends the text: everything held is evaluated as final and released.
func (s *Stream) Flush(out []byte) ([]byte, error) {
	if s.blocked {
		return out, ErrBlocked
	}
	out, err := s.drain(out, true)
	if err != nil {
		return out, err
	}
	if s.inBlock { // an unterminated private-key block: it ends where the text ends
		s.endBlock(s.base)
	}
	return s.flushChain(out, true)
}

// ForceResolve implements the max-hold timer. It releases what can no longer matter and
// never releases what could still become (or leak the rest of) a strict-tier value:
//
//   - a prefix secret or JWT whose literal is complete and whose body is cut off is redacted
//     as a match over what was received, and the bytes that continue it are swallowed as they
//     arrive (a token cut by a stall must not leak its tail);
//   - a partly matched literal, a live run of digits, a live IBAN and a private-key header stay
//     held (at most a few dozen bytes), because releasing them would let the rest of the value
//     through in clear: an upstream that pauses mid-number must not be able to defeat redaction.
//
// Unlike Flush it does not end the stream. (AMD-033: this replaces "resolve as-is", which the
// stall evaluation showed leaked 11 % of cut secrets and every number cut mid-run.)
func (s *Stream) ForceResolve(out []byte) ([]byte, error) {
	if s.blocked {
		return out, ErrBlocked
	}
	s.sc.w.force = true
	out, err := s.drain(out, true)
	s.sc.w.force = false
	if err != nil {
		return out, err
	}
	return s.flushChain(out, false)
}

func (s *Stream) drain(out []byte, final bool) ([]byte, error) {
	out, err := s.drain1(out, final)
	if err == nil && s.blocked {
		err = ErrBlocked
	}
	return out, err
}

func (s *Stream) drain1(out []byte, final bool) ([]byte, error) {
	for {
		if s.inBlock {
			if len(s.pending) == 0 {
				break
			}
			if !s.consumeBlock() { // block still open: all bytes swallowed
				break
			}
			continue // the block ended; the leftover bytes were put back into pending
		}
		if len(s.pending) == 0 {
			break
		}
		done, safe := s.sc.Feed(s.pending, final)
		cur := 0
		for _, d := range done {
			dd := Detection{Class: d.Class, Start: s.base + d.Start, End: s.base + d.End, Conf: d.Conf}
			out = s.put(out, s.pending[cur:d.Start])
			dec := s.dec.Decide(dd)
			if o, ok := s.dec.(Observer); ok {
				o.Observe(dd, s.pending[d.Start:d.End])
			}
			s.Dets = append(s.Dets, dd)
			switch dec.Action {
			case Block:
				s.blocked = true
				s.pending = s.pending[:0]
				return out, ErrBlocked
			case Redact:
				s.scratch = dec.Render(s.scratch[:0], d.Class, s.pending[d.Start:d.End])
				out = s.put(out, s.scratch)
				if tr := s.sc.w.trunc; tr.ok && tr.end == d.End && tr.remain > 0 {
					tc := tr
					s.cont = &tc // the secret continues after the cut: swallow its tail as it arrives
				}
			default:
				out = s.put(out, s.pending[d.Start:d.End])
			}
			cur = d.End
		}
		out = s.put(out, s.pending[cur:safe])
		s.base += safe
		s.pending = s.pending[:copy(s.pending, s.pending[safe:])]

		if hdr, ok := s.sc.Header(); ok { // pending now begins at "-----BEGIN"
			d := Detection{Class: SecretPrivateKey, Start: s.base, End: s.base + hdr, Conf: privateKeyConf}
			dec := s.dec.Decide(d)
			switch dec.Action {
			case Block:
				s.Dets = append(s.Dets, d)
				s.blocked = true
				s.pending = s.pending[:0]
				return out, ErrBlocked
			case Redact:
				if dec.Replacement != nil {
					out = s.put(out, dec.Replacement)
				} else {
					s.scratch = RenderReplacement(s.scratch[:0], SecretPrivateKey, dec.Style, nil)
					out = s.put(out, s.scratch)
				}
				s.inBlock = true
				s.blk = blockState{start: s.base, hdrEnd: s.base + hdr, tail: s.blk.tail[:0]}
				s.sc.Skip(s.pending[:hdr])
				s.base += hdr
				s.pending = s.pending[:copy(s.pending, s.pending[hdr:])]
				s.Dets = append(s.Dets, d) // the span is widened to the END marker when the block closes
				continue
			default: // Pass: the header is ordinary text; keep scanning after it
				s.Dets = append(s.Dets, d)
				out = s.put(out, s.pending[:hdr])
				s.sc.Skip(s.pending[:hdr])
				s.base += hdr
				s.pending = s.pending[:copy(s.pending, s.pending[hdr:])]
				continue
			}
		}
		break
	}
	if len(s.pending) > s.HeldMax {
		s.HeldMax = len(s.pending)
	}
	return out, nil
}

func (s *Stream) put(out, p []byte) []byte {
	if len(p) == 0 {
		return out
	}
	if s.chain != nil {
		n := len(out)
		var err error
		out, err = s.chain.Feed(p, out)
		if err != nil {
			s.blocked = true
		}
		s.Emitted += len(out) - n
		s.notify(out[n:])
		return out
	}
	out = append(out, p...)
	s.Emitted += len(p)
	s.notify(p)
	return out
}

// flushChain ends or releases the chained stage and emits what it holds.
func (s *Stream) flushChain(out []byte, final bool) ([]byte, error) {
	if s.chain == nil {
		if s.blocked {
			return out, ErrBlocked
		}
		return out, nil
	}
	n := len(out)
	var err error
	if final {
		out, err = s.chain.Flush(out)
	} else {
		out, err = s.chain.Release(out)
	}
	s.Emitted += len(out) - n
	s.notify(out[n:])
	if err != nil {
		s.blocked = true
	}
	if s.blocked {
		return out, ErrBlocked
	}
	return out, nil
}

func (s *Stream) notify(p []byte) {
	if s.OnEmit != nil && len(p) > 0 {
		s.OnEmit(p)
	}
}

// consumeBlock swallows pending bytes into the open private-key block. It
// reports true when the block ended (leftover bytes are left in pending).
func (s *Stream) consumeBlock() bool {
	b := &s.blk
	allowed := pemMaxBody - b.consumed
	chunk := s.pending
	if len(chunk) > allowed {
		chunk = chunk[:allowed]
	}
	win := append(b.tail, chunk...)
	if end, ok := findPEMEnd(win, len(b.tail)); ok {
		used := end - len(b.tail) // bytes of chunk up to and including the END marker
		s.finishBlock(b.consumed+used, used)
		return true
	}
	b.consumed += len(chunk)
	if len(win) > 64 {
		win = win[len(win)-64:]
	}
	b.tail = append(b.tail[:0], win...)
	if b.consumed >= pemMaxBody { // cap reached: the block is closed here
		s.finishBlock(b.consumed, len(chunk))
		return true
	}
	s.base += len(s.pending)
	s.pending = s.pending[:0]
	return false
}

// finishBlock closes the block after `bodyLen` body bytes, having used `used`
// bytes of the current pending buffer; the remainder is rescanned as normal text.
func (s *Stream) finishBlock(bodyLen, used int) {
	end := s.blk.hdrEnd + bodyLen
	// the keyword-context ring must hold the last bytes of the text before the new pending start
	s.sc.Skip(s.blk.tail)
	s.sc.Skip(s.pending[:used])
	s.base += used
	s.pending = s.pending[:copy(s.pending, s.pending[used:])]
	s.endBlock(end)
}

func (s *Stream) endBlock(end int) {
	for i := len(s.Dets) - 1; i >= 0; i-- { // widen the header detection to the whole block
		if s.Dets[i].Class == SecretPrivateKey && s.Dets[i].Start == s.blk.start {
			s.Dets[i].End = end
			break
		}
	}
	s.inBlock = false
	s.sc.Skip(nil) // the text after the block starts at a token boundary
}

// findPEMEnd finds the first "-----END <...PRIVATE KEY>-----" in win whose end
// lies beyond index `from` (matches ending earlier were already ruled out).
// It returns the index just after the closing dashes.
func findPEMEnd(win []byte, from int) (int, bool) {
	for p := 0; p+len(pemEnd) <= len(win); p++ {
		if win[p] != '-' || string(win[p:p+len(pemEnd)]) != pemEnd {
			continue
		}
		q := p + len(pemEnd)
		k := q
		for k < len(win) && k-q <= pemMaxLbl && ((win[k] >= 'A' && win[k] <= 'Z') || win[k] == ' ') {
			k++
		}
		if k+len(pemDashes) > len(win) || string(win[k:k+len(pemDashes)]) != pemDashes {
			continue
		}
		l := win[q:k]
		if len(l) >= len(pemKeyTail) && string(l[len(l)-len(pemKeyTail):]) == pemKeyTail {
			if end := k + len(pemDashes); end > from {
				return end, true
			}
		}
	}
	return 0, false
}

func decodeRuneLen(b []byte) (rune, int) {
	r, n := utf8.DecodeRune(b)
	if n == 0 {
		n = 1
	}
	return r, n
}

// lastRunes returns the last k runes of b (all of b if it has fewer).
func lastRunes(b []byte, k int) []byte {
	i := len(b)
	for ; k > 0 && i > 0; k-- {
		_, w := utf8.DecodeLastRune(b[:i])
		i -= w
	}
	return b[i:]
}
