package detect

// Front end (WP2.1): most text can never start a detection, so it is skipped by
// a byte-class pass and never tokenized. Only windows that begin at a possible
// anchor are handed to scanTokens. Windows are restarted at safe points exactly
// like streaming fragments, so the result equals scanning the whole text with
// scanTokens (the streaming-invariance tests and the independent reference
// check this).

// windowBytes is the initial tokenization window; it doubles while a single
// live candidate does not fit.
const windowBytes = 96

const (
	clsBoring = iota
	clsAlways // digits and non-ASCII bytes
	clsMaybe  // anchors that need the next byte(s)
)

var byteClass = func() (t [256]uint8) {
	for c := '0'; c <= '9'; c++ {
		t[c] = clsAlways
	}
	for c := 0x80; c < 256; c++ {
		t[c] = clsAlways
	}
	for c := 'A'; c <= 'Z'; c++ {
		t[c] = clsMaybe
	}
	for _, c := range "gxsrey-" {
		t[c] = clsMaybe
	}
	return
}()

func isDigitByte(b byte) bool { return b >= '0' && b <= '9' }

// nextInteresting returns the offset of the first byte at or after from that
// could start (or be part of the start of) a detection, or len(text) if none.
// It must never skip a byte that a family could match at: it errs on the side
// of "interesting" whenever the answer depends on bytes that are not available
// yet (end of a non-final text) or on bytes >= 0x80 (which may be zero-width,
// confusable or digit variants).
func nextInteresting(text []byte, from int, final bool) int {
	n := len(text)
	for p := from; p < n; p++ {
		switch byteClass[text[p]] {
		case clsBoring:
			continue
		case clsAlways:
			return p
		}
		if p+1 >= n {
			if final {
				continue // one byte can start nothing
			}
			return p
		}
		b0, b1 := text[p], text[p+1]
		if b1 >= 0x80 {
			return p
		}
		if anchor3(text, p, b0, b1, final) || ((b0 >= 'A' && b0 <= 'Z') && ibanLike(text, p, final)) {
			return p
		}
	}
	return n
}

// anchor3 reports whether the first three bytes could begin a prefix literal
// (AKIA ASIA AIza ghp_/gho_/ghu_/ghs_/ghr_ github_pat_ xox. xapp- sk- sk_ rk_ eyJ
// -----BEGIN). A third byte that is >= 0x80 or not yet available counts as a
// possible match (zero-width characters may sit inside a prefix).
func anchor3(text []byte, p int, b0, b1 byte, final bool) bool {
	var ok1 bool
	var set string // allowed third bytes
	switch {
	case b0 == 'A' && b1 == 'K', b0 == 'A' && b1 == 'S':
		ok1, set = true, "I"
	case b0 == 'A' && b1 == 'I':
		ok1, set = true, "z"
	case b0 == 'g' && b1 == 'h':
		ok1, set = true, "pousr"
	case b0 == 'g' && b1 == 'i':
		ok1, set = true, "t"
	case b0 == 'x' && b1 == 'o':
		ok1, set = true, "x"
	case b0 == 'x' && b1 == 'a':
		ok1, set = true, "p"
	case b0 == 's' && b1 == 'k':
		ok1, set = true, "-_"
	case b0 == 'r' && b1 == 'k':
		ok1, set = true, "_"
	case b0 == 'e' && b1 == 'y':
		ok1, set = true, "J"
	case b0 == '-' && b1 == '-':
		ok1, set = true, "-"
	}
	if !ok1 {
		return false
	}
	if p+2 >= len(text) {
		return !final
	}
	b2 := text[p+2]
	if b2 >= 0x80 {
		return true
	}
	for i := 0; i < len(set); i++ {
		if b2 == set[i] {
			return true
		}
	}
	return false
}

// ibanLike reports whether text[p:] could begin an IBAN: an uppercase country
// letter pair followed by two digits (any of which may be a byte >= 0x80, or not
// yet available).
func ibanLike(text []byte, p int, final bool) bool {
	n := len(text)
	if !ibanFirst[text[p]] {
		return false
	}
	for k := 1; k <= 3; k++ {
		if p+k >= n {
			return !final
		}
		b := text[p+k]
		if b >= 0x80 {
			return true
		}
		if k == 1 && !(b >= 'A' && b <= 'Z') {
			return false
		}
		if k >= 2 && !isDigitByte(b) {
			return false
		}
	}
	return true
}

func isAlnumByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// scan examines text (the not-yet-decided bytes). ring holds the original bytes
// that precede text (for keyword context), prevAlnum/prevDigit describe the last
// non-skip token before text. When final is false the result is restricted to
// what cannot change if more text arrives.
func (sc *scanner) scan(text, ring []byte, final, pa, pd bool) {
	sc.dets = sc.dets[:0]
	sc.pem = nil
	sc.trunc = truncSecret{}
	pos, w := 0, windowBytes
	for {
		f := nextInteresting(text, pos, final && !sc.force) // under the timer a trailing partial anchor stays interesting
		if f > pos {
			pa, pd = isAlnumByte(text[f-1]), false
			pos = f
		}
		if pos >= len(text) {
			sc.safe, sc.prevAlnum, sc.prevDigit = len(text), pa, pd
			return
		}
		end := pos + w
		if end > len(text) {
			end = len(text)
		}
		r := window(&sc.rbuf, ring, text, pos)
		base := len(sc.dets)
		sc.scanTokens(text[pos:end], r, final && end == len(text), pa, pd)
		for k := base; k < len(sc.dets); k++ {
			sc.dets[k].Start += pos
			sc.dets[k].End += pos
		}
		if sc.trunc.fresh {
			sc.trunc.fresh = false
			sc.trunc.end += pos
		}
		if sc.pem != nil {
			sc.pemV.start += pos
			sc.pemV.hdrEnd += pos
			sc.safe += pos
			return
		}
		adv := sc.safe
		sc.safe += pos
		if end == len(text) {
			return
		}
		if adv == 0 { // a live candidate fills the window: retry with a larger one
			w *= 2
			continue
		}
		pa, pd = sc.prevAlnum, sc.prevDigit
		pos += adv
		w = windowBytes
	}
}
