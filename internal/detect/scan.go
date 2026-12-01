package detect

import (
	"encoding/base64"

	"github.com/vivekjami/tripwire/internal/validate"
)

// family result codes
const (
	fNo        = iota // no match at this position
	fMatch            // matched; consumption ends before token index `next`
	fUndecided        // a live candidate reaches the end of the available text
	fPEM              // a private-key BEGIN header was recognised
)

// minConf is the lowest confidence that is reported at all.
const minConf = 30

type pemStart struct{ start, hdrEnd int } // byte offsets in the scanned text

type group struct {
	first, last int // token indices of the first and last digit
	nd          int // digit count
	d0          int // offset of this group's digits in scanner.digits
	sep         byte
}

// scanner holds reusable buffers. It is not safe for concurrent use.
type scanner struct {
	toks   []tok
	digits []byte
	groups []group
	dets   []Detection

	text  []byte
	ring  []byte
	final bool
	wbuf  [ctxWindow]byte
	rbuf  [ctxWindow]byte // context ring for the current tokenization window

	// outputs
	safe      int
	prevAlnum bool
	prevDigit bool // the last non-skip token before safe was a digit (restart inside a digit group)
	pem       *pemStart
	pemV      pemStart

	runEndsInSpan bool // set by numeric: its last reported window ends the digit run

	// force is set only by Stream.ForceResolve (the max-hold timer): a secret whose literal
	// is complete but whose body is cut off by the end of the text is then reported as a
	// detection over what was received, and trunc says how its continuation may look.
	force bool
	trunc truncSecret
}

// truncSecret describes a secret that was cut short by the end of the text.
type truncSecret struct {
	ok     bool
	fresh  bool // set by the matcher, consumed by scan (window offset fix-up)
	set    *charset
	remain int // how many more body bytes the format allows
	end    int // end offset of the detection in the scanned text
}

func (sc *scanner) skipSkips(j int) int {
	for j < len(sc.toks) && sc.toks[j].kind == kSkip {
		j++
	}
	return j
}

func isAlnumTok(t *tok) bool { return t.kind == kDigit || t.kind == kLetter }

// KeywordOnly reports a detection that exists only because a keyword stands in the window
// before it (a CVV or expiry; an SSN or routing number promoted by its keyword).
func (d Detection) KeywordOnly() bool {
	return d.Class == PCICVV || d.Class == PCIExpiry ||
		(d.Class == GOVUSSSN && d.Conf == confSSNKw) || (d.Class == FINUSRouting && d.Conf == confABAKw)
}

// scanTokens examines text (the not-yet-decided bytes) by tokenizing all of it.
// scan (below) calls it only on windows that can contain a candidate. ring holds the original bytes
// that precede text (for keyword context), prevAlnum says whether the last
// non-skip token before text was alphanumeric. When final is false the result
// is restricted to what cannot change if more text arrives.
func (sc *scanner) scanTokens(text, ring []byte, final, prevAlnum, prevDigit bool) {
	sc.text, sc.ring, sc.final = text, ring, final
	sc.toks = tokenize(sc.toks, text, final)
	sc.pem = nil
	sc.safe = len(text)
	n := len(sc.toks)
	pa, pd := prevAlnum, prevDigit
	for i := 0; i < n; {
		t := &sc.toks[i]
		switch t.kind {
		case kEnd:
			sc.safe, sc.prevAlnum, sc.prevDigit = int(t.s), pa, pd
			return
		case kSkip:
			i++
			continue
		}
		if t.kind == kDigit && pd {
			// These digits continue a digit group that an earlier restart point cut
			// (only a barrier group, longer than 19 digits, is ever cut): they are
			// part of that group and never start a candidate.
			for i < n && (sc.toks[i].kind == kDigit || sc.toks[i].kind == kSkip) {
				i++
			}
			pa, pd = true, true
			continue
		}
		var res, next int
		if t.ch == '-' {
			res, _ = sc.tryPEM(i)
			if res == fPEM {
				sc.safe, sc.prevAlnum, sc.prevDigit = sc.pemV.start, pa, pd
				sc.pem = &sc.pemV
				return
			}
			if res == fUndecided {
				sc.safe, sc.prevAlnum, sc.prevDigit = int(t.s), pa, pd
				return
			}
		}
		if !pa {
			// prefix secrets and IBAN need a token boundary on the left
			res, next = sc.tryPrefix(i)
			if res == fUndecided {
				sc.safe, sc.prevAlnum, sc.prevDigit = int(t.s), false, pd
				return
			}
			if res == fMatch {
				i, pa, pd = next, false, false // the position after a reported value is a boundary
				continue
			}
			if t.kind == kLetter && t.ch >= 'A' && t.ch <= 'Z' {
				res, next = sc.tryIBAN(i)
				if res == fUndecided {
					sc.safe, sc.prevAlnum, sc.prevDigit = int(t.s), false, pd
					return
				}
				if res == fMatch {
					i, pa, pd = next, false, false
					continue
				}
			}
		}
		if t.kind == kDigit {
			res, next = sc.numeric(i, pa)
			if res == fUndecided {
				return // numeric sets safe/prevAlnum/prevDigit itself
			}
			if res == fMatch {
				// If a reported number ends the run, what is glued to it starts at a boundary
				// (a key written straight after a card number must not slip through).
				i, pa, pd = next, !sc.runEndsInSpan, true
				continue
			}
		}
		pa, pd = isAlnumTok(t), t.kind == kDigit
		i++
	}
	sc.safe, sc.prevAlnum, sc.prevDigit = len(text), pa, pd
}

func (sc *scanner) add(c Class, s, e int, conf uint8) {
	sc.dets = append(sc.dets, Detection{Class: c, Start: s, End: e, Conf: conf})
}

// ---- prefix-literal secrets ------------------------------------------------------

func (sc *scanner) tryPrefix(i int) (int, int) {
	first := sc.toks[i].alt
	for _, si := range secretByFirst[first] {
		if r, nx := sc.matchSecret(i, &secretSpecs[si]); r != fNo {
			return r, nx
		}
	}
	if first == 'e' {
		return sc.tryJWT(i)
	}
	return fNo, i
}

// matchLiteral matches lit against the tokens from index i (Skips transparent,
// prefix characters compared through the confusable fold). It returns the index
// after the literal, or fNo / fUndecided.
func (sc *scanner) matchLiteral(i int, lit string, useAlt bool) (int, int) {
	j := i
	for k := 0; k < len(lit); k++ {
		j = sc.skipSkips(j)
		if j >= len(sc.toks) {
			if !sc.final || (sc.force && k > 0) {
				// Under the max-hold timer a partly matched literal keeps being held (a few bytes at
				// most): releasing "AK" and then treating "IAIOSFO..." as ordinary text would leak the key.
				return fUndecided, j
			}
			return fNo, j
		}
		t := &sc.toks[j]
		if t.kind == kEnd {
			return fUndecided, j
		}
		c := t.ch
		if useAlt {
			c = t.alt
		}
		if c != lit[k] {
			return fNo, j
		}
		j++
	}
	return fMatch, j
}

func (sc *scanner) matchSecret(i int, sp *secretSpec) (int, int) {
	r, j := sc.matchLiteral(i, sp.prefix, true)
	if r != fMatch {
		return r, j
	}
	count, last := 0, j-1
	var hasL, hasD bool
	limit := sp.fixed
	if limit == 0 {
		limit = sp.max
	}
	cut := false // the text ended inside the body
	for count < limit {
		j2 := sc.skipSkips(j)
		if j2 >= len(sc.toks) || sc.toks[j2].kind == kEnd {
			if !sc.final {
				return fUndecided, j2
			}
			cut = true
			break
		}
		t := &sc.toks[j2]
		if t.ch == 0 || !sp.set[t.ch] {
			break
		}
		if t.ch >= '0' && t.ch <= '9' {
			hasD = true
		} else if isLetterByte(t.ch) {
			hasL = true
		}
		count++
		last = j2
		j = j2 + 1
	}
	if cut && sc.force && count == 0 {
		return fUndecided, sc.skipSkips(j) // a bare literal ("AKIA" at the cut) stays held: it may just be a word
	}
	if cut && sc.force {
		// The max-hold timer is cutting a secret off mid-body. Treat what was received as the
		// secret (fail closed) and let the stream swallow the rest of it as it arrives, instead
		// of releasing a prefix and then the tail in clear.
		sc.add(sp.class, int(sc.toks[i].s), int(sc.toks[last].e), sp.conf)
		sc.trunc = truncSecret{ok: true, fresh: true, set: sp.set, remain: limit - count, end: int(sc.toks[last].e)}
		return fMatch, last + 1
	}
	switch {
	case sp.fixed > 0 && count != sp.fixed:
		return fNo, i
	case sp.fixed == 0 && count < sp.min:
		return fNo, i
	case sp.needMix && !(hasL && hasD):
		return fNo, i
	}
	sc.add(sp.class, int(sc.toks[i].s), int(sc.toks[last].e), sp.conf)
	return fMatch, last + 1
}

// ---- JWT ------------------------------------------------------------------------------

func (sc *scanner) tryJWT(i int) (int, int) {
	r, j := sc.matchLiteral(i, jwtPrefix, true)
	if r != fMatch {
		return r, j
	}
	var hdr [320]byte
	nh := 0
	for k := i; k < j; k++ { // the literal itself is part of segment 1
		if sc.toks[k].kind != kSkip && nh < len(hdr) {
			hdr[nh] = sc.toks[k].alt
			nh++
		}
	}
	dots, segLen := 0, [3]int{3, 0, 0}
	last, total := j-1, 3
	cut := false
	for total < jwtMaxLen {
		j2 := sc.skipSkips(j)
		if j2 >= len(sc.toks) || sc.toks[j2].kind == kEnd {
			if !sc.final {
				return fUndecided, j2
			}
			cut = true
			break
		}
		t := &sc.toks[j2]
		if t.ch == '.' {
			if dots == 2 {
				break // a third dot ends the token (sentence punctuation)
			}
			dots++
		} else if t.ch != 0 && setB64URL[t.ch] {
			if dots == 0 && nh < len(hdr) {
				hdr[nh] = t.ch
				nh++
			}
			segLen[dots]++
		} else {
			break
		}
		total++
		last = j2
		j = j2 + 1
	}
	if cut && sc.force { // see matchSecret: fail closed when the timer cuts a token off
		sc.add(SecretJWT, int(sc.toks[i].s), int(sc.toks[last].e), 92)
		sc.trunc = truncSecret{ok: true, fresh: true, set: &setJWT, remain: jwtMaxLen - total, end: int(sc.toks[last].e)}
		return fMatch, last + 1
	}
	if dots < 2 || segLen[0] < 10 || segLen[1] < 1 {
		return fNo, i
	}
	conf := uint8(45)
	if jwtHeaderOK(hdr[:nh]) {
		conf = 70
		if segLen[2] > 0 {
			conf = 92
		}
	}
	sc.add(SecretJWT, int(sc.toks[i].s), int(sc.toks[last].e), conf)
	return fMatch, last + 1
}

func jwtHeaderOK(seg []byte) bool {
	var out [240]byte
	n, err := base64.RawURLEncoding.Decode(out[:], seg[:min(len(seg), 320)])
	if err != nil {
		return false
	}
	d := out[:n]
	if len(d) < 2 || d[0] != '{' {
		return false
	}
	for k := 0; k+5 <= len(d); k++ {
		if string(d[k:k+5]) == `"alg"` {
			return true
		}
	}
	return false
}

// ---- IBAN ------------------------------------------------------------------------------

func (sc *scanner) tryIBAN(i int) (int, int) {
	var cs [34]byte
	var idx [34]int
	n, L := 0, 0
	j := i
	space := false
	for {
		j = sc.skipSkips(j)
		if j >= len(sc.toks) || sc.toks[j].kind == kEnd {
			if !sc.final || sc.force { // a live IBAN stays held under the max-hold timer
				return fUndecided, j
			}
			if n == L && L > 0 {
				break // the text ends exactly after the last character: boundary satisfied
			}
			return fNo, i
		}
		t := &sc.toks[j]
		if n == L && L > 0 { // all characters collected: check the right boundary
			if isAlnumTok(t) && !space {
				return fNo, i
			}
			break
		}
		switch {
		case t.kind == kLetter || t.kind == kDigit:
			c := t.ch
			cs[n], idx[n] = c, j
			n++
			space = false
			switch n {
			case 1:
				if !(c >= 'A' && c <= 'Z') || !ibanFirst[c] {
					return fNo, i
				}
			case 2:
				L = validate.IBANLength(string(cs[:2]))
				if L == 0 {
					return fNo, i
				}
			case 3, 4:
				if c < '0' || c > '9' {
					return fNo, i
				}
			}
			j++
		case t.kind == kSep && t.ch == ' ':
			if n < 4 || space {
				return fNo, i
			}
			space = true
			j++
		default:
			return fNo, i
		}
		if n > 34 {
			return fNo, i
		}
	}
	var up [34]byte
	for k := 0; k < L; k++ {
		c := cs[k]
		if c >= 'a' && c <= 'z' {
			c -= 32
		}
		up[k] = c
	}
	if !validate.IBAN(string(up[:L])) {
		return fNo, i
	}
	sc.add(FINIBAN, int(sc.toks[i].s), int(sc.toks[idx[L-1]].e), 95)
	return fMatch, idx[L-1] + 1
}

// ---- PEM private keys -----------------------------------------------------------------

func (sc *scanner) tryPEM(i int) (int, int) {
	r, j := sc.matchLiteral(i, pemBegin, false)
	if r != fMatch {
		return r, i
	}
	var lbl [pemMaxLbl + 1]byte
	n := 0
	for {
		j = sc.skipSkips(j)
		if j >= len(sc.toks) || sc.toks[j].kind == kEnd {
			if !sc.final || sc.force { // a private-key header cut by the timer stays held
				return fUndecided, i
			}
			return fNo, i
		}
		t := &sc.toks[j]
		if t.ch == '-' {
			break
		}
		if !((t.ch >= 'A' && t.ch <= 'Z') || t.ch == ' ') || n >= pemMaxLbl {
			return fNo, i
		}
		lbl[n] = t.ch
		n++
		j++
	}
	r, e := sc.matchLiteral(j, pemDashes, false)
	if r != fMatch {
		return r, i
	}
	l := string(lbl[:n])
	if len(l) < len(pemKeyTail) || l[len(l)-len(pemKeyTail):] != pemKeyTail {
		return fNo, i
	}
	sc.pemV = pemStart{start: int(sc.toks[i].s), hdrEnd: int(sc.toks[e-1].e)}
	return fPEM, e
}

// PEMBlockEnd finds where a private-key block that began with a header ending at
// hdrEnd stops in text: just after the first "-----END <...PRIVATE KEY>-----"
// within the first pemMaxBody bytes, or at the cap. ok reports whether the END
// marker was found (false: capped or unterminated).
func PEMBlockEnd(text []byte, hdrEnd int) (end int, ok bool) {
	limit := hdrEnd + pemMaxBody
	if limit > len(text) {
		limit = len(text)
	}
	b := text[:limit]
	for p := hdrEnd; p+len(pemEnd) <= len(b); p++ {
		if b[p] != '-' || string(b[p:p+len(pemEnd)]) != pemEnd {
			continue
		}
		q := p + len(pemEnd)
		k := q
		for k < len(b) && k-q <= pemMaxLbl && ((b[k] >= 'A' && b[k] <= 'Z') || b[k] == ' ') {
			k++
		}
		if k+len(pemDashes) > len(b) || string(b[k:k+len(pemDashes)]) != pemDashes {
			continue
		}
		l := b[q:k]
		if len(l) >= len(pemKeyTail) && string(l[len(l)-len(pemKeyTail):]) == pemKeyTail {
			return k + len(pemDashes), true
		}
	}
	return limit, false
}
