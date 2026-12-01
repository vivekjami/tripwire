package detect

import "github.com/vivekjami/tripwire/internal/validate"

// Confidences (0-100). Policy decides what to do at which confidence; the
// scanner reports everything >= minConf.
const (
	confPAN         = 90
	confPANKw       = 98
	confAadhaarOne  = 55
	confAadhaarGrp  = 75
	confAadhaarKw   = 97
	confSSNOne      = 40
	confSSNGrp      = 80
	confSSNKw       = 97
	confABA         = 35
	confABAKw       = 95
	confCVVKw       = 95
	confExpiryKw    = 90
	maxWindowDigits = 19
)

type cand struct {
	class  Class
	j      int // last group index of the window
	digits int
	conf   uint8
	ok     bool
	far    int // (best only) the last group of the furthest-reaching valid proposal, whatever its rank
}

func better(a, b cand) bool { // is a preferred over b?
	if !b.ok {
		return a.ok
	}
	if !a.ok {
		return false
	}
	if a.conf != b.conf {
		return a.conf > b.conf
	}
	if a.digits != b.digits {
		return a.digits > b.digits
	}
	return classOrder(a.class) < classOrder(b.class)
}

func classOrder(c Class) int {
	switch c {
	case PCIPAN:
		return 0
	case GOVUSSSN:
		return 1
	case GOVINAadhaar:
		return 2
	case FINUSRouting:
		return 3
	case PCICVV:
		return 4
	}
	return 5
}

// numeric handles the digit run that starts at token index i. It appends the
// detections it can finalize. It returns fMatch with the token index at which
// scanning resumes, or fUndecided after setting sc.safe/sc.prevAlnum.
func (sc *scanner) numeric(i int, pa bool) (int, int) {
	toks := sc.toks
	n := len(toks)
	sc.groups = sc.groups[:0]
	sc.digits = sc.digits[:0]
	idx := i
	open := false
	for {
		g := group{first: idx, last: idx, d0: len(sc.digits)}
		for idx < n {
			t := &toks[idx]
			if t.kind == kDigit {
				sc.digits = append(sc.digits, t.ch)
				g.last = idx
				idx++
				continue
			}
			if t.kind == kSkip {
				idx++
				continue
			}
			break
		}
		g.nd = len(sc.digits) - g.d0
		sc.groups = append(sc.groups, g)
		if idx >= n {
			open = !sc.final || sc.force // under the max-hold timer a live run stays held: releasing digits would leak the rest of the number
			break
		}
		if toks[idx].kind == kEnd {
			open = true
			break
		}
		if toks[idx].kind != kSep {
			break // any other token closes the run
		}
		sepIdx := idx
		idx = sc.skipSkips(idx + 1)
		if idx >= n {
			open = !sc.final || sc.force // under the max-hold timer a live run stays held: releasing digits would leak the rest of the number
			break
		}
		if toks[idx].kind == kEnd {
			open = true
			break
		}
		if toks[idx].kind != kDigit {
			break // double separator or a non-digit: the run ended before this separator
		}
		sc.groups[len(sc.groups)-1].sep = toks[sepIdx].ch
	}
	groups := sc.groups
	end := groups[len(groups)-1].last + 1 // scanning resumes after the last digit of the run
	total := len(sc.digits)
	// undecided reports that windows starting at group g can still change with more text:
	// the engine must hold from the start of group gi (the decision being made).
	undecided := func(g, gi int) bool {
		if !(open && total-groups[g].d0 <= maxWindowDigits) {
			return false
		}
		sc.safe = int(toks[groups[gi].first].s)
		sc.prevDigit = false // a run never starts inside a digit group, and a group start follows a separator or a non-digit
		if gi == 0 {
			sc.prevAlnum = pa
		} else {
			sc.prevAlnum = false // the separator before the group
		}
		return true
	}
	sc.runEndsInSpan = false
	for gi := 0; gi < len(groups); {
		if undecided(gi, gi) {
			return fUndecided, i
		}
		best := sc.bestWindow(gi)
		if best.ok {
			// Overlap closure: a valid window that starts inside the chosen one and extends past
			// it (two adjacent numbers whose digits also form a valid PAN, say) is merged into a
			// single span, so no digit of either value is left in clear. The merged span carries
			// the better (confidence, digits, class order) class of the windows it joins.
			jEnd, chosen := max(best.j, best.far), best
			for s := gi; s <= jEnd; s++ {
				if undecided(s, gi) {
					return fUndecided, i
				}
				if s == gi {
					continue // best (and its reach) is already known
				}
				if b2 := sc.bestWindow(s); b2.ok {
					if b2.far > jEnd || b2.j > jEnd {
						if better(b2, chosen) {
							chosen.class, chosen.conf = b2.class, b2.conf
						}
					}
					jEnd = max(jEnd, b2.j, b2.far)
				}
			}
			sc.add(chosen.class, int(toks[groups[gi].first].s), int(toks[groups[jEnd].last].e), chosen.conf)
			sc.runEndsInSpan = jEnd == len(groups)-1
			gi = jEnd + 1
		} else {
			gi++
		}
	}
	return fMatch, end
}

// bestWindow evaluates every class's longest valid window that starts at group gi.
func (sc *scanner) bestWindow(gi int) cand {
	groups, digs := sc.groups, sc.digits
	var best cand
	far := -1
	reach := func(c cand) { // a proposal that would be reported if it won
		if c.ok && c.conf >= minConf && c.j > far {
			far = c.j
		}
	}
	startByte := int(sc.toks[groups[gi].first].s)
	ctx := window(&sc.wbuf, sc.ring, sc.text, startByte)
	ctxMask, haveMask := uint32(0), false
	kw := func(set kwSet) bool { // keyword context, computed lazily and only when a candidate needs it
		if !haveMask {
			ctxMask, haveMask = letterMask(ctx), true
		}
		return hasKeywordFast(ctx, ctxMask, set)
	}
	d0 := groups[gi].d0

	// PCI.PAN: the longest valid window of whole groups with 13-19 digits.
	var pan cand
	for j := gi; j < len(groups); j++ {
		nd := groups[j].d0 + groups[j].nd - d0
		if nd > maxWindowDigits {
			break
		}
		if nd >= 13 && validate.PAN(string(digs[d0:d0+nd])) {
			pan = cand{class: PCIPAN, j: j, digits: nd, conf: confPAN, ok: true}
		}
	}
	if pan.ok && kw(fastPAN) {
		pan.conf = confPANKw
	}
	reach(pan)
	best = pan

	g0 := groups[gi]
	one := func(nd int) bool { return g0.nd == nd }

	// GOV.IN_AADHAAR: one group of 12, or three groups of 4-4-4.
	var aad cand
	switch {
	case one(12) && validate.Aadhaar(string(digs[d0:d0+12])):
		aad = cand{class: GOVINAadhaar, j: gi, digits: 12, conf: confAadhaarOne, ok: true}
	case gi+2 < len(groups) && g0.nd == 4 && groups[gi+1].nd == 4 && groups[gi+2].nd == 4 && validate.Aadhaar(string(digs[d0:d0+12])):
		aad = cand{class: GOVINAadhaar, j: gi + 2, digits: 12, conf: confAadhaarGrp, ok: true}
	}
	if aad.ok && kw(fastAadhaar) {
		aad.conf = confAadhaarKw
	}
	reach(aad)
	if better(aad, best) {
		best = aad
	}

	// GOV.US_SSN: one group of 9, or groups 3-2-4 joined by the same '-' or ' '.
	var ssn cand
	switch {
	case one(9) && validate.SSN(string(digs[d0:d0+9])):
		ssn = cand{class: GOVUSSSN, j: gi, digits: 9, conf: confSSNOne, ok: true}
	case gi+2 < len(groups) && g0.nd == 3 && groups[gi+1].nd == 2 && groups[gi+2].nd == 4 &&
		g0.sep == groups[gi+1].sep && (g0.sep == '-' || g0.sep == ' ') && validate.SSN(string(digs[d0:d0+9])):
		ssn = cand{class: GOVUSSSN, j: gi + 2, digits: 9, conf: confSSNGrp, ok: true}
	}
	if ssn.ok && kw(fastSSN) {
		ssn.conf = confSSNKw
	}
	reach(ssn)
	if better(ssn, best) {
		best = ssn
	}

	// FIN.US_ROUTING: one group of 9 with a valid 3-7-1 checksum.
	if one(9) && validate.ABA(string(digs[d0:d0+9])) {
		aba := cand{class: FINUSRouting, j: gi, digits: 9, conf: confABA, ok: true}
		if kw(fastABA) {
			aba.conf = confABAKw
		}
		reach(aba)
		if better(aba, best) {
			best = aba
		}
	}

	// PCI.CVV: a single group of 3-4 digits, only with a CVV keyword before it.
	if (one(3) || one(4)) && kw(fastCVV) {
		cvv := cand{class: PCICVV, j: gi, digits: g0.nd, conf: confCVVKw, ok: true}
		reach(cvv)
		if better(cvv, best) {
			best = cvv
		}
	}

	// PCI.EXPIRY: MM/YY or MM/YYYY (two groups joined by '/' or '-') after an expiry keyword.
	if gi+1 < len(groups) && (g0.nd == 1 || g0.nd == 2) && (groups[gi+1].nd == 2 || groups[gi+1].nd == 4) &&
		(g0.sep == '/' || g0.sep == '-') {
		m := int(digs[d0] - '0')
		if g0.nd == 2 {
			m = m*10 + int(digs[d0+1]-'0')
		}
		if m >= 1 && m <= 12 && kw(fastExpiry) {
			exp := cand{class: PCIExpiry, j: gi + 1, digits: g0.nd + groups[gi+1].nd, conf: confExpiryKw, ok: true}
			reach(exp)
			if better(exp, best) {
				best = exp
			}
		}
	}
	if best.ok && best.conf < minConf {
		return cand{}
	}
	best.far = far
	return best
}
