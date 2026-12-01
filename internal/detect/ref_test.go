package detect

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/vivekjami/tripwire/internal/validate"
)

// This file is an INDEPENDENT, deliberately naive implementation of the
// specification in doc.go. It shares no code with scan.go/numeric.go: tokens are
// plain structs, runs are found with a regexp over a string of token kinds,
// windows are enumerated by brute force, and keyword context is sliced straight
// out of the original text. Agreement between the two implementations on random
// and adversarial input is the evidence that the code matches the spec.

type rtok struct {
	kind byte // 'D' digit, 'S' sep, 'L' letter, 'O' other
	ch   byte // ASCII byte ('0'-'9' folded for digits, normalized for seps, 0 for non-ASCII)
	alt  byte // ch, or the ASCII lookalike for confusables
	s, e int
}

func refTokens(text []byte) []rtok {
	var out []rtok
	skips := 0
	for i := 0; i < len(text); {
		r, n := utf8.DecodeRune(text[i:])
		if r == utf8.RuneError && n <= 1 {
			n = 1
		}
		k := rtok{kind: 'O', s: i, e: i + n}
		invalid := r == utf8.RuneError && n == 1
		switch {
		case !invalid && isRefSkip(r):
			skips++
			if skips <= 8 {
				k.kind = 'Z'
				out = append(out, k)
				i += n
				continue
			}
			skips = 0 // the ninth consecutive skip is an Other
		case r < 0x80:
			k.ch, k.alt = byte(r), byte(r)
			switch {
			case r >= '0' && r <= '9':
				k.kind = 'D'
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
				k.kind = 'L'
			case r == ' ' || r == '-' || r == '.' || r == '/':
				k.kind = 'S'
			}
		case !invalid:
			for _, rng := range [][2]rune{{0xFF10, 0xFF19}, {0x0660, 0x0669}, {0x06F0, 0x06F9}, {0x0966, 0x096F}} {
				if r >= rng[0] && r <= rng[1] {
					k.kind, k.ch = 'D', byte('0'+(r-rng[0]))
					k.alt = k.ch
				}
			}
			switch r {
			case 0x00A0:
				k.kind, k.ch, k.alt = 'S', ' ', ' '
			case 0x2010, 0x2011:
				k.kind, k.ch, k.alt = 'S', '-', '-'
			case 0x0410:
				k.alt = 'A'
			case 0x0435:
				k.alt = 'e'
			case 0x043E:
				k.alt = 'o'
			}
		}
		skips = 0
		out = append(out, k)
		i += n
	}
	return out
}

// refDetect is the reference whole-text detector.
func refDetect(text []byte) []Detection {
	toks := refTokens(text)
	// the non-skip view: positions of tokens that are not transparent
	var v []rtok
	for _, t := range toks {
		if t.kind != 'Z' {
			v = append(v, t)
		}
	}
	var dets []Detection
	prevAlnum, prevDigit := false, false
	for i := 0; i < len(v); {
		t := v[i]
		if t.kind == 'D' && prevDigit {
			for i < len(v) && v[i].kind == 'D' {
				i++
			}
			prevAlnum, prevDigit = true, true
			continue
		}
		if t.ch == '-' {
			if end, pemEnd, ok := refPEM(text, v, i); ok {
				dets = append(dets, Detection{Class: SecretPrivateKey, Start: v[i].s, End: pemEnd, Conf: privateKeyConf})
				// resume at the first token that starts at or after the block end
				j := i
				for j < len(v) && v[j].s < pemEnd {
					j++
				}
				_ = end
				i, prevAlnum, prevDigit = j, false, false
				continue
			}
		}
		if !prevAlnum {
			if d, next, ok := refSecret(v, i); ok {
				dets = append(dets, d)
				i, prevAlnum, prevDigit = next, false, false // a boundary follows a reported value
				continue
			}
			if t.kind == 'L' && t.ch >= 'A' && t.ch <= 'Z' {
				if d, next, ok := refIBAN(v, i); ok {
					dets = append(dets, d)
					i, prevAlnum, prevDigit = next, false, false
					continue
				}
			}
		}
		if t.kind == 'D' {
			ds, next := refNumeric(text, v, i)
			dets = append(dets, ds...)
			// does a reported number end the run (i.e. cover its last digit)?
			ends := len(ds) > 0 && ds[len(ds)-1].End == v[lastDigitBefore(v, next)].e
			i, prevAlnum, prevDigit = next, !ends, true
			continue
		}
		prevAlnum, prevDigit = t.kind == 'D' || t.kind == 'L', t.kind == 'D'
		i++
	}
	return dets
}

// refPEM: "-----BEGIN <LABEL>-----" with a PRIVATE KEY label; the block runs to
// the first END marker within the cap, or to the cap / end of text.
func refPEM(text []byte, v []rtok, i int) (hdrEnd, blockEnd int, ok bool) {
	var chars []byte
	for j := i; j < len(v) && len(chars) < 11+pemMaxLbl+5+2; j++ {
		chars = append(chars, v[j].ch)
	}
	s := string(chars)
	if !strings.HasPrefix(s, "-----BEGIN ") {
		return
	}
	rest := s[len("-----BEGIN "):]
	lbl := 0
	for lbl < len(rest) && ((rest[lbl] >= 'A' && rest[lbl] <= 'Z') || rest[lbl] == ' ') && lbl <= pemMaxLbl {
		lbl++
	}
	if lbl > pemMaxLbl || !strings.HasPrefix(rest[lbl:], "-----") || !strings.HasSuffix(rest[:lbl], "PRIVATE KEY") {
		return
	}
	last := i + len("-----BEGIN ") + lbl + 5 - 1
	hdrEnd = v[last].e
	limit := hdrEnd + pemMaxBody
	if limit > len(text) {
		limit = len(text)
	}
	blockEnd = limit
	re := regexp.MustCompile(`-----END [A-Z ]{0,40}PRIVATE KEY-----`)
	// the END marker must lie wholly within [hdrEnd, limit)
	if loc := re.FindIndex(text[hdrEnd:limit]); loc != nil {
		blockEnd = hdrEnd + loc[1]
	}
	return hdrEnd, blockEnd, true
}

type refSpec struct {
	prefix   string
	class    Class
	body     string // allowed body characters
	fixed    int
	min, max int
	conf     uint8
	mix      bool
}

func refSpecs() []refSpec {
	az, AZ, d := "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
	alnum := az + AZ + d
	return []refSpec{
		{"sk-ant-", SecretAnthropic, alnum + "_-", 0, 40, 300, 95, true},
		{"github_pat_", SecretGitHubToken, alnum + "_", 0, 22, 100, 95, false},
		{"sk_live_", SecretStripe, alnum, 0, 16, 128, 95, false},
		{"rk_live_", SecretStripe, alnum, 0, 16, 128, 95, false},
		{"sk_test_", SecretStripe, alnum, 0, 16, 128, 60, false},
		{"rk_test_", SecretStripe, alnum, 0, 16, 128, 60, false},
		{"xoxb-", SecretSlack, alnum + "-", 0, 10, 100, 95, false},
		{"xoxa-", SecretSlack, alnum + "-", 0, 10, 100, 95, false},
		{"xoxp-", SecretSlack, alnum + "-", 0, 10, 100, 95, false},
		{"xoxr-", SecretSlack, alnum + "-", 0, 10, 100, 95, false},
		{"xoxs-", SecretSlack, alnum + "-", 0, 10, 100, 95, false},
		{"xoxe-", SecretSlack, alnum + "-", 0, 10, 100, 95, false},
		{"xapp-", SecretSlack, alnum + "-", 0, 10, 100, 95, false},
		{"AKIA", SecretAWSAccessKey, AZ + d, 16, 0, 0, 95, false},
		{"ASIA", SecretAWSAccessKey, AZ + d, 16, 0, 0, 95, false},
		{"ghp_", SecretGitHubToken, alnum, 36, 0, 0, 95, false},
		{"gho_", SecretGitHubToken, alnum, 36, 0, 0, 95, false},
		{"ghu_", SecretGitHubToken, alnum, 36, 0, 0, 95, false},
		{"ghs_", SecretGitHubToken, alnum, 36, 0, 0, 95, false},
		{"ghr_", SecretGitHubToken, alnum, 36, 0, 0, 95, false},
		{"AIza", SecretGoogleAPI, alnum + "_-", 35, 0, 0, 95, false},
		{"sk-", SecretOpenAI, alnum + "_-", 0, 20, 200, 90, true},
	}
}

func refSecret(v []rtok, i int) (Detection, int, bool) {
	// longest literal first; the first spec whose literal matches decides
	specs := refSpecs()
	for len(specs) > 0 {
		bi := 0
		for k := range specs {
			if len(specs[k].prefix) > len(specs[bi].prefix) {
				bi = k
			}
		}
		sp := specs[bi]
		specs = append(specs[:bi], specs[bi+1:]...)
		if i+len(sp.prefix) > len(v) {
			continue
		}
		ok := true
		for k := 0; k < len(sp.prefix); k++ {
			if v[i+k].alt != sp.prefix[k] {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		j := i + len(sp.prefix)
		count, last, hasL, hasD := 0, j-1, false, false
		limit := sp.fixed
		if limit == 0 {
			limit = sp.max
		}
		for j < len(v) && count < limit && v[j].ch != 0 && strings.IndexByte(sp.body, v[j].ch) >= 0 {
			if v[j].ch >= '0' && v[j].ch <= '9' {
				hasD = true
			} else if (v[j].ch >= 'a' && v[j].ch <= 'z') || (v[j].ch >= 'A' && v[j].ch <= 'Z') {
				hasL = true
			}
			count++
			last = j
			j++
		}
		if sp.fixed > 0 && count != sp.fixed {
			continue
		}
		if sp.fixed == 0 && count < sp.min {
			continue
		}
		if sp.mix && !(hasL && hasD) {
			continue
		}
		return Detection{Class: sp.class, Start: v[i].s, End: v[last].e, Conf: sp.conf}, last + 1, true
	}
	if d, next, ok := refJWT(v, i); ok {
		return d, next, true
	}
	return Detection{}, i, false
}

func refJWT(v []rtok, i int) (Detection, int, bool) {
	if i+3 > len(v) || v[i].alt != 'e' || v[i+1].alt != 'y' || v[i+2].alt != 'J' {
		return Detection{}, i, false
	}
	j, dots, total := i+3, 0, 3
	seg := [3]int{3, 0, 0}
	var hdr []byte
	for k := i; k < i+3; k++ {
		hdr = append(hdr, v[k].alt)
	}
	last := j - 1
	for j < len(v) && total < jwtMaxLen {
		c := v[j].ch
		if c == '.' {
			if dots == 2 {
				break
			}
			dots++
		} else if c != 0 && (c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			if dots == 0 {
				hdr = append(hdr, c)
			}
			seg[dots]++
		} else {
			break
		}
		total++
		last = j
		j++
	}
	if dots < 2 || seg[0] < 10 || seg[1] < 1 {
		return Detection{}, i, false
	}
	conf := uint8(45)
	if jwtHeaderOK(hdr) {
		conf = 70
		if seg[2] > 0 {
			conf = 92
		}
	}
	return Detection{Class: SecretJWT, Start: v[i].s, End: v[last].e, Conf: conf}, last + 1, true
}

func refIBAN(v []rtok, i int) (Detection, int, bool) {
	var cs []byte
	var at []int
	space := false
	j := i
	L := 0
	for j < len(v) {
		t := v[j]
		if L > 0 && len(cs) == L {
			if (t.kind == 'D' || t.kind == 'L') && !space {
				return Detection{}, i, false
			}
			break
		}
		if t.kind == 'L' || t.kind == 'D' {
			cs = append(cs, t.ch)
			at = append(at, j)
			space = false
			if len(cs) == 1 && !(t.ch >= 'A' && t.ch <= 'Z' && ibanFirst[t.ch]) {
				return Detection{}, i, false
			}
			if len(cs) == 2 {
				L = validate.IBANLength(string(cs))
				if L == 0 {
					return Detection{}, i, false
				}
			}
			if (len(cs) == 3 || len(cs) == 4) && !(t.ch >= '0' && t.ch <= '9') {
				return Detection{}, i, false
			}
		} else if t.kind == 'S' && t.ch == ' ' {
			if len(cs) < 4 || space {
				return Detection{}, i, false
			}
			space = true
		} else {
			return Detection{}, i, false
		}
		j++
	}
	if L == 0 || len(cs) != L {
		return Detection{}, i, false
	}
	up := []byte(strings.ToUpper(string(cs)))
	if !validate.IBAN(string(up)) {
		return Detection{}, i, false
	}
	return Detection{Class: FINIBAN, Start: v[i].s, End: v[at[L-1]].e, Conf: 95}, at[L-1] + 1, true
}

type rgroup struct {
	digits string
	sep    byte // separator after this group
	s, e   int  // byte span
}

var runRE = regexp.MustCompile(`D+(?:SD+)*`)

// refNumeric finds the maximal run starting at v[i] (a digit) with a regexp
// over a string of kinds, then selects windows by brute force.
func refNumeric(text []byte, v []rtok, i int) ([]Detection, int) {
	kinds := make([]byte, 0, len(v)-i)
	for _, t := range v[i:] {
		kinds = append(kinds, t.kind)
	}
	loc := runRE.FindIndex(kinds)
	runLen := loc[1] // loc[0] == 0 because v[i] is a digit
	toks := v[i : i+runLen]
	var groups []rgroup
	for k := 0; k < len(toks); {
		g := rgroup{s: toks[k].s}
		for k < len(toks) && toks[k].kind == 'D' {
			g.digits += string(toks[k].ch)
			g.e = toks[k].e
			k++
		}
		if k < len(toks) { // a separator follows
			g.sep = toks[k].ch
			k++
		}
		groups = append(groups, g)
	}
	type c struct {
		class  Class
		j, dig int
		conf   uint8
	}
	bestAt := func(gi int) (*c, int) {
		var best *c
		far := -1
		consider := func(x c) {
			if x.conf < minConf {
				return
			}
			if x.j > far {
				far = x.j
			}
			if best == nil || x.conf > best.conf || (x.conf == best.conf && x.dig > best.dig) ||
				(x.conf == best.conf && x.dig == best.dig && classOrder(x.class) < classOrder(best.class)) {
				cp := x
				best = &cp
			}
		}
		ctxStart := groups[gi].s - ctxWindow
		if ctxStart < 0 {
			ctxStart = 0
		}
		ctx := text[ctxStart:groups[gi].s]
		join := func(a, b int) string {
			s := ""
			for k := a; k <= b; k++ {
				s += groups[k].digits
			}
			return s
		}
		// PAN: longest valid window of whole groups with 13-19 digits
		var pan *c
		for j := gi; j < len(groups); j++ {
			d := join(gi, j)
			if len(d) > 19 {
				break
			}
			if len(d) >= 13 && validate.PAN(d) {
				pan = &c{PCIPAN, j, len(d), confPAN}
			}
		}
		if pan != nil {
			if hasKeyword(ctx, kwPAN) {
				pan.conf = confPANKw
			}
			consider(*pan)
		}
		one := func(n int) bool { return len(groups[gi].digits) == n }
		if one(12) && validate.Aadhaar(groups[gi].digits) {
			x := c{GOVINAadhaar, gi, 12, confAadhaarOne}
			if hasKeyword(ctx, kwAadhaar) {
				x.conf = confAadhaarKw
			}
			consider(x)
		} else if gi+2 < len(groups) && len(groups[gi].digits) == 4 && len(groups[gi+1].digits) == 4 && len(groups[gi+2].digits) == 4 && validate.Aadhaar(join(gi, gi+2)) {
			x := c{GOVINAadhaar, gi + 2, 12, confAadhaarGrp}
			if hasKeyword(ctx, kwAadhaar) {
				x.conf = confAadhaarKw
			}
			consider(x)
		}
		if one(9) && validate.SSN(groups[gi].digits) {
			x := c{GOVUSSSN, gi, 9, confSSNOne}
			if hasKeyword(ctx, kwSSN) {
				x.conf = confSSNKw
			}
			consider(x)
		} else if gi+2 < len(groups) && len(groups[gi].digits) == 3 && len(groups[gi+1].digits) == 2 && len(groups[gi+2].digits) == 4 &&
			groups[gi].sep == groups[gi+1].sep && (groups[gi].sep == '-' || groups[gi].sep == ' ') && validate.SSN(join(gi, gi+2)) {
			x := c{GOVUSSSN, gi + 2, 9, confSSNGrp}
			if hasKeyword(ctx, kwSSN) {
				x.conf = confSSNKw
			}
			consider(x)
		}
		if one(9) && validate.ABA(groups[gi].digits) {
			x := c{FINUSRouting, gi, 9, confABA}
			if hasKeyword(ctx, kwABA) {
				x.conf = confABAKw
			}
			consider(x)
		}
		if (one(3) || one(4)) && hasKeyword(ctx, kwCVV) {
			consider(c{PCICVV, gi, len(groups[gi].digits), confCVVKw})
		}
		if gi+1 < len(groups) && (one(1) || one(2)) && (len(groups[gi+1].digits) == 2 || len(groups[gi+1].digits) == 4) &&
			(groups[gi].sep == '/' || groups[gi].sep == '-') {
			m := 0
			for _, ch := range groups[gi].digits {
				m = m*10 + int(ch-'0')
			}
			if m >= 1 && m <= 12 && hasKeyword(ctx, kwExpiry) {
				consider(c{PCIExpiry, gi + 1, len(groups[gi].digits) + len(groups[gi+1].digits), confExpiryKw})
			}
		}
		return best, far
	}
	var dets []Detection
	for gi := 0; gi < len(groups); {
		best, bfar := bestAt(gi)
		if best != nil {
			// Overlap closure (doc.go): every proposal from every group inside the window, not
			// only the winners, can extend it; the union is one span.
			jEnd, chosen := max(best.j, bfar), *best
			for s := gi + 1; s <= jEnd; s++ {
				if b2, f2 := bestAt(s); b2 != nil {
					if f2 > jEnd || b2.j > jEnd {
						if b2.conf > chosen.conf || (b2.conf == chosen.conf && b2.dig > chosen.dig) ||
							(b2.conf == chosen.conf && b2.dig == chosen.dig && classOrder(b2.class) < classOrder(chosen.class)) {
							chosen.class, chosen.conf = b2.class, b2.conf
						}
					}
					jEnd = max(jEnd, b2.j, f2)
				}
			}
			dets = append(dets, Detection{Class: chosen.class, Start: groups[gi].s, End: groups[jEnd].e, Conf: chosen.conf})
			gi = jEnd + 1
		} else {
			gi++
		}
	}
	return dets, i + runLen
}

func isRefSkip(r rune) bool {
	for _, z := range []rune{0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD} {
		if r == z {
			return true
		}
	}
	return false
}

// lastDigitBefore is the index of the last digit token before position next.
func lastDigitBefore(v []rtok, next int) int {
	for k := next - 1; k >= 0; k-- {
		if v[k].kind == 'D' {
			return k
		}
	}
	return 0
}
