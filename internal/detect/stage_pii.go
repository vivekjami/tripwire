package detect

import "strings"

// PIIScan finds names and postal addresses from context cues (WP3.1 "gazetteer + context heuristics"):
//
//   - a title or honorific followed by one to three capitalised words: "Dr. Elena Marsh"
//   - a number, one to four capitalised words and a street suffix, optionally followed by city and
//     postcode: "221 Baker Street, London NW1 6XE"
//   - with a gazetteer (names the operator supplies) a capitalised known name, at lower confidence
//     unless a cue stands next to it.
//
// No name list ships with Tripwire: gazetteer sources need a licence check (eval/LICENSES.md), so the
// loader exists and the data is the operator's. Without one only the cue rules run. These are T3
// detectors: weak evidence by nature, reported with graded confidence and meant to be tuned by
// thresholds or settled by the classifier (S3-NER) when it is present.
type PIIScan struct {
	Gazetteer map[string]bool // lower-case given names and surnames; optional
	Names     bool            // detect names
	Addresses bool            // detect addresses
}

var _ StageScanner = (*PIIScan)(nil)

var titles = map[string]bool{"mr": true, "mrs": true, "ms": true, "miss": true, "dr": true, "prof": true, "sir": true, "madam": true, "mx": true}

var streetSuffix = map[string]bool{"street": true, "st": true, "avenue": true, "ave": true, "road": true, "rd": true, "lane": true, "ln": true,
	"boulevard": true, "blvd": true, "drive": true, "dr": true, "court": true, "ct": true, "way": true, "place": true, "pl": true, "terrace": true, "square": true, "close": true}

type word struct {
	s, e int
	cap  bool // first letter upper case, rest lower case (or a lone initial)
	low  string
}

// words splits b into words (letters and a few joiners), tracking capitalisation.
func words(b []byte) []word {
	var out []word
	for i := 0; i < len(b); {
		if !isAlpha(b[i]) && !isDig(b[i]) {
			i++
			continue
		}
		j := i
		for j < len(b) && (isAlpha(b[j]) || isDig(b[j]) || b[j] == '\'' && j+1 < len(b) && isAlpha(b[j+1]) || b[j] == '-' && j+1 < len(b) && isAlpha(b[j+1])) {
			j++
		}
		w := word{s: i, e: j, low: strings.ToLower(string(b[i:j]))}
		w.cap = isAlpha(b[i]) && b[i] >= 'A' && b[i] <= 'Z' && (j-i == 1 || strings.ToLower(string(b[i+1:j])) == string(b[i+1:j]))
		out = append(out, w)
		i = j
	}
	return out
}

// Scan implements StageScanner. The trailing run that could still grow into a name or an address is held.
func (p *PIIScan) Scan(prefix, w []byte, final bool) ([]Span, int) {
	b := append(append([]byte(nil), prefix...), w...)
	off := len(prefix)
	ws := words(b)
	safe := len(b)
	var spans []Span
	hold := func(at int) {
		if !final && at < safe {
			safe = at
		}
	}
	for i := 0; i < len(ws); i++ {
		cur := ws[i]
		if p.Names && titles[cur.low] && cur.cap && cur.s >= off {
			// "Dr. Elena Marsh": allow one '.' after the title
			j, e := i+1, cur.e
			if e < len(b) && b[e] == '.' {
				e++
			}
			k := j
			for k < len(ws) && k-j < 3 && ws[k].cap && ws[k].s >= e && ws[k].s-e <= 2 && !titles[ws[k].low] {
				e = ws[k].e
				k++
			}
			if k > j {
				spans = append(spans, Span{Class: PIIName, Start: ws[j].s, End: ws[k-1].e, Conf: 75})
				if k == len(ws) && ws[k-1].e == len(b) {
					hold(cur.s) // the name may continue
				}
				i = k - 1
				continue
			}
			if j >= len(ws) { // a title at the very end: a name may follow
				hold(cur.s)
			}
		}
		if p.Addresses && i < len(ws) && ws[i].s >= off && isNumberWord(b, ws[i]) {
			if sp, open, ok := p.address(b, ws, i); ok {
				spans = append(spans, sp)
				if open {
					hold(ws[i].s)
				}
				for i+1 < len(ws) && ws[i+1].e <= sp.End {
					i++
				}
				continue
			} else if open {
				hold(ws[i].s)
			}
		}
		if p.Names && len(p.Gazetteer) > 0 && cur.cap && cur.s >= off && p.Gazetteer[cur.low] {
			// two known capitalised names in a row read as a person
			if i+1 < len(ws) && ws[i+1].cap && p.Gazetteer[ws[i+1].low] && ws[i+1].s-cur.e <= 2 {
				spans = append(spans, Span{Class: PIIName, Start: cur.s, End: ws[i+1].e, Conf: 65})
				i++
			} else if i == len(ws)-1 && cur.e == len(b) {
				hold(cur.s)
			}
		}
	}
	out, sf := finishSpans(spans, off, safe, final)
	return out, sf
}

func isNumberWord(b []byte, w word) bool {
	for i := w.s; i < w.e; i++ {
		if !isDig(b[i]) {
			return false
		}
	}
	return w.e-w.s >= 1 && w.e-w.s <= 5
}

// address matches "<number> <Capitalised words...> <street suffix>[, City[, ST] [postcode]]" starting at
// word i. open reports that the text ends inside a candidate that could still become an address.
func (p *PIIScan) address(b []byte, ws []word, i int) (Span, bool, bool) {
	j := i + 1
	n := 0
	for j < len(ws) && n < 4 && ws[j].cap && !streetSuffix[ws[j].low] {
		j++
		n++
	}
	if n == 0 { // a number straight before a street suffix has no street name between: "12 Dr characters"
		return Span{}, j >= len(ws), false
	}
	if j >= len(ws) {
		return Span{}, true, false // number and names so far; the suffix may still come
	}
	if !streetSuffix[ws[j].low] || !ws[j].cap {
		return Span{}, false, false
	}
	end := ws[j].e
	// optional ", City[, ST] postcode"
	k := j + 1
	for k < len(ws) && k-j <= 4 && (b[ws[k].s-1] == ',' || b[ws[k].s-1] == ' ') && (ws[k].cap || isNumberWord(b, ws[k]) || isPostcode(b, ws[k])) {
		end = ws[k].e
		k++
	}
	open := k >= len(ws) && end == len(b)
	return Span{Class: PIIAddress, Start: ws[i].s, End: end, Conf: 78}, open, true
}

func isPostcode(b []byte, w word) bool {
	l := w.e - w.s
	if l < 5 || l > 8 {
		return false
	}
	d, a := 0, 0
	for i := w.s; i < w.e; i++ {
		if isDig(b[i]) {
			d++
		} else if b[i] >= 'A' && b[i] <= 'Z' {
			a++
		}
	}
	return d >= 2 && d+a == l
}
