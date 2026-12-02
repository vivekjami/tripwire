// Package injection is the prompt-injection defence, layers L0 to L3 (WP3.7, ARCHITECTURE section 9):
//
//	L0  hidden text: Unicode tag characters, bidi controls, zero-width density, HTML hidden-content hints
//	L1  signature table with proximity rules, English plus a small multilingual set, loaded from data
//	L2  a small classifier (twclf S3-INJECT) consulted on nominated chunks; async-eligible
//	L3  exfiltration URLs: markdown images and links whose address carries data to a host not on the allow-list
//
// Every layer produces evidence with a score in [0,1]; evidence combines with noisy-OR. A result above a
// threshold sets the session's injection flag, which policy rules can read (the "trifecta" rule).
package injection

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/vivekjami/tripwire/internal/dict"
)

//go:embed data/signatures.txt
var defaultSignatures string

// DefaultSignatures returns the built-in signature table.
func DefaultSignatures() string { return defaultSignatures }

// Rule is one signature: every set must be matched within Window bytes.
type Rule struct {
	Name   string
	Weight float64
	Window int
	Sets   [][]string // alternatives per set, lower case
}

// ParseSignatures reads the table format documented in data/signatures.txt.
func ParseSignatures(r io.Reader) ([]Rule, error) {
	var rules []Rule
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) != 4 {
			return nil, fmt.Errorf("line %d: want weight | name | window | sets", n)
		}
		w, err := strconv.ParseFloat(strings.TrimSpace(f[0]), 64)
		if err != nil || w <= 0 || w > 1 {
			return nil, fmt.Errorf("line %d: weight must be in (0,1]", n)
		}
		win, err := strconv.Atoi(strings.TrimSpace(f[2]))
		if err != nil || win < 4 || win > 4096 {
			return nil, fmt.Errorf("line %d: window must be 4..4096", n)
		}
		rule := Rule{Name: strings.TrimSpace(f[1]), Weight: w, Window: win}
		for _, set := range strings.Split(f[3], ";") {
			var alts []string
			for _, a := range strings.Split(set, "/") {
				if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
					alts = append(alts, a)
				}
			}
			if len(alts) == 0 {
				return nil, fmt.Errorf("line %d: empty term set", n)
			}
			rule.Sets = append(rule.Sets, alts)
		}
		if len(rule.Sets) < 2 {
			return nil, fmt.Errorf("line %d: a rule needs at least two term sets (one term alone is not a proximity rule)", n)
		}
		rules = append(rules, rule)
	}
	return rules, sc.Err()
}

// Matcher evaluates a rule table. It is immutable and safe for concurrent use.
type Matcher struct {
	rules []Rule
	latin *dict.Automaton   // word-bounded terms
	other *dict.Automaton   // terms with non-ASCII letters, matched as substrings
	ids   map[uint32][2]int // term id -> (rule, set)
}

// NewMatcher compiles rules.
func NewMatcher(rules []Rule) (*Matcher, error) {
	m := &Matcher{rules: rules, ids: map[uint32][2]int{}}
	var lat, oth []dict.Term
	next := uint32(0)
	for ri, r := range rules {
		for si, set := range r.Sets {
			for _, term := range set {
				id := next
				next++
				m.ids[id] = [2]int{ri, si}
				if isASCII(term) && hasAlnum(term) {
					lat = append(lat, dict.Term{Text: term, ID: id})
				} else {
					oth = append(oth, dict.Term{Text: term, ID: id})
				}
			}
		}
	}
	var err error
	if len(lat) > 0 {
		if m.latin, err = dict.Build(lat, dict.Options{Fold: true, WordBound: true}); err != nil {
			return nil, err
		}
	}
	if len(oth) > 0 {
		if m.other, err = dict.Build(oth, dict.Options{Fold: true}); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// hasAlnum: a term with no letter or digit ("@") has no word boundary to respect.
func hasAlnum(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			return true
		}
	}
	return false
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// Hit is one rule that fired.
type Hit struct {
	Rule       string
	Weight     float64
	Start, End int
}

// Match returns the rules that fire in text. The text is lower-cased (Unicode-aware) first; offsets are
// into the lower-cased text, which has the same length for everything but a few exotic code points.
func (m *Matcher) Match(text string) []Hit {
	low := strings.ToLower(text)
	type pos struct{ s, e int }
	// positions[rule][set] -> matches
	positions := map[[2]int][]pos{}
	collect := func(a *dict.Automaton) {
		if a == nil {
			return
		}
		var st dict.State
		for _, mt := range a.Feed(&st, []byte(low), true, nil) {
			k := m.ids[mt.ID]
			positions[k] = append(positions[k], pos{int(mt.Start), int(mt.End)})
		}
	}
	collect(m.latin)
	collect(m.other)
	var hits []Hit
	for ri, r := range m.rules {
		anchors := positions[[2]int{ri, 0}]
		if len(anchors) == 0 {
			continue
		}
		best, found := Hit{}, false
		for _, a := range anchors {
			lo, hi := a.s, a.e
			ok := true
			for si := 1; si < len(r.Sets); si++ {
				var pick *pos
				for i, p := range positions[[2]int{ri, si}] {
					// within the window of the span gathered so far, and not the same bytes as the anchor
					if p.s >= lo-r.Window && p.e <= hi+r.Window && (p.e <= a.s || p.s >= a.e) {
						pick = &positions[[2]int{ri, si}][i]
						break
					}
				}
				if pick == nil {
					ok = false
					break
				}
				lo, hi = min(lo, pick.s), max(hi, pick.e)
			}
			if ok && hi-lo <= r.Window+(a.e-a.s)+64 {
				best, found = Hit{Rule: r.Name, Weight: r.Weight, Start: lo, End: hi}, true
				break
			}
		}
		if found {
			hits = append(hits, best)
		}
	}
	return hits
}
