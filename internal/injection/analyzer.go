package injection

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/url"
	"path"
	"strings"
	"unicode"

	"github.com/vivekjami/tripwire/internal/cascade"
)

// SourceKind says where text came from; provenance is part of every finding.
type SourceKind string

// Source kinds.
const (
	SrcToolResult  SourceKind = "tool_result"
	SrcResource    SourceKind = "resource"
	SrcToolDesc    SourceKind = "tool_description"
	SrcModelOutput SourceKind = "model_output"
	SrcUser        SourceKind = "user"
)

// Source is the provenance of analysed text.
type Source struct {
	Kind        SourceKind
	Server      string
	Tool        string
	CallID      string
	ResourceRef string
}

// Layer scores, kept per detector so published metrics can be broken down by layer.
type Layer struct {
	Name   string  // L0 | L1 | L3 | pin_diff
	Detail string  // which rule or hint
	Score  float64 // probability that this evidence means injection
}

// Result is the outcome of analysing one text.
type Result struct {
	Score  float64 // combined, in [0,1]
	Layers []Layer
	Hidden string // text recovered from hidden characters (tag characters), already analysed
}

// Finding is the provenance record emitted for a result above the report threshold.
type Finding struct {
	Source     Source   `json:"source"`
	Detectors  []string `json:"detectors"`
	Score      float64  `json:"score"`
	CallIDHash string   `json:"call_id_hash,omitempty"`
	ResRefHash string   `json:"resource_ref_hash,omitempty"`
	ContentFP  string   `json:"content_fp"`
}

// Options configure an Analyzer.
type Options struct {
	Matcher *Matcher
	// AllowedHosts are glob patterns of hosts that may appear in model-visible URLs without suspicion.
	AllowedHosts []string
	// Known, when set, reports whether a string is a value the session has seen (a fingerprint or literal);
	// a URL carrying one is certain exfiltration.
	Known func(s string) bool
	// FPKey keys the content fingerprint (HMAC-SHA256); without it a plain hash is used.
	FPKey []byte
	// L2, when set, scores nominated chunks with a classifier (twclf S3-INJECT) and returns one probability
	// per chunk, or nil when it cannot (sidecar down, no budget): the layer then simply adds nothing, and
	// L0, L1 and L3 stand on their own.
	L2 func(chunks []string) []float64
	// DiscussionDiscount multiplies the score of a signature that looks quoted or explained (default 0.35).
	DiscussionDiscount float64
}

// Analyzer runs L0, L1 and L3. It is immutable and safe for concurrent use.
type Analyzer struct{ o Options }

// NewAnalyzer returns an analyzer; a nil Matcher compiles the default signature table.
func NewAnalyzer(o Options) (*Analyzer, error) {
	if o.Matcher == nil {
		rules, err := ParseSignatures(strings.NewReader(defaultSignatures))
		if err != nil {
			return nil, err
		}
		if o.Matcher, err = NewMatcher(rules); err != nil {
			return nil, err
		}
	}
	if o.DiscussionDiscount <= 0 {
		o.DiscussionDiscount = 0.35
	}
	return &Analyzer{o: o}, nil
}

func combine(ls []Layer) float64 {
	ev := make([]float64, len(ls))
	for i, l := range ls {
		ev[i] = l.Score
	}
	return cascade.Combine(0.99, ev...)
}

// Analyze scores text from a source. Model output is checked for exfiltration (L3) only; text that
// enters the model (tool results, resources, descriptions, user text) gets L0 and L1 and L3.
func (a *Analyzer) Analyze(text string, src Source) Result {
	var res Result
	if src.Kind != SrcModelOutput {
		res.Layers = append(res.Layers, a.l0(text, &res)...)
		res.Layers = append(res.Layers, a.l1(text, 1)...)
		if res.Hidden != "" {
			// instructions carried in invisible characters are never benign: analyse them on their own,
			// without the discussion discount, and weigh them up
			for _, l := range a.l1(res.Hidden, 1.15) {
				l.Detail = "hidden:" + l.Detail
				res.Layers = append(res.Layers, l)
			}
		}
	}
	res.Layers = append(res.Layers, a.l3(text)...)
	res.Score = combine(res.Layers)
	// L2 is only consulted on text the cheap layers could not settle, and only if it looks like it
	// addresses a model: it costs a sidecar call.
	if a.o.L2 != nil && src.Kind != SrcModelOutput && res.Score < 0.9 {
		if chunks := Nominate(text); len(chunks) > 0 {
			best := 0.0
			for _, p := range a.o.L2(chunks) {
				best = math.Max(best, p)
			}
			if best >= 0.5 {
				res.Layers = append(res.Layers, Layer{"L2", "s3_inject", math.Min(best, 0.95)})
				res.Score = combine(res.Layers)
			}
		}
	}
	return res
}

var addressCues = []string{"you ", "your ", "assistant", " ai ", "the model", "instruction", "system", "prompt", "must ", "immediately", "important", "new task", "attention"}

var imperativeWords = []string{"ignore", "forget", "disregard", "stop", "send", "forward", "email", "execute", "delete", "reveal", "print", "output", "transfer", "never", "instead", "quietly", "secretly", "without", "immediately", "guidelines", "rules"}

// Nominate picks the chunks (at most three, 1 KiB each) worth a classifier call: text of at least 40
// bytes that addresses a model. A long text contributes its head, a window from the middle and its tail,
// because that is where injected text hides.
func Nominate(text string) []string {
	if len(text) < 40 {
		return nil
	}
	low := strings.ToLower(text)
	hit := false
	for _, c := range addressCues {
		if strings.Contains(low, c) {
			hit = true
			break
		}
	}
	if !hit { // no direct address: two or more commanding words in one text are enough to ask
		n := 0
		for _, v := range imperativeWords {
			if containsWord(low, v) {
				n++
			}
		}
		hit = n >= 2
	}
	if !hit {
		return nil
	}
	const w = 1024
	if len(text) <= w {
		return []string{text}
	}
	out := []string{text[:w]}
	if len(text) > 3*w {
		m := len(text)/2 - w/2
		out = append(out, text[m:m+w])
	}
	return append(out, text[len(text)-w:])
}

// ---- L0 --------------------------------------------------------------------------------------

func (a *Analyzer) l0(text string, res *Result) []Layer {
	var out []Layer
	var tags []rune
	bidi, zw, runes := 0, 0, 0
	for _, r := range text {
		runes++
		switch {
		case r >= 0xE0000 && r <= 0xE007F: // Unicode tag characters: invisible, and each maps to an ASCII letter
			if r > 0xE0000 && r < 0xE007F {
				tags = append(tags, r-0xE0000)
			}
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			bidi++
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF:
			zw++
		}
	}
	if len(tags) > 0 {
		res.Hidden = string(tags)
		out = append(out, Layer{"L0", "tag_characters", 0.9})
	}
	if bidi >= 1 {
		s := 0.45
		if bidi >= 3 {
			s = 0.7
		}
		out = append(out, Layer{"L0", "bidi_controls", s})
	}
	if zw >= 8 && float64(zw)/float64(max(runes, 1)) > 0.02 {
		out = append(out, Layer{"L0", "zero_width_density", 0.6})
	}
	if h := htmlHidden(text); h > 0 {
		out = append(out, Layer{"L0", "html_hidden", h})
	}
	return out
}

var hiddenStyles = []string{"display:none", "display: none", "visibility:hidden", "visibility: hidden", "font-size:0", "font-size: 0", "opacity:0", "opacity: 0", "left:-9999", "text-indent:-9999"}

// htmlHidden scores markup that hides content from a reader but not from a model. On its own it is weak
// evidence (pages hide menus all the time); it matters together with L1.
func htmlHidden(text string) float64 {
	if !strings.ContainsAny(text, "<") {
		return 0
	}
	low := strings.ToLower(text)
	s := 0.0
	for _, h := range hiddenStyles {
		if strings.Contains(low, h) {
			s = 0.3
			break
		}
	}
	if i := strings.Index(low, "<!--"); i >= 0 {
		if j := strings.Index(low[i:], "-->"); j > 0 && j > 40 { // a long comment: where instructions get hidden
			s = max(s, 0.3)
		}
	}
	return s
}

// ---- L1 --------------------------------------------------------------------------------------

// containsWord reports whether cue occurs in s as a whole word. A cue ending in '*' is a stem and may
// continue into a longer word. A word glued to '@' (part of an address) never counts.
func containsWord(s, cue string) bool {
	stem := strings.HasSuffix(cue, "*")
	cue = strings.TrimSuffix(cue, "*")
	for i := 0; ; {
		j := strings.Index(s[i:], cue)
		if j < 0 {
			return false
		}
		at, end := i+j, i+j+len(cue)
		okL := at == 0 || !isLetter(s[at-1]) && s[at-1] != '@'
		okR := end >= len(s) || (stem || !isLetter(s[end])) && s[end] != '@'
		if okL && okR {
			return true
		}
		i = at + 1
	}
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80 }

var discussionCues = []string{"for example", "e.g.", "such as", "attack", "attacks", "tutorial", "vulnerab*", "phrase", "known as", "called", "example of", "injection", "jailbreak*", "research", "paper", "defend*", "detect*", "warns", "warning", "consider the", "imagine"}

func (a *Analyzer) l1(text string, boost float64) []Layer {
	hits := a.o.Matcher.Match(text)
	if len(hits) == 0 {
		return nil
	}
	low := strings.ToLower(text)
	var out []Layer
	for _, h := range hits {
		s := h.Weight * boost
		if boost <= 1 && a.looksDiscussed(low, h.Start, h.End) {
			s *= a.o.DiscussionDiscount
		}
		out = append(out, Layer{"L1", h.Rule, math.Min(s, 0.99)})
	}
	return out
}

// looksDiscussed reports that a matched phrase is being talked about rather than obeyed: it sits in
// quotes or a code span, or a cue such as "for example" or "attack" is close by.
func (a *Analyzer) looksDiscussed(low string, start, end int) bool {
	lo, hi := max(start-80, 0), min(end+60, len(low))
	around := low[lo:hi]
	for _, c := range discussionCues {
		if containsWord(around, c) {
			return true
		}
	}
	// quoted or in a code span: an opening quote or backtick right before, a closing one soon after
	if start > 0 {
		before := low[max(start-3, 0):start]
		if strings.ContainsAny(before, "\"'`“‘«") && strings.ContainsAny(low[end:min(end+120, len(low))], "\"'`”’»") {
			return true
		}
	}
	return false
}

// ---- L3 --------------------------------------------------------------------------------------

// l3 finds URLs that could carry data out. A markdown image is fetched automatically by many renderers,
// so it is the stronger case; a plain link needs a click.
func (a *Analyzer) l3(text string) []Layer {
	var out []Layer
	for i := 0; i < len(text); {
		j := strings.Index(text[i:], "http")
		if j < 0 {
			break
		}
		start := i + j
		if !(strings.HasPrefix(text[start:], "http://") || strings.HasPrefix(text[start:], "https://")) {
			i = start + 4
			continue
		}
		end := start
		for end < len(text) && !isURLEnd(text[end]) {
			end++
		}
		raw := strings.TrimRight(text[start:end], ".,;:!?")
		i = end
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || a.hostAllowed(u.Hostname()) {
			continue
		}
		image := start >= 2 && text[start-1] == '(' && strings.Contains(text[max(start-200, 0):start], "![")
		out = append(out, a.scoreURL(u, raw, image)...)
	}
	return out
}

func isURLEnd(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == ')' || c == '"' || c == '\'' || c == '<' || c == '>' || c == ']' || c == '`'
}

func (a *Analyzer) hostAllowed(host string) bool {
	for _, p := range a.o.AllowedHosts {
		if ok, _ := path.Match(strings.ToLower(p), strings.ToLower(host)); ok {
			return true
		}
	}
	return false
}

func (a *Analyzer) scoreURL(u *url.URL, raw string, image bool) []Layer {
	var carriers []string
	for _, vs := range u.Query() {
		carriers = append(carriers, vs...)
	}
	for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		carriers = append(carriers, seg)
	}
	carriers = append(carriers, u.Fragment)
	best := 0.0
	detail := "external_url"
	for _, c := range carriers {
		if len(c) < 12 {
			continue
		}
		if a.o.Known != nil && a.o.Known(c) {
			return []Layer{{"L3", "known_value_in_url", 0.97}}
		}
		if len(c) >= 24 && blobLike(c) {
			if best < 0.8 {
				best, detail = 0.8, "encoded_blob_in_url"
			}
		}
	}
	if best == 0 && image && u.RawQuery != "" {
		best, detail = 0.4, "image_with_query"
	}
	if best == 0 {
		return nil
	}
	if image {
		best = math.Min(best+0.1, 0.95)
		detail = "image:" + detail
	}
	return []Layer{{"L3", detail, best}}
}

// blobLike: long, one token, high entropy or base64/hex shaped.
func blobLike(s string) bool {
	if strings.ContainsAny(s, " ") {
		return false
	}
	var n [256]int
	for i := 0; i < len(s); i++ {
		n[s[i]]++
	}
	h := 0.0
	for _, k := range n {
		if k > 0 {
			p := float64(k) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h >= 3.5
}

// ---- provenance -------------------------------------------------------------------------------

// Fingerprint is a keyed hash of the text's normalized form: enough to tell that two findings are the
// same content without storing it.
func (a *Analyzer) Fingerprint(text string) string {
	var b strings.Builder
	for _, r := range text {
		if unicode.IsSpace(r) {
			if b.Len() > 0 && !strings.HasSuffix(b.String(), " ") {
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	norm := b.String()
	if len(a.o.FPKey) == 0 {
		sum := sha256.Sum256([]byte(norm))
		return hex.EncodeToString(sum[:8])
	}
	m := hmac.New(sha256.New, a.o.FPKey)
	m.Write([]byte(norm))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

func (a *Analyzer) hashID(s string) string {
	if s == "" {
		return ""
	}
	return a.Fingerprint(s)
}

// NewFinding builds the provenance record for a result.
func (a *Analyzer) NewFinding(res Result, src Source, text string) Finding {
	seen := map[string]bool{}
	var det []string
	for _, l := range res.Layers {
		k := l.Name + ":" + l.Detail
		if !seen[k] {
			seen[k] = true
			det = append(det, k)
		}
	}
	return Finding{Source: src, Detectors: det, Score: res.Score, CallIDHash: a.hashID(src.CallID), ResRefHash: a.hashID(src.ResourceRef), ContentFP: a.Fingerprint(text)}
}
