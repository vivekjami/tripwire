package detect

import "math"

// T3Options select the best-effort detectors and their strictness.
type T3Options struct {
	// StrictTailHold also holds a trailing e-mail-shaped token (up to 64 bytes) so that an address
	// (or its domain) arrives in a later fragment is still redacted whole. Without it that part of the
	// address has already left (a recorded stream leak) and only the rest is redacted.
	StrictTailHold bool
	// Off switches detectors off individually.
	NoEmail, NoPhone, NoURLCred, NoGeneric, NoINPAN bool
}

// T3 is the best-effort scanner (WP3.2): e-mail, phone, URL credentials, keyword-context
// secrets with an entropy test, AWS secret keys and the Indian PAN. It holds back only while a
// candidate is open (see each detector). Not safe for concurrent use: it keeps scratch buffers.
type T3 struct {
	Opt T3Options
	buf []byte
}

var _ StageScanner = (*T3)(nil)

const (
	maxLocal    = 64
	maxDomain   = 255
	maxCredAuth = 256
	maxSecret   = 1024
	maxPhone    = 24
	maxGap      = 8 // longest run of blanks or quotes between a keyword, its operator and its value
)

// Scan implements StageScanner.
func (t *T3) Scan(prefix, w []byte, final bool) ([]Span, int) {
	t.buf = append(append(t.buf[:0], prefix...), w...)
	b, off := t.buf, len(prefix)
	safe := len(b)
	var spans []Span
	hold := func(at int) {
		if !final && at < safe {
			safe = at
		}
	}
	if !t.Opt.NoURLCred {
		t.urlCred(b, off, final, &spans, hold)
	}
	if !t.Opt.NoGeneric {
		t.keywordSecrets(b, off, final, &spans, hold)
	}
	if !t.Opt.NoINPAN {
		t.inPAN(b, off, final, &spans, hold)
	}
	if !t.Opt.NoEmail {
		t.email(b, off, final, &spans, hold)
	}
	if !t.Opt.NoPhone {
		t.phone(b, off, final, &spans, hold)
	}
	return finishSpans(spans, off, safe, final)
}

// finishSpans orders spans, drops overlaps (earlier start wins, then longer), lowers the safe
// point below any span that straddles it, and converts to window offsets.
func finishSpans(spans []Span, off, safe int, final bool) ([]Span, int) {
	for i := 1; i < len(spans); i++ {
		for j := i; j > 0 && (spans[j].Start < spans[j-1].Start ||
			spans[j].Start == spans[j-1].Start && spans[j].End > spans[j-1].End); j-- {
			spans[j], spans[j-1] = spans[j-1], spans[j]
		}
	}
	kept := spans[:0]
	last := -1 << 30
	for _, s := range spans {
		if s.Start < last {
			continue
		}
		kept = append(kept, s)
		last = s.End
	}
	spans = kept
	for changed := !final; changed; {
		changed = false
		for _, s := range spans {
			if st := s.Start; st < safe && s.End > safe && st >= off {
				safe, changed = st, true
			}
		}
	}
	out := spans[:0]
	for _, s := range spans {
		if s.End > safe {
			continue
		}
		s.Start -= off // negative: the part of the value already emitted
		s.End -= off
		out = append(out, s)
	}
	return out, safe - off
}

func isAlpha(b byte) bool { return b|0x20 >= 'a' && b|0x20 <= 'z' }
func isDig(b byte) bool   { return b >= '0' && b <= '9' }
func isAlnum(b byte) bool { return isAlpha(b) || isDig(b) }

func lowerAt(b []byte, i int) byte {
	c := b[i]
	if c >= 'A' && c <= 'Z' {
		c += 32
	}
	return c
}

// hasSuffixFold reports whether b[:end] ends with the lower-case word w.
func hasSuffixFold(b []byte, end int, w string) bool {
	if end < len(w) {
		return false
	}
	for i := 0; i < len(w); i++ {
		if lowerAt(b, end-len(w)+i) != w[i] {
			return false
		}
	}
	return true
}

// ---- URL credentials: scheme://user:pass@host ----------------------------------------------

func (t *T3) urlCred(b []byte, off int, final bool, spans *[]Span, hold func(int)) {
	// A trailing ':' or ':/' may be the start of "://": keep it so the anchor can complete.
	if n := len(b); n > off {
		if b[n-1] == ':' {
			hold(n - 1)
		} else if n >= 2 && b[n-1] == '/' && b[n-2] == ':' {
			hold(n - 2)
		}
	}
	for i := max(off-2, 0); i+2 < len(b); i++ {
		if b[i] != ':' || b[i+1] != '/' || b[i+2] != '/' {
			continue
		}
		start := i + 3
		if start < off {
			continue
		}
		t.authority(b, off, start, final, spans, hold)
	}
	// "://" ended exactly at the window boundary (it is in the prefix): the authority starts at off.
	if off >= 3 && len(b) > off && string(b[off-3:off]) == "://" {
		t.authority(b, off, off, final, spans, hold)
	}
}

func (t *T3) authority(b []byte, off, start int, final bool, spans *[]Span, hold func(int)) {
	sep := -1 // first ':' inside the userinfo
	for j := start; j < len(b) && j-start <= maxCredAuth; j++ {
		c := b[j]
		switch {
		case c == '@':
			if sep > start && j > sep+1 {
				*spans = append(*spans, Span{Class: SecretURLCred, Start: start, End: j, Conf: 95})
			}
			return
		case c == ':':
			if sep < 0 {
				sep = j
			}
		case c == '/' || c == '?' || c == '#' || c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '"' || c == '\'' || c == '<' || c == '>':
			return
		}
		if j == len(b)-1 && !final && j-start < maxCredAuth {
			hold(start)
		}
	}
}

// ---- keyword-context secrets ---------------------------------------------------------------

var strongKeys = []string{"password", "passwd", "passphrase", "pwd", "secret"}
var weakKeys = []string{"token", "apikey", "api_key", "api-key", "credentials", "credential", "auth", "bearer", "private_key", "access_key"}

var placeholders = map[string]bool{
	"string": true, "required": true, "null": true, "none": true, "true": true, "false": true, "undefined": true,
	"example": true, "changeme": true, "password": true, "secret": true, "token": true, "optional": true, "hidden": true,
	"redacted": true, "yourpassword": true, "your_password": true, "xxxxxxxx": true, "********": true, "nil": true,
}

func (t *T3) keywordSecrets(b []byte, off int, final bool, spans *[]Span, hold func(int)) {
	for k := 0; k < len(b); k++ {
		if b[k] != ':' && b[k] != '=' {
			continue
		}
		v := k + 1
		if b[k] == ':' && v < len(b) && b[v] == '/' { // "://" is a URL, not an assignment
			continue
		}
		// at most maxGap blanks between the operator and the value (and, below, between the keyword and
		// the operator): the whole rule must fit the 64 bytes of context a window is given, or a text and
		// its fragments would be read differently
		for n := 0; v < len(b) && (b[v] == ' ' || b[v] == '\t') && n < maxGap; n++ {
			v++
		}
		if v < len(b) && (b[v] == ' ' || b[v] == '\t') {
			continue
		}
		if v < len(b) && (b[v] == '"' || b[v] == '\'') {
			v++
		}
		if v < off || v >= len(b) {
			continue // value already consumed earlier, or not started yet (the prefix will supply the keyword)
		}
		kw := keywordBefore(b, k)
		if kw == "" {
			continue
		}
		e := v
		for e < len(b) && e-v < maxSecret && !isValueEnd(b[e]) {
			e++
		}
		if e == len(b) && !final && e-v < maxSecret {
			hold(v)
			continue
		}
		for e > v && (b[e-1] == '.' || b[e-1] == ':') { // sentence punctuation is not part of the value
			e--
		}
		if cl, conf, ok := secretValue(kw, b[v:e]); ok {
			*spans = append(*spans, Span{Class: cl, Start: v, End: e, Conf: conf})
		}
	}
}

func isValueEnd(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '"', '\'', ',', ';', '&', ')', '}', ']', '<', '>', '\\', '`':
		return true
	}
	return false
}

// keywordBefore returns the strength class of the keyword that ends just before the operator at k:
// "strong", "weak", "aws" or "".
func keywordBefore(b []byte, k int) string {
	e := k
	for n := 0; e > 0 && (b[e-1] == ' ' || b[e-1] == '\t' || b[e-1] == '"' || b[e-1] == '\'') && n < maxGap; n++ {
		e--
	}
	for _, w := range []string{"aws_secret_access_key", "aws_secret_key", "secret_access_key", "aws_secret"} {
		if hasSuffixFold(b, e, w) {
			return "aws"
		}
	}
	for _, w := range strongKeys {
		if hasSuffixFold(b, e, w) {
			return "strong"
		}
	}
	for _, w := range weakKeys {
		if hasSuffixFold(b, e, w) {
			return "weak"
		}
	}
	return ""
}

// secretValue judges a value after a keyword. The confidence is graded: a plain value after a strong
// keyword is uncertain (65), a mixed one is likelier (80), a long high-entropy value after any
// keyword is near-certain (90). Stage 3 and the thresholds decide what the grades mean.
func secretValue(kw string, v []byte) (Class, uint8, bool) {
	if len(v) == 0 || isTemplateValue(v) {
		return 0, 0, false // redaction labels, masks, placeholders and template variables
	}
	low := make([]byte, len(v))
	for i := range v {
		low[i] = v[i]
		if low[i] >= 'A' && low[i] <= 'Z' {
			low[i] += 32
		}
	}
	if placeholders[string(low)] {
		return 0, 0, false
	}
	var up, lo, dg, sy int
	for _, c := range v {
		switch {
		case c >= 'A' && c <= 'Z':
			up++
		case c >= 'a' && c <= 'z':
			lo++
		case c >= '0' && c <= '9':
			dg++
		default:
			sy++
		}
	}
	classes := 0
	for _, n := range []int{up, lo, dg, sy} {
		if n > 0 {
			classes++
		}
	}
	ent := entropy(v)
	switch kw {
	case "aws":
		if len(v) == 40 && classes >= 3 && ent >= 4.0 {
			return SecretAWSSecret, 92, true
		}
		return 0, 0, false
	case "strong":
		if len(v) >= 6 && (dg+sy > 0 || up > 0 && lo > 0) {
			switch {
			case len(v) >= 12 && classes >= 3 && ent >= 3.5:
				return SecretGeneric, 90, true
			case classes >= 3:
				return SecretGeneric, 80, true
			}
			return SecretGeneric, 65, true
		}
	default:
		if len(v) >= 16 && (ent >= 3.5 || classes >= 3) {
			if ent >= 4.2 || classes >= 3 && ent >= 3.8 {
				return SecretGeneric, 90, true
			}
			return SecretGeneric, 70, true
		}
	}
	return 0, 0, false
}

// isTemplateValue recognises values that stand for a secret rather than being one: redaction labels,
// all-star masks, ${VAR} / $(cmd) / $VAR substitutions, {{ templates }}, <placeholders> and %VAR%.
func isTemplateValue(v []byte) bool {
	if isVaultToken(v) {
		return true
	}
	switch v[0] {
	case '[':
		return len(v) >= 9 && string(v[:9]) == "[REDACTED"
	case '*':
		for _, c := range v {
			if c != '*' {
				return false
			}
		}
		return true
	case '$':
		if len(v) >= 2 && (v[1] == '{' || v[1] == '(') {
			return true
		}
		for _, c := range v[1:] {
			if !(upperAlpha(c) || isDig(c) || c == '_') {
				return false
			}
		}
		return len(v) > 1
	case '{':
		return len(v) >= 2 && (v[1] == '{' || v[1] == '%')
	case '<':
		return v[len(v)-1] == '>'
	case '%':
		return len(v) > 2 && v[len(v)-1] == '%'
	}
	return false
}

// isVaultToken recognises a tokenization-vault token (tw_xx_ and twelve lower-case letters): it stands
// for a value that is already protected and must not be treated as a secret in its own right.
func isVaultToken(v []byte) bool {
	if len(v) != 18 || string(v[:3]) != "tw_" || v[5] != '_' {
		return false
	}
	for i, c := range v {
		if i != 5 && i >= 3 && (c < 'a' || c > 'z') {
			return false
		}
		if i == 0 || i == 1 {
			continue
		}
	}
	return true
}

// entropy is the Shannon entropy of b in bits per byte.
func entropy(b []byte) float64 {
	var n [256]int
	for _, c := range b {
		n[c]++
	}
	h := 0.0
	for _, k := range n {
		if k > 0 {
			p := float64(k) / float64(len(b))
			h -= p * math.Log2(p)
		}
	}
	return h
}

// ---- Indian PAN: AAAAA9999A ----------------------------------------------------------------

const inPANEntity = "ABCFGHLJPTK" // valid 4th letters

func (t *T3) inPAN(b []byte, off int, final bool, spans *[]Span, hold func(int)) {
	// trailing alphanumeric run that is a prefix of the shape: keep it until it resolves
	if n := len(b); n > off && isAlnum(b[n-1]) {
		s := n
		for s > 0 && isAlnum(b[s-1]) && n-s < 10 {
			s--
		}
		if n-s <= 10 && (s == 0 || !isAlnum(b[s-1])) && s >= off && panPrefix(b[s:n]) {
			hold(s)
		}
	}
	for i := max(off-9, 0); i+10 <= len(b); i++ {
		if i > 0 && isAlnum(b[i-1]) {
			continue
		}
		if i+10 < len(b) && isAlnum(b[i+10]) {
			continue
		}
		if i+10 == len(b) && !final {
			continue // the next byte decides whether the run is longer; held above
		}
		if i < off {
			continue
		}
		if panFull(b[i : i+10]) {
			*spans = append(*spans, Span{Class: GOVINPAN, Start: i, End: i + 10, Conf: 80})
		}
	}
}

func upperAlpha(c byte) bool { return c >= 'A' && c <= 'Z' }

func panPrefix(p []byte) bool {
	for i, c := range p {
		switch {
		case i < 5 && !upperAlpha(c):
			return false
		case i == 3 && !containsByte(inPANEntity, c):
			return false
		case i >= 5 && i < 9 && !isDig(c):
			return false
		case i == 9 && !upperAlpha(c):
			return false
		}
	}
	return true
}

func panFull(p []byte) bool { return len(p) == 10 && panPrefix(p) }

func containsByte(s string, c byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return true
		}
	}
	return false
}

// ---- e-mail ---------------------------------------------------------------------------------

func isLocalByte(c byte) bool {
	return isAlnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
}

func (t *T3) email(b []byte, off int, final bool, spans *[]Span, hold func(int)) {
	if t.Opt.StrictTailHold {
		n := len(b)
		s := n
		for s > off && (isLocalByte(b[s-1]) || b[s-1] == '@') && n-s < maxLocal+1+maxDomain {
			s--
		}
		if s < n && (isLocalByte(b[n-1]) || b[n-1] == '@') {
			hold(s)
		}
	}
	for at := max(off-1, 0); at < len(b); at++ {
		if b[at] != '@' {
			continue
		}
		ls := at
		for ls > 0 && isLocalByte(b[ls-1]) && at-ls < maxLocal {
			ls--
		}
		for ls < at && (b[ls] == '.' || b[ls] == '-') { // must start with an alphanumeric
			ls++
		}
		if ls == at {
			continue
		}
		de, labels, lastLabel := at+1, 0, at+1
		for de < len(b) && de-at-1 < maxDomain {
			c := b[de]
			if isAlnum(c) || c == '-' {
				de++
				continue
			}
			if c == '.' && de+1 < len(b) && isAlnum(b[de+1]) && de > at+1 && isAlnum(b[de-1]) {
				labels++
				de++
				lastLabel = de
				continue
			}
			break
		}
		// the domain is still open if the window ends inside it, or right after a dot that may be followed by a label
		open := (de == len(b) || de+1 == len(b) && b[de] == '.') && !final && de-at-1 < maxDomain
		if open {
			hold(max(ls, off))
			continue // the domain may still grow: decide when it ends
		}
		tld := b[lastLabel:de]
		if labels == 0 || len(tld) < 2 || len(tld) > 24 || !allAlpha(tld) || de <= off {
			continue
		}
		// part of the address emitted in an earlier fragment starts before off: a recorded leak
		*spans = append(*spans, Span{Class: PIIEmail, Start: ls, End: de, Conf: 90})
	}
}

func allAlpha(b []byte) bool {
	for _, c := range b {
		if !isAlpha(c) {
			return false
		}
	}
	return len(b) > 0
}

// ---- phone numbers --------------------------------------------------------------------------

func isPhoneByte(c byte) bool {
	return isDig(c) || c == ' ' || c == '-' || c == '.' || c == '(' || c == ')' || c == '+'
}

var phoneWords = []string{"phone", "tel", "mobile", "call", "whatsapp", "fax", "cell", "contact"}

func (t *T3) phone(b []byte, off int, final bool, spans *[]Span, hold func(int)) {
	// Hold the earliest start whose run reaches the end of the window: it may still become a number.
	if n := len(b); n > off && isPhoneByte(b[n-1]) {
		for s := max(off, n-maxPhone); s < n; s++ {
			if phoneStart(b, s) {
				if _, _, _, e := phoneRun(b, s); e == n {
					hold(s)
					break
				}
			}
		}
	}
	// Every start is examined on its own, so the result does not depend on where a window began.
	for i := off; i < len(b); i++ {
		if !phoneStart(b, i) {
			continue
		}
		digits, seps, end, e := phoneRun(b, i)
		if e == len(b) && !final || end < len(b) && isAlnum(b[end]) || end <= i {
			continue // still open (held above), or part of a longer token
		}
		plus := b[i] == '+'
		ok := false
		switch {
		case plus && digits >= 8 && digits <= 15:
			ok = true
		case !plus && digits >= 10 && digits <= 11 && seps >= 2 && !dottedQuad(b[i:end]):
			ok = true
		case !plus && digits == 10 && seps == 0 && phoneContext(b, i):
			ok = true
		}
		if ok {
			*spans = append(*spans, Span{Class: PIIPhone, Start: i, End: end, Conf: 70})
			i = end - 1
		}
	}
}

// phoneRun scans forward from a start: it returns the digit and separator counts of the number
// (trailing separators trimmed), its end, and e, how far the run of phone bytes extends.
func phoneRun(b []byte, i int) (digits, seps, end, e int) {
	e = i
	for e < len(b) && e-i < maxPhone && isPhoneByte(b[e]) && !phoneBreak(b, i, e) {
		e++
	}
	end = e
	for end > i && !isDig(b[end-1]) {
		end--
	}
	for k := i; k < end; k++ {
		switch c := b[k]; {
		case isDig(c):
			digits++
		case c != '+' && c != '(':
			seps++
		}
	}
	return
}

// phoneBreak reports that b[e] (at or after the run's first byte i) ends the run: two separators in
// a row are a break, except ") " and " (".
func phoneBreak(b []byte, i, e int) bool {
	if e <= i || e >= len(b) || isDig(b[e]) || b[e] == '+' {
		return false
	}
	p := b[e-1]
	if isDig(p) || p == '+' {
		return false
	}
	return !(p == ')' && b[e] == ' ' || p == ' ' && b[e] == '(')
}

// phoneStart is the one rule for where a number may begin, used by both the hold and the scan.
func phoneStart(b []byte, i int) bool {
	c := b[i]
	return (isDig(c) || c == '+' || c == '(') && !(i > 0 && (isAlnum(b[i-1]) || b[i-1] == '+'))
}

func dottedQuad(p []byte) bool {
	dots := 0
	for _, c := range p {
		if c == '.' {
			dots++
		}
	}
	return dots >= 3
}

func phoneContext(b []byte, i int) bool {
	lo := max(i-24, 0)
	for j := lo; j < i; j++ {
		for _, w := range phoneWords {
			if hasSuffixFold(b, j+len(w), w) && j+len(w) <= i {
				return true
			}
		}
	}
	return false
}
