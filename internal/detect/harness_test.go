package detect

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/vivekjami/tripwire/internal/validate"
)

// redactor redacts every detection at or above confidence 50 and passes the
// rest through, so both branches (and their interaction with hold-back) run.
type redactor struct{}

func (redactor) Decide(d Detection) Decision {
	if d.Conf >= 50 {
		return Decision{Action: Redact, Replacement: []byte("[REDACTED:" + d.Class.String() + "]")}
	}
	return Decision{Action: Pass}
}

// wholeText is the oracle: Detect on the complete text, then apply the decisions.
func wholeText(text []byte) (out []byte, dets []Detection) {
	var d Detector
	dets = d.Detect(text)
	cur := 0
	for _, x := range dets {
		out = append(out, text[cur:x.Start]...)
		if dec := (redactor{}).Decide(x); dec.Action == Redact {
			out = append(out, dec.Replacement...)
		} else {
			out = append(out, text[x.Start:x.End]...)
		}
		cur = x.End
	}
	out = append(out, text[cur:]...)
	return out, dets
}

// streamed feeds text to a Stream in the fragments cut at the given offsets.
func streamed(text []byte, cuts []int) (out []byte, dets []Detection, maxHeld int, err error) {
	s := NewStream(redactor{})
	prev := 0
	for _, c := range append(append([]int(nil), cuts...), len(text)) {
		if c < prev {
			c = prev
		}
		out, err = s.Feed(text[prev:c], out)
		if err != nil {
			return
		}
		prev = c
	}
	out, err = s.Flush(out)
	return out, s.Dets, s.HeldMax, err
}

func checkSame(t *testing.T, text []byte, cuts []int) bool {
	t.Helper()
	wantOut, wantDets := wholeText(text)
	gotOut, gotDets, _, err := streamed(text, cuts)
	if err != nil {
		t.Errorf("text %q cuts %v: %v", text, cuts, err)
		return false
	}
	if !bytes.Equal(gotOut, wantOut) {
		t.Errorf("OUTPUT differs for cuts %v\n text %q\n  got %q\n want %q", cuts, text, gotOut, wantOut)
		return false
	}
	if !reflect.DeepEqual(nonNil(gotDets), nonNil(wantDets)) {
		t.Errorf("DETECTIONS differ for cuts %v\n text %q\n  got %v\n want %v", cuts, text, gotDets, wantDets)
		return false
	}
	return true
}

func nonNil(d []Detection) []Detection {
	if d == nil {
		return []Detection{}
	}
	return d
}

// ---- golden strings ----------------------------------------------------------------------------

func luhnPAN(prefix string, n int) string {
	b := prefix
	for len(b) < n-1 {
		b += string(rune('0' + len(b)%7))
	}
	return b + string(validate.LuhnCheckDigit(b))
}

func aadhaarNumber() string {
	b := "23456789012"
	return b + string(validate.VerhoeffCheckDigit(b))
}

func aadhaarGroups() string {
	a := aadhaarNumber()
	return a[:4] + " " + a[4:8] + " " + a[8:]
}

var goldenValues = map[string]string{
	"pan16":        "4111111111111111",
	"pan16 spaces": "4111 1111 1111 1111",
	"pan16 dashes": "4111-1111-1111-1111",
	"pan15 amex":   "3782 822463 10005",
	"pan19":        luhnPAN("411111", 19),
	"pan mc":       "5555555555554444",
	"near miss":    "4111111111111112",
	"aws":          "AKIAIOSFODNN7EXAMPLE",
	"aws asia":     "ASIAY34FZKBOKMUTVV7A",
	"github":       "ghp_" + strings.Repeat("aB3", 12),
	"iban gb":      "GB82 WEST 1234 5698 7654 32",
	"iban de":      "DE89370400440532013000",
	"ssn":          "ssn 123-45-6789",
	"aba":          "routing 021000021",
	"cvv":          "cvv 737",
	"expiry":       "exp 08/27",
	"slack":        "xoxb-1234567890-abcdefghijkl",
	"stripe":       "sk_live_" + strings.Repeat("a1", 12),
	"jwt":          "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I1vfyKCS7yFdpg",
	"pem":          "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----",
	"lookalike":    "AKIA-not-a-key sk-ant sk_ ghp_short eyJ",
	"unicode pan":  "4111\u200b1111\u200b1111\u200b1111",
	"fullwidth":    "４１１１ １１１１ １１１１ １１１１",
	"aadhaar":      "aadhaar " + aadhaarNumber(),
	"aadhaar grp":  "uid " + aadhaarGroups(),
	"google":       "AIza" + strings.Repeat("Ab1_-", 7),
	"prose digits": "In 2024 we shipped 3 releases, 12 fixes and 4567 tests.",
}

var goldenTemplates = []string{"%s", "x %s", "%s x", "start %s end", "é€😀 %s 😀é", "%s %s", "(%s)", "a:%s;", "line1\n%s\nline3"}

func goldens() []string {
	var out []string
	names := make([]string, 0, len(goldenValues))
	for k := range goldenValues {
		names = append(names, k)
	}
	sortStrings(names)
	for _, n := range names {
		v := goldenValues[n]
		for _, tpl := range goldenTemplates {
			if strings.Count(tpl, "%s") == 2 {
				out = append(out, fmt.Sprintf(tpl, v, v))
			} else {
				out = append(out, fmt.Sprintf(tpl, v))
			}
		}
	}
	// adjacent and overlapping candidates
	out = append(out, overlapGoldens()...)
	out = append(out,
		"4111 1111 1111 1111 1111",                         // 20 digits in groups of four
		"12345 4111 1111 1111 1111",                        // a PAN behind another number
		"4111111111111111 4111111111111111",                // two PANs
		"4111111111111111AKIAIOSFODNN7EXAMPLE",             // digits glued to a key
		"GB82 WEST 1234 5698 7654 32 and 4111111111111111", // IBAN then PAN
		"123-45-6789 and 987-65-4321",                      // SSN structure good / area 987 invalid
		"id 12-34-5678 order 1234567890123",                // near misses
		"cc 4111 1111 1111 1111 exp 12/26 cvv 123",         // card with its context
		"sk-ant-"+strings.Repeat("Ab1_", 15)+" sk-"+strings.Repeat("Z9y", 10),
		"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
		"before -----BEGIN RSA PRIVATE KEY-----\nAAA\n-----END RSA PRIVATE KEY----- after 4111111111111111",
		"-----BEGIN PRIVATE KEY-----\nunterminated key text with 4111111111111111 inside",
		"zero\u200b\u200b\u200b\u200b\u200b\u200b\u200b\u200b\u200b4111111111111111",
		"ends with digits 4111 1111 1111",
		"ends with a lone s and an A and GB",
		"\xff\xfe invalid \xc3 bytes 4111111111111111 \xe2\x82",
	)
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func TestGoldenCountAndCoverage(t *testing.T) {
	g := goldens()
	if len(g) < 60 {
		t.Fatalf("%d golden strings, the plan requires at least 60", len(g))
	}
	// the goldens must actually exercise detection, or the invariance tests prove nothing
	hits := map[Class]int{}
	for _, s := range g {
		var d Detector
		for _, x := range d.Detect([]byte(s)) {
			hits[x.Class]++
		}
	}
	for _, c := range AllClasses() {
		if hits[c] == 0 {
			t.Errorf("no golden string produces a %s detection", c)
		}
	}
	t.Logf("%d golden strings; detections by class: %v", len(g), hits)
}

// Every 2-way split at every byte offset, including inside multi-byte UTF-8.
func TestChunkInvarianceEveryTwoWaySplit(t *testing.T) {
	n := 0
	for _, s := range goldens() {
		b := []byte(s)
		for c := 0; c <= len(b); c++ {
			if !checkSame(t, b, []int{c}) {
				return
			}
			n++
		}
	}
	t.Logf("%d two-way splits checked", n)
}

// Every 3-way split (all pairs of cut points) for short strings, a grid for long ones.
func TestChunkInvarianceThreeWaySplits(t *testing.T) {
	n := 0
	for _, s := range goldens() {
		b := []byte(s)
		step := 1
		if len(b) > 70 {
			step = len(b) / 40
		}
		for c1 := 0; c1 <= len(b); c1 += step {
			for c2 := c1; c2 <= len(b); c2 += step {
				if !checkSame(t, b, []int{c1, c2}) {
					return
				}
				n++
			}
		}
	}
	t.Logf("%d three-way splits checked", n)
}

// Every byte as its own fragment (the extreme chunking).
func TestChunkInvarianceByteAtATime(t *testing.T) {
	for _, s := range goldens() {
		b := []byte(s)
		cuts := make([]int, 0, len(b))
		for i := 1; i < len(b); i++ {
			cuts = append(cuts, i)
		}
		if !checkSame(t, b, cuts) {
			return
		}
	}
}

func splitSeed(t *testing.T) uint64 {
	if v := os.Getenv("TW_SPLIT_SEED"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			t.Fatalf("TW_SPLIT_SEED: %v", err)
		}
		return n
	}
	return 20261124
}

// 10^5 random k-way splits (k <= 20) over random concatenations of goldens and
// filler; the seed is logged so any failure can be replayed with TW_SPLIT_SEED.
func TestChunkInvarianceRandomSplits(t *testing.T) {
	seed := splitSeed(t)
	t.Logf("seed %d (replay with TW_SPLIT_SEED=%d)", seed, seed)
	r := rand.New(rand.NewPCG(seed, seed^0xdeadbeef))
	g := goldens()
	filler := []string{" ", "\n", ". ", ", the quick brown fox ", "42 ", "AKI", "4111", " 1111 ", "-", "ñ", "€", "😀"}
	runs := 100_000
	if testing.Short() {
		runs = 10_000
	}
	for n := 0; n < runs; n++ {
		var sb strings.Builder
		for p := 0; p < 1+r.IntN(4); p++ {
			sb.WriteString(g[r.IntN(len(g))])
			sb.WriteString(filler[r.IntN(len(filler))])
		}
		text := []byte(sb.String())
		k := 1 + r.IntN(20)
		cuts := make([]int, k)
		for i := range cuts {
			cuts[i] = r.IntN(len(text) + 1)
		}
		sortInts(cuts)
		if !checkSame(t, text, cuts) {
			t.Fatalf("failing seed %d at run %d", seed, n)
		}
	}
}

func sortInts(a []int) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// ---- hold-back behaviour --------------------------------------------------------------------------

func TestProseIsNeverHeld(t *testing.T) {
	prose := strings.Fields("The quick brown fox jumps over the lazy dog while reading about stream processing, hold back, and latency budgets in modern gateways")
	s := NewStream(redactor{})
	var out []byte
	for _, w := range prose {
		var err error
		out, err = s.Feed([]byte(" "+w), out)
		if err != nil {
			t.Fatal(err)
		}
		if s.Held() != 0 {
			t.Fatalf("held %d bytes after the word %q: prose must not be held back", s.Held(), w)
		}
	}
	if !strings.Contains(string(out), "latency budgets") {
		t.Fatal("prose altered")
	}
}

func TestCandidateIsHeldUntilItResolves(t *testing.T) {
	s := NewStream(redactor{})
	out, _ := s.Feed([]byte("card 4111 11"), nil)
	if string(out) != "card " || s.Held() != 7 {
		t.Fatalf("out=%q held=%d: only the live candidate may be held", out, s.Held())
	}
	out, _ = s.Feed([]byte("11 1111 1111"), out)
	if string(out) != "card " {
		t.Fatalf("a number that may still grow must stay held, got %q", out)
	}
	out, _ = s.Feed([]byte(" ok"), out)
	if string(out) != "card [REDACTED:PCI.PAN] ok" || s.Held() != 0 {
		t.Fatalf("%q held=%d", out, s.Held())
	}
	// a failed candidate is released unchanged
	s.Reset(redactor{})
	out, _ = s.Feed([]byte("id 4111 1111 1111 1112 end"), nil)
	if string(out) != "id 4111 1111 1111 1112 end" {
		t.Fatalf("%q", out)
	}
}

func TestNoByteOfASecretIsEverEmittedEarly(t *testing.T) {
	key := "AKIAIOSFODNN7EXAMPLE"
	text := []byte("export KEY=" + key + " done")
	for cut := 1; cut < len(text); cut++ {
		s := NewStream(redactor{})
		out, _ := s.Feed(text[:cut], nil)
		for k := 4; k <= len(key); k++ { // any fragment of the key >= its prefix must not appear
			if bytes.Contains(out, []byte(key[:k])) && k >= 2 && len(out) > 0 && bytes.Contains(out, []byte(key[:2])) && bytes.Contains(out, []byte(key[len(key)-2:])) {
				t.Fatalf("cut %d: key bytes emitted early: %q", cut, out)
			}
		}
		if i := bytes.Index(out, []byte("AKI")); i >= 0 {
			t.Fatalf("cut %d: the start of the key leaked: %q", cut, out)
		}
	}
}

func TestBlockStopsEverything(t *testing.T) {
	s := NewStream(DeciderFunc(func(d Detection) Decision { return Decision{Action: Block} }))
	out, err := s.Feed([]byte("hello 4111 1111 1111 1111 world"), nil)
	if err != ErrBlocked && err == nil {
		out, err = s.Feed([]byte("!"), out)
	}
	if err != ErrBlocked {
		t.Fatalf("err = %v, out=%q", err, out)
	}
	if strings.Contains(string(out), "4111") || strings.Contains(string(out), "world") {
		t.Fatalf("emitted text after/at a block: %q", out)
	}
	if _, err := s.Feed([]byte("more"), nil); err != ErrBlocked {
		t.Fatal("a blocked stream must stay blocked")
	}
}

func TestHeldBytesAreBounded(t *testing.T) {
	// pathological digit-and-separator stream: the held window stays small
	s := NewStream(redactor{})
	for i := 0; i < 5000; i++ {
		if _, err := s.Feed([]byte("1 "), nil); err != nil {
			t.Fatal(err)
		}
	}
	if s.HeldMax > 4*maxWindowDigits+8 {
		t.Fatalf("held %d bytes on a digit/space stream", s.HeldMax)
	}
}

func TestForceResolveResolvesSecretsAndHoldsLiveNumbers(t *testing.T) {
	// a live secret is resolved (redacted, its tail swallowed) so the hold is bounded...
	s := NewStream(redactor{})
	out, _ := s.Feed([]byte("key AKIAIOSFO"), nil)
	if s.Held() == 0 {
		t.Fatal("expected a live candidate")
	}
	out, _ = s.ForceResolve(out)
	if s.Held() != 0 || string(out) != "key [REDACTED:SECRET.AWS_ACCESS_KEY]" {
		t.Fatalf("out=%q held=%d", out, s.Held())
	}
	// ...but a live number is NOT released: its digits may be the first half of a card (AMD-033)
	s = NewStream(redactor{})
	out, _ = s.Feed([]byte("pay 4111 1111 1111"), nil)
	out, _ = s.ForceResolve(out)
	if s.Held() == 0 || string(out) != "pay " {
		t.Fatalf("a live number was released by the timer: out=%q held=%d", out, s.Held())
	}
	out, _ = s.Feed([]byte(" 1111 ok"), out)
	if string(out) != "pay [REDACTED:PCI.PAN] ok" {
		t.Fatalf("%q", out)
	}
}

func TestStreamZeroAllocsOnProse(t *testing.T) {
	s := NewStream(redactor{})
	frag := []byte(" the quick brown fox jumps over the lazy dog")
	var out []byte
	for i := 0; i < 50; i++ { // warm the buffers
		out, _ = s.Feed(frag, out[:0])
	}
	if n := testing.AllocsPerRun(500, func() { out, _ = s.Feed(frag, out[:0]) }); n != 0 {
		t.Fatalf("Feed allocates %.1f times per fragment on prose", n)
	}
}

func FuzzStreamScanner(f *testing.F) {
	for _, s := range goldens() {
		f.Add([]byte(s), uint8(3), uint8(11))
	}
	f.Fuzz(func(t *testing.T, text []byte, a, b uint8) {
		if len(text) == 0 {
			return
		}
		c1, c2 := int(a)%(len(text)+1), int(b)%(len(text)+1)
		if c1 > c2 {
			c1, c2 = c2, c1
		}
		checkSame(t, text, []int{c1, c2})
		cuts := make([]int, 0, len(text))
		for i := 1; i < len(text); i += 1 + int(a)%3 {
			cuts = append(cuts, i)
		}
		checkSame(t, text, cuts)
	})
}

// The optimized scanner must agree with the independent, naive reference
// implementation of the specification on every input.
func TestDetectMatchesIndependentReference(t *testing.T) {
	check := func(text []byte) bool {
		var d Detector
		got, want := nonNil(d.Detect(text)), nonNil(refDetect(text))
		if !reflect.DeepEqual(got, want) {
			t.Errorf("optimized vs reference differ on %q\n  got  %v\n  want %v", text, got, want)
			return false
		}
		return true
	}
	for _, s := range goldens() {
		if !check([]byte(s)) {
			return
		}
	}
	r := rand.New(rand.NewPCG(7, 8))
	withDets := 0
	alphabet := []string{"4", "1", "1", "1", "0", "5", "9", " ", " ", "-", ".", "/", "\n", "a", "Z", "AKIA", "ghp_", "sk-", "eyJ", "GB82", "WEST", "x", "é", "٤", "４", "\u200b", "\u00a0", "cvv ", "exp ", "ssn ", "card ", "routing ", "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", "\xff", "A", "1111 ", "4111 1111 1111 1111", "021000021", "123-45-6789"}
	n := 60_000
	if testing.Short() {
		n = 10_000
	}
	for i := 0; i < n; i++ {
		var sb strings.Builder
		for k := 0; k < 3+r.IntN(25); k++ {
			sb.WriteString(alphabet[r.IntN(len(alphabet))])
		}
		if !check([]byte(sb.String())) {
			return
		}
		var d Detector
		if len(d.Detect([]byte(sb.String()))) > 0 {
			withDets++
		}
	}
	t.Logf("%d of %d random texts contained at least one detection", withDets, n)
	if withDets < n/20 {
		t.Fatalf("only %d of %d random texts contain detections: the differential test is too weak", withDets, n)
	}
}

func FuzzDetectVsReference(f *testing.F) {
	for _, s := range goldens() {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		var d Detector
		got, want := nonNil(d.Detect(text)), nonNil(refDetect(text))
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("differ on %q\n got  %v\n want %v", text, got, want)
		}
	})
}

func TestKeywordFastPathEqualsSimpleSearch(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 12))
	pieces := []string{"card", "CC", "visa", "pan", "company", "cvv", "CVV2", "exp", "expiry", "experience", "ssn", "social security", "ss#", "routing", "aba", "rtn", "uid", "aadhaar", " ", ":", "-", "x", "4111", "é", "valid thru", "valid through", "security code"}
	sets := map[string]struct {
		words []string
		fast  kwSet
	}{"pan": {kwPAN, fastPAN}, "ssn": {kwSSN, fastSSN}, "aba": {kwABA, fastABA}, "aadhaar": {kwAadhaar, fastAadhaar}, "cvv": {kwCVV, fastCVV}, "expiry": {kwExpiry, fastExpiry}}
	for i := 0; i < 50_000; i++ {
		var sb strings.Builder
		for k := 0; k < r.IntN(8); k++ {
			sb.WriteString(pieces[r.IntN(len(pieces))])
		}
		w := []byte(sb.String())
		if len(w) > ctxWindow {
			w = w[len(w)-ctxWindow:]
		}
		m := letterMask(w)
		for name, s := range sets {
			if hasKeyword(w, s.words) != hasKeywordFast(w, m, s.fast) {
				t.Fatalf("%s: fast path disagrees on %q", name, w)
			}
		}
	}
}

// overlapPairs returns texts made of two valid Aadhaar numbers in 4-4-4 groups whose first
// 16 digits also form a Luhn-valid PAN: the PAN window overlaps (and would, without the
// overlap closure, hide the start of) the second number.
func overlapPairs(n int) [][2]string {
	var out [][2]string
	for k := 0; len(out) < n && k < 100000; k++ {
		mk := func(seed int) string {
			b := fmt.Sprintf("%d%010d", 2+seed%8, (seed*7919+13)%10000000000)
			return b + string(validate.VerhoeffCheckDigit(b))
		}
		a, b := mk(k*2), mk(k*2+1)
		if len(a) != 12 || len(b) != 12 || !validate.Aadhaar(a) || !validate.Aadhaar(b) {
			continue
		}
		if validate.PAN((a + b)[:16]) {
			out = append(out, [2]string{a, b})
		}
	}
	return out
}

func overlapGoldens() []string {
	var out []string
	for _, p := range overlapPairs(4) {
		g := func(x string) string { return x[:4] + " " + x[4:8] + " " + x[8:] }
		out = append(out, g(p[0])+" "+g(p[1]), "ids: "+g(p[0])+"-"+g(p[1])+".", "cvv "+g(p[0]), "security code "+g(p[1])+" ok")
	}
	return out
}

func TestOverlappingNumbersLeaveNoResidue(t *testing.T) {
	pairs := overlapPairs(6)
	if len(pairs) < 3 {
		t.Fatalf("could not build overlap fixtures (%d)", len(pairs))
	}
	for _, p := range pairs {
		g := func(x string) string { return x[:4] + " " + x[4:8] + " " + x[8:] }
		text := []byte("ids " + g(p[0]) + " " + g(p[1]) + " done")
		out, dets := wholeText(text)
		if len(dets) != 1 {
			t.Fatalf("%q: want ONE merged span, got %+v", text, dets)
		}
		if strings.ContainsAny(string(out), "0123456789") {
			t.Fatalf("digits survived redaction: %q -> %q", text, out)
		}
		if !strings.HasPrefix(string(out), "ids ") || !strings.HasSuffix(string(out), " done") {
			t.Fatalf("text outside the span changed: %q", out)
		}
	}
}

// A higher-ranked SHORT proposal (a CVV after a keyword, 4 digits) must not hide the rest
// of an Aadhaar number that starts at the same group.
func TestShortHighConfidenceWindowDoesNotHideALongerNumber(t *testing.T) {
	p := overlapPairs(1)[0]
	a := p[0][:4] + " " + p[0][4:8] + " " + p[0][8:]
	text := []byte("cvv " + a + " end")
	out, dets := wholeText(text)
	if len(dets) != 1 || strings.ContainsAny(string(out), "0123456789") {
		t.Fatalf("%q -> %q (%+v)", text, out, dets)
	}
}

// Values written back to back are all found (found by the idempotence property: the second key
// used to pass in clear because the first one made it "not at a token boundary").
func TestAdjacentValuesAreAllFound(t *testing.T) {
	const key, gh, pan = "AKIAIOSFODNN7EXAMPLE", "ghp_aB3aB3aB3aB3aB3aB3aB3aB3aB3aB3aB3aB3", "4111111111111111"
	for _, text := range []string{key + key, key + gh, gh + key, pan + key, "4111 1111 1111 1111" + key, key + key + key, "x " + key + pan} {
		want := strings.Count(text, "AKIA") + strings.Count(text, "ghp_")
		if strings.Contains(text, "4111") {
			want++
		}
		out, dets := wholeText([]byte(text))
		if len(dets) != want {
			t.Errorf("%q: %d detections, want %d (%q)", text, len(dets), want, out)
		}
		for cut := 0; cut <= len(text); cut++ {
			if !checkSame(t, []byte(text), []int{cut}) {
				t.Fatalf("%q cut %d", text, cut)
			}
		}
	}
}
