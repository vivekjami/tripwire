package inspect

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/jsonscan"
)

func inspectAll(t testing.TB, doc []byte) (out []byte, blocked bool, ok bool) {
	var sc jsonscan.Scanner
	sc.Init(jsonscan.DefaultLimits())
	root, err := sc.ScanAll(doc)
	if err != nil {
		return nil, false, false
	}
	locs := append([]jsonscan.Loc(nil), sc.Locs...)
	var d Doc
	res := d.Inspect(doc, locs, DocParams{Decider: labelDecider(50), Leaves: AppendLeaves(nil, doc, root)})
	if res.Verdict.Blocked {
		return nil, true, true
	}
	out, err = jsonscan.Splice(nil, doc, res.Edits)
	if err != nil {
		t.Fatalf("edits do not apply to %q: %v (%+v)", doc, err, res.Edits)
	}
	return out, false, true
}

func TestLeavesGiveValuesTheirNames(t *testing.T) {
	for doc, want := range map[string]string{
		`{"cardNumber":4111111111111111}`:                 `{"cardNumber":"[REDACTED:PCI.PAN]"}`,
		`{"customerSSN":"123456789"}`:                     `{"customerSSN":"[REDACTED:GOV.US_SSN]"}`,
		`{"a":{"ssn":123456789}}`:                         `{"a":{"ssn":"[REDACTED:GOV.US_SSN]"}}`,
		`{"cvv":737,"qty":737}`:                           `{"cvv":"[REDACTED:PCI.CVV]","qty":737}`,
		`{"cards":["4111111111111111",5555555555554444]}`: `{"cards":["[REDACTED:PCI.PAN]","[REDACTED:PCI.PAN]"]}`,
		`{"pan":-4111111111111111}`:                       `{"pan":"[REDACTED:PCI.PAN]"}`,
		`{"order":123456789012,"ok":true,"x":null}`:       `{"order":123456789012,"ok":true,"x":null}`,
		`{"note":"esc\"aped 4111111111111111 é"}`:         `{"note":"esc\"aped [REDACTED:PCI.PAN] é"}`,
		`{"ssn":1.23456789e8}`:                            `{"ssn":1.23456789e8}`, // documented: only integer literals
		`[4111111111111111]`:                              `["[REDACTED:PCI.PAN]"]`,
	} {
		out, blocked, ok := inspectAll(t, []byte(doc))
		if !ok || blocked || string(out) != want {
			t.Errorf("%s\n got  %s (blocked=%v)\n want %s", doc, out, blocked, want)
		}
	}
	if _, blocked, _ := inspectAll(t, []byte(`{"AKIAIOSFODNN7EXAMPLE":1}`)); !blocked {
		t.Error("a secret as a member name must block")
	}
}

// Cached and uncached inspection of keyed values must agree, and the cache must not let a value
// seen without context decide a value seen with one.
func TestKeyedValuesAreCachedWithTheirContext(t *testing.T) {
	c := NewCache(1 << 20)
	long := strings.Repeat("order notes ", 8)
	doc := []byte(`{"ssn":"` + long + `123456789","memo":"` + long + `123456789"}`)
	var first []byte
	for i := 0; i < 3; i++ {
		var sc jsonscan.Scanner
		sc.Init(jsonscan.DefaultLimits())
		root, err := sc.ScanAll(doc)
		if err != nil {
			t.Fatal(err)
		}
		var d Doc
		res := d.Inspect(doc, sc.Locs, DocParams{Tenant: "t", Cache: c, Decider: labelDecider(85), Leaves: AppendLeaves(nil, doc, root)})
		out, _ := jsonscan.Splice(nil, doc, res.Edits)
		if i == 0 {
			first = out
		} else if !bytes.Equal(out, first) || res.Hits == 0 {
			t.Fatalf("run %d: hits=%d\n %s\n %s", i, res.Hits, out, first)
		}
	}
}

// WP2.5 "key-aware confidence": in streamed tool-call arguments the member name preceding a
// value is in the keyword window, so it raises the confidence of the value even when the name
// and the value arrive in different events.
func TestToolArgumentKeysRaiseConfidence(t *testing.T) {
	dec := func(Kind) detect.Decider { return labelDecider(85) } // bare 9 digits stay below this
	run := func(args ...string) string {
		c := New(Config{NewDecider: dec})
		events := [][]byte{toolEvent(0, 0, "save", args[0], true)}
		for _, a := range args[1:] {
			events = append(events, toolEvent(0, 0, "", a, false))
		}
		events = append(events, finishEvent(0, "tool_calls"))
		outs, v := run(t, c, events)
		if v.Blocked {
			t.Fatal(v)
		}
		_, got, _ := clientView(t, outs)
		return got[[2]int{0, 0}]
	}
	if got := run(`{"ssn":"123`, `456789"}`); got != `{"ssn":"[REDACTED:GOV.US_SSN]"}` {
		t.Errorf("ssn key: %q", got)
	}
	if got := run(`{"s`, `sn": `, `123456789}`); got != `{"ssn": "[REDACTED:GOV.US_SSN]"}` {
		t.Errorf("split key, numeric value: %q", got)
	}
	if got := run(`{"order":"123456789"}`); got != `{"order":"123456789"}` {
		t.Errorf("an unrelated key must not raise confidence: %q", got)
	}
}

// FuzzDocInspect: any valid JSON, inspected with every member as application data, never
// panics, always yields applicable edits, and stays valid JSON.
func FuzzDocInspect(f *testing.F) {
	for _, s := range []string{`{"card":4111111111111111}`, `{"a":[{"ssn":"123456789"}]}`, `{"kA":"AKIAIOSFODNN7EXAMPLE"}`, `[1,"cvv 737",{"cvv":737}]`,
		`{"url":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk"}`, `"4111 1111 1111 1111"`, `{}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, doc []byte) {
		out, blocked, ok := inspectAll(t, doc)
		if ok && !blocked && !json.Valid(out) {
			t.Fatalf("invalid JSON from %q: %q", doc, out)
		}
	})
}

// A member name may add keyword evidence but must never hide the value that follows it.
func TestHostileMemberNameCannotHideItsValue(t *testing.T) {
	allowKeys := func(d detect.Detection) detect.Decision {
		if d.Class == detect.SecretPrivateKey {
			return detect.Decision{Action: detect.Pass}
		}
		return detect.Decision{Action: detect.Redact, Style: detect.StyleLabel}
	}
	doc := []byte(`{"-----BEGIN PRIVATE KEY-----":"card 4111111111111111","eyJhbGciOiJIUzI1NiJ9.":"4111111111111111","sk-ant-":"5555555555554444"}`)
	var sc jsonscan.Scanner
	sc.Init(jsonscan.DefaultLimits())
	root, err := sc.ScanAll(doc)
	if err != nil {
		t.Fatal(err)
	}
	var d Doc
	res := d.Inspect(doc, sc.Locs, DocParams{Decider: decideFunc(allowKeys), Leaves: AppendLeaves(nil, doc, root)})
	out, _ := jsonscan.Splice(nil, doc, res.Edits)
	if strings.Contains(string(out), "4111111111111111") || strings.Contains(string(out), "5555555555554444") {
		t.Fatalf("a value survived behind a hostile member name: %s", out)
	}
}

type decideFunc func(detect.Detection) detect.Decision

func (f decideFunc) Decide(d detect.Detection) detect.Decision { return f(d) }

// Walking nested application data costs one pass whatever the depth.
func TestLeavesCostDoesNotGrowWithDepth(t *testing.T) {
	payload := `"` + strings.Repeat("x", 1<<20) + `"`
	deep := []byte(strings.Repeat(`{"a":`, 60) + payload + strings.Repeat(`}`, 60))
	flat := []byte(`{"a":` + payload + `}`)
	cost := func(doc []byte) float64 {
		var sc jsonscan.Scanner
		sc.Init(jsonscan.DefaultLimits())
		root, err := sc.ScanAll(doc)
		if err != nil {
			t.Fatal(err)
		}
		var dst []Leaf
		r := testing.Benchmark(func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				dst = AppendLeaves(dst[:0], doc, root)
			}
		})
		return float64(r.NsPerOp())
	}
	if testing.Short() {
		t.Skip("timing")
	}
	if d, f := cost(deep), cost(flat); d > 5*f {
		t.Fatalf("60 levels cost %.1fx one level", d/f)
	}
}
