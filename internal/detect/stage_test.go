package detect

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"

	"github.com/vivekjami/tripwire/internal/dict"
)

func labelDecider() Decider {
	return DeciderFunc(func(d Detection) Decision { return Decision{Action: Redact} })
}

// runStage feeds text in the given fragments and returns the output.
func runStage(sc StageScanner, text []byte, cuts []int) ([]byte, *StageStream) {
	ss := NewStageStream(sc, labelDecider())
	var out []byte
	prev := 0
	for _, c := range cuts {
		out, _ = ss.Feed(text[prev:c], out)
		prev = c
	}
	out, _ = ss.Feed(text[prev:], out)
	out, _ = ss.Flush(out)
	return out, ss
}

// refLiteral is the independent reference: every occurrence, leftmost-longest, non-overlapping.
func refLiteral(terms []dict.Term, text []byte, fold, wb bool) []byte {
	type m struct{ s, e int }
	var ms []m
	isW := func(b byte) bool {
		return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_' || b >= 0x80
	}
	for _, t := range terms {
		for i := 0; i+len(t.Text) <= len(text); i++ {
			a, b := string(text[i:i+len(t.Text)]), t.Text
			if fold {
				a, b = strings.ToLower(a), strings.ToLower(b)
			}
			if a != b {
				continue
			}
			if wb && (i > 0 && isW(text[i-1]) || i+len(t.Text) < len(text) && isW(text[i+len(t.Text)])) {
				continue
			}
			ms = append(ms, m{i, i + len(t.Text)})
		}
	}
	var out []byte
	cur := 0
	for p := 0; p < len(text); {
		best := -1
		for _, x := range ms {
			if x.s == p && x.e > best {
				best = x.e
			}
		}
		if best >= 0 {
			out = append(out, text[cur:p]...)
			out = append(out, "[REDACTED:CUSTOM.DICT]"...)
			cur, p = best, best
			continue
		}
		p++
	}
	return append(out, text[cur:]...)
}

func TestLiteralStageSplitInvarianceAndReference(t *testing.T) {
	r := rand.New(rand.NewSource(9))
	const alpha = "abAB .,_1"
	for iter := 0; iter < 2000; iter++ {
		fold, wb := iter%2 == 0, iter%3 != 0
		var terms []dict.Term
		for i, n := 0, 1+r.Intn(8); i < n; i++ {
			l := 1 + r.Intn(5)
			b := make([]byte, l)
			for j := range b {
				b[j] = alpha[r.Intn(len(alpha))]
			}
			terms = append(terms, dict.Term{Text: string(b), ID: uint32(i)})
		}
		a, err := dict.Build(terms, dict.Options{Fold: fold, WordBound: wb})
		if err != nil {
			t.Fatal(err)
		}
		text := make([]byte, 1+r.Intn(30))
		for i := range text {
			text[i] = alpha[r.Intn(len(alpha))]
		}
		want := refLiteral(terms, text, fold, wb)
		sc := &LiteralStage{Auto: a}
		if got, _ := runStage(sc, text, nil); !bytes.Equal(got, want) {
			t.Fatalf("iter %d whole: got %q want %q (terms %v text %q fold=%v wb=%v)", iter, got, want, terms, text, fold, wb)
		}
		for c := 1; c < len(text); c++ {
			if got, _ := runStage(sc, text, []int{c}); !bytes.Equal(got, want) {
				t.Fatalf("iter %d split %d: got %q want %q (terms %v text %q)", iter, c, got, want, terms, text)
			}
		}
		var cuts []int
		for c := 1; c < len(text); c++ {
			cuts = append(cuts, c)
		}
		if got, _ := runStage(sc, text, cuts); !bytes.Equal(got, want) {
			t.Fatalf("iter %d bytewise: got %q want %q", iter, got, want)
		}
	}
}

// T2 holds only while inside a possible term: ordinary prose is released at once.
func TestLiteralStageHoldsOnlyInsideATerm(t *testing.T) {
	a, _ := dict.Build([]dict.Term{{Text: "project falcon", ID: 1}}, dict.Options{Fold: true, WordBound: true})
	ss := NewStageStream(&LiteralStage{Auto: a}, labelDecider())
	var out []byte
	out, _ = ss.Feed([]byte("the quick brown fox "), out)
	if ss.Held() != 0 {
		t.Fatalf("prose held %d bytes: %q", ss.Held(), out)
	}
	out, _ = ss.Feed([]byte("see project fa"), out)
	if ss.Held() == 0 || ss.Held() > len("project fa") {
		t.Fatalf("partial term held %d", ss.Held())
	}
	out, _ = ss.Feed([]byte("lcon now"), out)
	out, _ = ss.Flush(out)
	if string(out) != "the quick brown fox see [REDACTED:CUSTOM.DICT] now" {
		t.Fatalf("out %q", out)
	}
}

// A dictionary republished while a stream is running does not affect that stream.
func TestDictionaryUpdateDuringStream(t *testing.T) {
	reg := dict.NewRegistry()
	a1, _ := dict.Build([]dict.Term{{Text: "alpha", ID: 1}}, dict.Options{WordBound: true})
	reg.Publish("t", a1)
	ss := NewStageStream(&LiteralStage{Auto: reg.Get("t")}, labelDecider())
	var out []byte
	out, _ = ss.Feed([]byte("alpha beta "), out)
	a2, _ := dict.Build([]dict.Term{{Text: "beta", ID: 2}}, dict.Options{WordBound: true})
	reg.Publish("t", a2)
	out, _ = ss.Feed([]byte("alpha beta"), out)
	out, _ = ss.Flush(out)
	if string(out) != "[REDACTED:CUSTOM.DICT] beta [REDACTED:CUSTOM.DICT] beta" {
		t.Fatalf("in-flight stream changed with the update: %q", out)
	}
	ss2 := NewStageStream(&LiteralStage{Auto: reg.Get("t")}, labelDecider())
	o2, _ := ss2.Feed([]byte("alpha beta"), nil)
	o2, _ = ss2.Flush(o2)
	if string(o2) != "alpha [REDACTED:CUSTOM.DICT]" {
		t.Fatalf("new stream does not see the new dictionary: %q", o2)
	}
}

func TestSessionSetCopyOnWrite(t *testing.T) {
	ss := dict.NewSessionSet(32, dict.Options{WordBound: true})
	if ss.Automaton() != nil {
		t.Fatal("empty set has an automaton")
	}
	ss.Add(dict.Term{Text: "4111111111111111", ID: 1})
	a1 := ss.Automaton()
	ss.Add(dict.Term{Text: "jane@example.com", ID: 2})
	if ss.Automaton() == a1 || a1 == nil {
		t.Fatal("set was modified in place")
	}
	if ok, _ := ss.Add(dict.Term{Text: "jane@example.com", ID: 2}); ok {
		t.Fatal("duplicate added")
	}
	var st dict.State
	if n := len(a1.Feed(&st, []byte("jane@example.com"), true, nil)); n != 0 {
		t.Fatal("the older automaton learned the new literal")
	}
}

// T1 followed by a T2 stage: every 2-way split and a byte-wise split give the whole-text output.
func TestChainedT1ThenLiteralIsSplitInvariant(t *testing.T) {
	a, _ := dict.Build([]dict.Term{{Text: "Project Falcon", ID: 1}, {Text: "jane@example.com", ID: 2}}, dict.Options{Fold: true, WordBound: true})
	text := []byte("Re: PROJECT falcon card 4111 1111 1111 1111 sent to jane@example.com, project falcons ok; key AKIAIOSFODNN7EXAMPLE end")
	run := func(cuts []int) string {
		st := NewStream(labelDecider())
		st.Chain(NewStageStream(&LiteralStage{Auto: a}, labelDecider()))
		var out []byte
		prev := 0
		for _, c := range cuts {
			out, _ = st.Feed(text[prev:c], out)
			prev = c
		}
		out, _ = st.Feed(text[prev:], out)
		out, _ = st.Flush(out)
		return string(out)
	}
	want := run(nil)
	for _, bad := range []string{"4111", "AKIAIOSFODNN7", "jane@", "PROJECT falcon"} {
		if strings.Contains(want, bad) {
			t.Fatalf("%q survived: %s", bad, want)
		}
	}
	if !strings.Contains(want, "falcons ok") {
		t.Fatalf("word boundary lost: %s", want)
	}
	for c := 1; c < len(text); c++ {
		if got := run([]int{c}); got != want {
			t.Fatalf("split %d:\n got %s\nwant %s", c, got, want)
		}
	}
	var cuts []int
	for c := 1; c < len(text); c++ {
		cuts = append(cuts, c)
	}
	if got := run(cuts); got != want {
		t.Fatalf("bytewise:\n got %s\nwant %s", got, want)
	}
}

// A prefilter changes how fast a window is scanned, never what is found or what is held.
func TestPrefilterNeverChangesResults(t *testing.T) {
	r := rand.New(rand.NewSource(17))
	const alpha = "abAB .,_1c"
	for iter := 0; iter < 1500; iter++ {
		var terms []dict.Term
		for i, n := 0, 1+r.Intn(6); i < n; i++ {
			l := 4 + r.Intn(4)
			b := make([]byte, l)
			for j := range b {
				b[j] = alpha[r.Intn(len(alpha))]
			}
			terms = append(terms, dict.Term{Text: string(b), ID: uint32(i)})
		}
		o := dict.Options{Fold: iter%2 == 0, WordBound: iter%3 != 0}
		a, _ := dict.Build(terms, o)
		pf := dict.NewPrefilter(terms, o.Fold)
		text := make([]byte, 1+r.Intn(60))
		for i := range text {
			text[i] = alpha[r.Intn(len(alpha))]
		}
		plain := &LiteralStage{Auto: a}
		fast := &LiteralStage{Auto: a, Prefilter: pf}
		for _, cuts := range [][]int{nil, {len(text) / 2}, {1, len(text) / 3, len(text) / 2}} {
			var c []int
			for _, x := range cuts {
				if x > 0 && x < len(text) {
					c = append(c, x)
				}
			}
			want, _ := runStage(plain, text, c)
			got, _ := runStage(fast, text, c)
			if !bytes.Equal(got, want) {
				t.Fatalf("iter %d cuts %v: prefilter changed the output\n got %q\nwant %q (terms %v text %q)", iter, c, got, want, terms, text)
			}
		}
	}
	if dict.NewPrefilter([]dict.Term{{Text: "abc"}}, false) != nil {
		t.Fatal("a prefilter was built for a term shorter than four bytes")
	}
}

func FuzzLiteralStage(f *testing.F) {
	f.Add("see Project Falcon now and project falcons", 7)
	f.Add("xx jane@example.com yy", 3)
	a, _ := dict.Build([]dict.Term{{Text: "Project Falcon", ID: 1}, {Text: "jane@example.com", ID: 2}, {Text: "falcon", ID: 3}}, dict.Options{Fold: true, WordBound: true})
	f.Fuzz(func(t *testing.T, text string, cut int) {
		if len(text) > 4096 || len(text) < 2 {
			return
		}
		sc := &LiteralStage{Auto: a}
		want, _ := runStage(sc, []byte(text), nil)
		if cut < 0 {
			cut = -cut
		}
		if got, _ := runStage(sc, []byte(text), []int{1 + cut%(len(text)-1)}); !bytes.Equal(got, want) {
			t.Fatalf("split changed output:\n got %q\nwant %q", got, want)
		}
	})
}
