package dict

import (
	"bytes"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// naive is the reference: every occurrence of every term, filtered by the same
// boundary rule, ordered by end offset, longer term first, then id.
func naive(terms []Term, text []byte, o Options) []Match {
	var out []Match
	for _, t := range terms {
		tl := len(t.Text)
		for i := 0; i+tl <= len(text); i++ {
			ok := true
			for j := 0; j < tl; j++ {
				a, b := text[i+j], t.Text[j]
				if o.Fold {
					a, b = fold(a), fold(b)
				}
				if a != b {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			if o.WordBound {
				if i > 0 && isWord(text[i-1]) || i+tl < len(text) && isWord(text[i+tl]) {
					continue
				}
			}
			out = append(out, Match{Start: int64(i), End: int64(i + tl), ID: t.ID})
		}
	}
	// dedupe identical (text,id) pairs the way Build does
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].End != out[j].End {
			return out[i].End < out[j].End
		}
		li, lj := out[i].End-out[i].Start, out[j].End-out[j].Start
		if li != lj {
			return li > lj
		}
		return out[i].ID < out[j].ID
	})
	var ded []Match
	for i, m := range out {
		if i > 0 && out[i-1] == m {
			continue
		}
		ded = append(ded, m)
	}
	return ded
}

func scan(a *Automaton, text []byte, cuts []int) []Match {
	var st State
	var got []Match
	prev := 0
	for _, c := range append(append([]int{}, cuts...), len(text)) {
		got = a.Feed(&st, text[prev:c], c == len(text), got)
		prev = c
	}
	return got
}

func TestBasicOverlapsAndNesting(t *testing.T) {
	terms := []Term{{"he", 1}, {"she", 2}, {"his", 3}, {"hers", 4}, {"hershey", 5}}
	a, err := Build(terms, Options{})
	if err != nil {
		t.Fatal(err)
	}
	text := []byte("ushers hershey")
	got := scan(a, text, nil)
	want := naive(terms, text, Options{})
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if len(got) == 0 {
		t.Fatal("no matches")
	}
}

func TestFoldAndWordBound(t *testing.T) {
	terms := []Term{{"Acme Corp", 7}, {"ann", 8}}
	o := Options{Fold: true, WordBound: true}
	a, err := Build(terms, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"ACME corp", "xacme corp", "acme corpx", "see ann.", "joanne", "ann", "Ann, ann_"} {
		got := scan(a, []byte(s), nil)
		want := naive(terms, []byte(s), o)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %v want %v", s, got, want)
		}
	}
}

func randTerms(r *rand.Rand, n int, alpha string) []Term {
	ts := make([]Term, n)
	for i := range ts {
		l := 1 + r.Intn(6)
		var b strings.Builder
		for j := 0; j < l; j++ {
			b.WriteByte(alpha[r.Intn(len(alpha))])
		}
		ts[i] = Term{b.String(), uint32(r.Intn(4))}
	}
	return ts
}

func randText(r *rand.Rand, n int, alpha string) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[r.Intn(len(alpha))]
	}
	return b
}

// Property: for random dictionaries and texts, every split of the text gives the
// reference result (chunk invariance and correctness together).
func TestRandomAgainstReferenceAllSplits(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	const alpha = "abAB _.1"
	for iter := 0; iter < 400; iter++ {
		o := Options{Fold: iter%2 == 0, WordBound: iter%3 == 0}
		terms := randTerms(r, 1+r.Intn(12), alpha)
		if iter%4 < 2 { // alternate sparse and dense; Fold/WordBound vary on iter%2 and iter%3
			o.DenseMaxStates = -1
		}
		a, err := Build(terms, o)
		if err != nil {
			t.Fatal(err)
		}
		if (o.DenseMaxStates < 0) == a.Dense() {
			t.Fatalf("form not as requested: %+v dense=%v", o, a.Dense())
		}
		text := randText(r, 1+r.Intn(40), alpha)
		want := naive(terms, text, o)
		if got := scan(a, text, nil); !reflect.DeepEqual(got, want) {
			t.Fatalf("iter %d opts %+v terms %v text %q\ngot  %v\nwant %v", iter, o, terms, text, got, want)
		}
		for c := 1; c < len(text); c++ {
			if got := scan(a, text, []int{c}); !reflect.DeepEqual(got, want) {
				t.Fatalf("iter %d split at %d: got %v want %v", iter, c, got, want)
			}
		}
		// byte at a time
		cuts := make([]int, 0, len(text))
		for c := 1; c < len(text); c++ {
			cuts = append(cuts, c)
		}
		if got := scan(a, text, cuts); !reflect.DeepEqual(got, want) {
			t.Fatalf("iter %d byte-wise: got %v want %v", iter, got, want)
		}
	}
}

// The state can be saved mid-stream, serialized, restored and resumed.
func TestStateSerializeResume(t *testing.T) {
	terms := []Term{{"secret project", 1}, {"alpha", 2}, {"pro", 3}}
	o := Options{Fold: true, WordBound: true}
	a, _ := Build(terms, o)
	text := []byte("the Secret Project alpha. alpha, the SECRET PROJECT")
	want := naive(terms, text, o)
	for c := 1; c < len(text); c++ {
		var st State
		got := a.Feed(&st, text[:c], false, nil)
		blob := a.MarshalState(&st)
		st2, err := a.UnmarshalState(blob)
		if err != nil {
			t.Fatal(err)
		}
		got = a.Feed(&st2, text[c:], true, got)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("cut %d: got %v want %v", c, got, want)
		}
	}
}

func TestUnmarshalRejectsGarbage(t *testing.T) {
	a, _ := Build([]Term{{"abc", 1}}, Options{})
	r := rand.New(rand.NewSource(2))
	for i := 0; i < 5000; i++ {
		b := make([]byte, r.Intn(30))
		r.Read(b)
		_, _ = a.UnmarshalState(b) // must not panic
	}
	if _, err := a.UnmarshalState([]byte{0x7f}); err == nil {
		t.Fatal("accepted out-of-range state")
	}
}

func FuzzDictState(f *testing.F) {
	a, _ := Build([]Term{{"abc", 1}, {"bcd", 2}}, Options{Fold: true, WordBound: true})
	var st State
	a.Feed(&st, []byte("xab"), false, nil)
	f.Add(a.MarshalState(&st), []byte("cd e"))
	f.Fuzz(func(t *testing.T, blob, text []byte) {
		s, err := a.UnmarshalState(blob)
		if err != nil {
			return
		}
		// a state we accept must be usable and re-serialize to something we accept
		a.Feed(&s, text, true, nil)
		if _, err := a.UnmarshalState(a.MarshalState(&s)); err != nil {
			t.Fatalf("round-trip of accepted state failed: %v", err)
		}
	})
}

func TestCaps(t *testing.T) {
	if _, err := Build([]Term{{"", 1}}, Options{}); err == nil {
		t.Fatal("empty term accepted")
	}
	if _, err := Build([]Term{{strings.Repeat("a", 300), 1}}, Options{}); err == nil {
		t.Fatal("long term accepted")
	}
	var ts []Term
	for i := 0; i < 1000; i++ {
		ts = append(ts, Term{fmt.Sprintf("term%05d", i), 1})
	}
	if _, err := Build(ts, Options{MaxStates: 100}); err != ErrTooManyStates {
		t.Fatalf("state cap: %v", err)
	}
	if _, err := Build(ts, Options{MaxBytes: 1000}); err == nil {
		t.Fatal("byte cap not enforced")
	}
}

func TestInTerm(t *testing.T) {
	a, _ := Build([]Term{{"abcd", 1}}, Options{})
	var st State
	a.Feed(&st, []byte("zz"), false, nil)
	if a.InTerm(&st) {
		t.Fatal("in term at root")
	}
	a.Feed(&st, []byte("ab"), false, nil)
	if !a.InTerm(&st) {
		t.Fatal("not in term mid-match")
	}
	_ = bytes.Equal
}
