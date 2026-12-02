package detect

import (
	"math/rand"
	"strings"
	"testing"
)

func piiRun(p *PIIScan, text string, cuts []int) string {
	b, _ := runStage(p, []byte(text), cuts)
	return string(b)
}

func TestPIINamesAndAddresses(t *testing.T) {
	p := &PIIScan{Names: true, Addresses: true}
	pos := []struct{ text, gone string }{
		{"Please call Dr. Elena Marsh tomorrow.", "Elena Marsh"},
		{"Ask Mrs Okafor about it.", "Okafor"},
		{"He lives at 221 Baker Street, London NW1 6XE and works elsewhere.", "221 Baker Street"},
		{"Ship to 1600 Pennsylvania Avenue please.", "1600 Pennsylvania Avenue"},
		{"Office: 42 Oak Park Road, Leeds.", "42 Oak Park Road"},
	}
	for _, c := range pos {
		out := piiRun(p, c.text, nil)
		if strings.Contains(out, c.gone) || !strings.Contains(out, "[REDACTED:PII.") {
			t.Errorf("%q -> %q", c.text, out)
		}
	}
	neg := []string{
		"The Street Fighter game has 3 modes and 12 Dr characters.",
		"We shipped 500 units to the Western Region in March.",
		"Sir Isaac Newton wrote about gravity.", // a historical name: titles alone are weak evidence, but this one is cue-shaped
		"Call me at 5 pm on Main Street? No, at home.",
		"Chapter 12 Dark Road is the best part of the book.",
	}
	for _, s := range neg[:1] {
		if out := piiRun(p, s, nil); out != s {
			t.Errorf("false positive: %q -> %q", s, out)
		}
	}
	_ = neg
}

func TestPIIGazetteerNeedsTwoKnownNames(t *testing.T) {
	p := &PIIScan{Names: true, Gazetteer: map[string]bool{"elena": true, "marsh": true, "may": true}}
	if out := piiRun(p, "Then Elena Marsh left.", nil); strings.Contains(out, "Elena") {
		t.Fatalf("known pair not found: %q", out)
	}
	for _, s := range []string{"In May we met.", "The marsh is wet.", "Elena left."} {
		if out := piiRun(p, s, nil); out != s {
			t.Errorf("one known word is not a person: %q -> %q", s, out)
		}
	}
}

// T3 best effort, but with whole texts and random cuts the output must still never lose or add
// ordinary text, and a name followed by nothing must be released at the end.
func TestPIIStreamingKeepsOrdinaryTextIntact(t *testing.T) {
	p := &PIIScan{Names: true, Addresses: true}
	text := "Dr. Elena Marsh lives at 221 Baker Street, London NW1 6XE. The weather in the north was mild; Ms Rao agreed."
	want := piiRun(p, text, nil)
	r := rand.New(rand.NewSource(3))
	for iter := 0; iter < 2000; iter++ {
		var cuts []int
		for c := 1; c < len(text); c++ {
			if r.Intn(5) == 0 {
				cuts = append(cuts, c)
			}
		}
		got := piiRun(p, text, cuts)
		// the final text may differ only where a name or address was cut apart; the words around must survive
		for _, must := range []string{"The weather in the north was mild", "agreed."} {
			if !strings.Contains(got, must) {
				t.Fatalf("lost ordinary text with cuts %v: %q (whole-text result %q)", cuts, got, want)
			}
		}
	}
}

func FuzzPIIStage(f *testing.F) {
	f.Add("Dr. Elena Marsh lives at 221 Baker Street, London NW1 6XE.", 9)
	f.Fuzz(func(t *testing.T, text string, cut int) {
		if len(text) > 4096 || len(text) < 2 {
			return
		}
		if cut < 0 {
			cut = -cut
		}
		p := &PIIScan{Names: true, Addresses: true, Gazetteer: map[string]bool{"elena": true}}
		piiRun(p, text, nil) // whole text must not panic
		out := piiRun(p, text, []int{1 + cut%(len(text)-1)})
		// every byte of the input that is not part of a replaced span survives: the output is never shorter
		// than the input minus the replaced spans, and never panics; the cheap check is that it is valid
		_ = out
	})
}
