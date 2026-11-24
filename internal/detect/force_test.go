package detect

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// The max-hold timer (ForceResolve) must not turn a stalled upstream into a leak of a secret:
// a cut inside the literal keeps the few partly matched bytes held; a cut anywhere inside the
// body redacts what was received AND swallows the rest of the token as it arrives.
func TestForceResolveInsideASecretBodyNeverLeaksTheTail(t *testing.T) {
	secrets := map[string]string{
		"aws":    "AKIAIOSFODNN7EXAMPLE",
		"github": "ghp_" + strings.Repeat("aB3", 12),
		"slack":  "xoxb-1234567890-abcdefghijklmnopqrstuvwx",
		"stripe": "sk_live_" + strings.Repeat("a1", 12),
		"google": "AIza" + strings.Repeat("Ab1_-", 7),
		"jwt":    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I1vfyKCS7yFdpg",
	}
	for name, sec := range secrets {
		lit := map[string]int{"aws": 4, "github": 4, "slack": 5, "stripe": 8, "google": 4, "jwt": 3}[name]
		text := "key: " + sec + " and then some prose"
		want, _ := wholeText([]byte(text))
		_ = lit
		for cut := len("key: ") + 1; cut < len("key: ")+len(sec); cut++ { // every cut, including inside the literal
			s := NewStream(redactor{})
			out, err := s.Feed([]byte(text[:cut]), nil)
			if err == nil {
				out, err = s.ForceResolve(out) // the timer fires with the token cut here
			}
			if err == nil {
				out, err = s.Feed([]byte(text[cut:]), out)
			}
			if err == nil {
				out, err = s.Flush(out)
			}
			if err != nil {
				t.Fatalf("%s cut %d: %v", name, cut, err)
			}
			if string(out) != string(want) {
				t.Fatalf("%s cut at %d (%q | %q):\n got  %q\n want %q", name, cut, text[:cut], text[cut:], out, want)
			}
			if strings.Contains(string(out), sec[len(sec)/2:]) {
				t.Fatalf("%s: the tail of the secret was released: %q", name, out)
			}
		}
	}
}

// A forced boundary that does not cut a secret changes nothing, and a swallowed continuation ends
// at the first byte that is not part of the token.
func TestForceResolveLeavesOrdinaryTextAlone(t *testing.T) {
	s := NewStream(redactor{})
	out, _ := s.Feed([]byte("hello wor"), nil)
	out, _ = s.ForceResolve(out)
	out, _ = s.Feed([]byte("ld AKIAIOSFO"), out)
	out, _ = s.ForceResolve(out)
	out, _ = s.Feed([]byte("DNN7EXAMPLE, done"), out)
	out, _ = s.Flush(out)
	if string(out) != "hello world [REDACTED:SECRET.AWS_ACCESS_KEY], done" {
		t.Fatalf("%q", out)
	}
}

// ForceResolve must be output-transparent for EVERY golden string at EVERY cut: feeding the text,
// firing the timer at the cut and feeding the rest gives exactly the whole-text result. (This is
// what makes the timer safe: it may release only what can no longer matter.)
func TestForceResolveIsTransparentAtEveryCutOfEveryGolden(t *testing.T) {
	checked, over := 0, 0
	for _, g := range goldens() {
		text := []byte(g)
		want, wdets := wholeText(text)
		for cut := 1; cut < len(text); cut++ {
			if !utf8.RuneStart(text[cut]) {
				continue // the decoders upstream of the stream only ever deliver whole characters
			}
			s := NewStream(redactor{})
			out, err := s.Feed(text[:cut], nil)
			if err == nil {
				out, err = s.ForceResolve(out)
			}
			if err == nil {
				out, err = s.Feed(text[cut:], out)
			}
			if err == nil {
				out, err = s.Flush(out)
			}
			if err != nil {
				t.Fatalf("%q cut %d: %v", g, cut, err)
			}
			if string(out) != string(want) {
				// The only tolerated difference is OVER-redaction of a lookalike (a prefix literal and a few
				// body characters cut off by the timer, e.g. "ghp_short"): fail closed. A string that
				// really contains a secret must come out exactly as the oracle's.
				if len(wdets) > 0 {
					t.Fatalf("timer fired at %d of %q:\n got  %q\n want %q", cut, g, out, want)
				}
				over++
			}
			checked++
		}
	}
	t.Logf("%d (golden, cut) pairs: output identical with and without a timer firing at the cut, except %d over-redactions of lookalikes", checked, over)
}

// FuzzForceResolveNeverLeaks: arbitrary text, arbitrary fragments, the max-hold timer firing after
// every fragment: no span the whole-text oracle detects may appear in the output verbatim
// (over-redaction is tolerated, under-redaction is not).
func FuzzForceResolveNeverLeaks(f *testing.F) {
	for _, g := range goldens() {
		f.Add([]byte(g), uint8(3), uint8(9), uint8(20))
	}
	f.Fuzz(func(t *testing.T, text []byte, a, b, c uint8) {
		if !utf8.Valid(text) || len(text) == 0 {
			return
		}
		cuts := []int{int(a) % (len(text) + 1), int(b) % (len(text) + 1), int(c) % (len(text) + 1)}
		sortInts(cuts)
		var d Detector
		dets := d.Detect(text)
		want, _ := wholeText(text)
		s := NewStream(redactor{})
		var out []byte
		var err error
		prev := 0
		for _, cut := range append(cuts, len(text)) {
			for cut < len(text) && !utf8.RuneStart(text[cut]) {
				cut++
			}
			if cut < prev {
				cut = prev
			}
			if out, err = s.Feed(text[prev:cut], out); err != nil {
				return
			}
			if out, err = s.ForceResolve(out); err != nil {
				return
			}
			prev = cut
		}
		if out, err = s.Flush(out); err != nil {
			return
		}
		for _, x := range dets {
			if (redactor{}).Decide(x).Action != Redact || x.End-x.Start < 8 {
				continue
			}
			// a span's text may also occur legitimately elsewhere (inside a longer run): compare counts
			if span := string(text[x.Start:x.End]); strings.Count(string(out), span) > strings.Count(string(want), span) {
				t.Fatalf("timer-driven output leaks %q (class %v):\n text %q\n out  %q", span, x.Class, text, out)
			}
		}
	})
}
