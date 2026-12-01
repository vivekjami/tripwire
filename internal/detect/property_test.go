package detect

import (
	"bytes"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// The three properties of ARCHITECTURE §5.7.2 / WP2.2, over generated text.
// Run harder with: go test ./internal/detect -run Property -rapid.checks=100000

// sensitiveValues are the golden values that the whole-text oracle really detects.
func sensitiveValues() []string {
	var d Detector
	var out []string
	keys := make([]string, 0, len(goldenValues))
	for k := range goldenValues {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		if len(d.Detect([]byte(goldenValues[k]))) > 0 {
			out = append(out, goldenValues[k])
		}
	}
	return out
}

// genText mixes values with the material that makes candidates start, extend, collide and die.
func genText(t *rapid.T, label string) string {
	values := sensitiveValues()
	for i, v := range values {
		if v != "" && v[0] >= 'a' && v[0] <= 'z' && strings.Contains(v, " ") { // "cvv 737": begins with a keyword, a word
			values[i] = " " + v
		}
	}
	fragments := []string{
		" ", "  ", "\n", "-", ".", "/", ": ", ", ", "(", ")", "\"", "=", "_",
		// keywords are words: they start at a boundary (a keyword glued to the end of a value is not one)
		" the ", " order ", " total ", "ref", " id ", " card ", " cvv ", " exp ", " ssn ", " routing ", " aadhaar ", " iban ",
		"AKI", "AKIA", "ghp_", "sk-", "sk_live_", "xoxb-", "eyJ", "-----BEGIN ", "PRIVATE KEY-----", "-----END ",
		"4111", "1111 ", "12", "123", "4567 ", "00", "GB82 ", "DE89", "é", "€", "😀", "４１１１", "​", "­",
	}
	piece := rapid.OneOf(
		rapid.SampledFrom(values),
		rapid.SampledFrom(fragments),
		rapid.StringMatching(`[0-9]{1,6}`),
		rapid.StringMatching(`[a-zA-Z]{1,8}`),
	)
	return strings.Join(rapid.SliceOfN(piece, 0, 14).Draw(t, label), "")
}

func TestPropertyChunkInvariance(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		text := []byte(genText(t, "text"))
		cuts := rapid.SliceOfN(rapid.IntRange(0, len(text)), 0, 24).Draw(t, "cuts")
		sortInts(cuts)
		wantOut, wantDets := wholeText(text)
		gotOut, gotDets, _, err := streamed(text, cuts)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotOut, wantOut) || !equalDets(nonNil(gotDets), nonNil(wantDets)) {
			t.Fatalf("text %q cuts %v\n got  %q %+v\n want %q %+v", text, cuts, gotOut, gotDets, wantOut, wantDets)
		}
	})
}

// redactLikeProduction replaces every detection at confidence >= 50 with the label the gateway
// writes, and reports which classes were replaced.
func redactLikeProduction(text []byte) (out []byte, classes map[Class]bool) {
	var d Detector
	classes = map[Class]bool{}
	cur := 0
	for _, x := range d.Detect(text) {
		out = append(out, text[cur:x.Start]...)
		if x.Conf >= 50 {
			out = RenderReplacement(out, x.Class, StyleLabel, text[x.Start:x.End])
			classes[x.Class] = true
		} else {
			out = append(out, text[x.Start:x.End]...)
		}
		cur = x.End
	}
	return append(out, text[cur:]...), classes
}

// keywordOnly reports detections that exist only because a keyword stands within the 64-byte
// window before them. Redaction changes the length of the text between a keyword and a number,
// so these (and only these) can appear on a rescan; AMD-035.
func keywordOnly(d Detection) bool {
	return d.Class == PCICVV || d.Class == PCIExpiry ||
		(d.Class == GOVUSSSN && d.Conf == confSSNKw) || (d.Class == FINUSRouting && d.Conf == confABAKw)
}

// Idempotence: scanning already-redacted output yields no new detection of a class that was
// redacted. (A client resends the redacted text on its next turn.) The one stated exception is a
// keyword-only detection whose keyword the redaction moved into range: over-redaction, never a
// value left in clear.
func TestPropertyRedactionIsIdempotent(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		text := []byte(genText(t, "text"))
		out, classes := redactLikeProduction(text)
		var d Detector
		for _, x := range d.Detect(out) {
			if x.Conf >= 50 && classes[x.Class] && !keywordOnly(x) {
				t.Fatalf("text %q\n redacted %q\n re-detected %v %q (conf %d)", text, out, x.Class, out[x.Start:x.End], x.Conf)
			}
		}
	})
}

// ... and the exception cannot run away: redacting what was redacted settles after at most two
// further passes (without the label rule each pass could redact the next number along).
func TestPropertyRepeatedRedactionConverges(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		text := []byte(genText(t, "text"))
		cur := text
		for pass := 0; pass < 3; pass++ {
			next, _ := redactLikeProduction(cur)
			if bytes.Equal(next, cur) {
				return
			}
			cur = next
		}
		if next, _ := redactLikeProduction(cur); !bytes.Equal(next, cur) {
			t.Fatalf("still changing after three passes: %q -> %q -> %q", text, cur, next)
		}
	})
}

// A label is not a keyword: a number after "[REDACTED:PCI.CVV]" is not a CVV because of it.
func TestRedactionLabelIsNotKeywordContext(t *testing.T) {
	var d Detector
	for _, s := range []string{
		"[REDACTED:PCI.CVV] 1111", "[REDACTED:PCI.EXPIRY] 08/27", "[REDACTED:GOV.US_SSN] 123456789",
		"[REDACTED:FIN.US_ROUTING] 021000021", "x [REDACTED:PCI.CVV]" + strings.Repeat(" ", 55) + "737",
	} {
		for _, x := range d.Detect([]byte(s)) {
			if keywordOnly(x) {
				t.Errorf("%q: the label acted as a keyword for %v %q", s, x.Class, s[x.Start:x.End])
			}
		}
	}
	// ordinary text that merely looks similar still counts
	for _, s := range []string{"cvv 737", "[CVV] 737", "cvv: [x] 737"} {
		if len(d.Detect([]byte(s))) == 0 {
			t.Errorf("%q: a real keyword stopped counting", s)
		}
	}
}

// Monotonicity: irrelevant text around a span cannot remove the detection. "Irrelevant" means
// separated from it by a line break and made of lower-case words and punctuation (no digits and
// nothing that opens a secret): such text may add keyword context, so confidence may rise.
func TestPropertyIrrelevantContextNeverRemovesADetection(t *testing.T) {
	pad := rapid.StringMatching(`([a-f]{0,9}[ ,.!?;]){0,12}`)
	rapid.Check(t, func(t *rapid.T) {
		core := []byte(genText(t, "core"))
		before := pad.Draw(t, "before") + "\n"
		after := "\n" + pad.Draw(t, "after")
		var d Detector
		alone := append([]Detection(nil), d.Detect(core)...)
		padded := d.Detect([]byte(before + string(core) + after))
		for _, x := range alone {
			s, e := x.Start+len(before), x.End+len(before)
			ok := false
			for _, y := range padded {
				if y.Start <= s && y.End >= e && y.Conf >= x.Conf {
					ok = true
					break
				}
			}
			if !ok {
				t.Fatalf("core %q: %v %q (conf %d) is lost with context %q ... %q\n padded: %+v", core, x.Class, core[x.Start:x.End], x.Conf, before, after, padded)
			}
		}
	})
}
