package inspect

import (
	"bytes"
	"encoding/base64"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/vivekjami/tripwire/internal/jsonscan"
)

func randomBase64(r *rand.Rand, magic string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	copy(b, magic)
	return base64.StdEncoding.EncodeToString(b)
}

func redactDoc(t testing.TB, doc []byte, skipB64 bool) (out []byte, detections int) {
	t.Helper()
	var sc jsonscan.Scanner
	sc.Init(jsonscan.DefaultLimits())
	if _, err := sc.ScanAll(doc); err != nil {
		t.Fatal(err)
	}
	var d Doc
	res := d.Inspect(doc, sc.Locs, DocParams{Decider: labelDecider(50), SkipBase64: skipB64})
	out, err := jsonscan.Splice(nil, doc, res.Edits)
	if err != nil {
		t.Fatal(err)
	}
	return out, res.Stats.Detections
}

// A binary payload must come out byte for byte: "redacting" an image corrupts it. Before this
// rule, 381 of 400 random 1 MiB blobs contained a spurious CVV.
func TestBinaryPayloadsAreNotCorrupted(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 7))
	for _, magic := range []string{"\x89PNG\r\n\x1a\n", "\xff\xd8\xff\xe0", "GIF89a", "RIFF0000WEBPVP8 ", "RIFF0000WAVEfmt ", "ID3\x04", "%PDF-1.7", "OggS", "\x00\x00\x00\x18ftypmp42"} {
		for i := 0; i < 8; i++ {
			b64 := randomBase64(r, magic, 256<<10)
			for _, s := range []string{b64, "data:image/png;base64," + b64} {
				doc := []byte(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":` + jstr(s) + `}}]}]}`)
				out, n := redactDoc(t, doc, false)
				if n != 0 || !bytes.Equal(out, doc) {
					t.Fatalf("magic %q: %d detections, payload altered=%v", magic, n, !bytes.Equal(out, doc))
				}
				// escaped slashes, as some serializers write them
				esc := bytes.ReplaceAll(doc, []byte("/"), []byte(`\/`))
				if out, n := redactDoc(t, esc, false); n != 0 || !bytes.Equal(out, esc) {
					t.Fatalf("magic %q with escaped slashes: %d detections", magic, n)
				}
			}
		}
	}
}

// Opaque blobs with no known signature are still inspected, but keyword-only classes are ignored
// inside them.
func TestOpaqueBlobsDoNotProduceKeywordNoise(t *testing.T) {
	r := rand.New(rand.NewPCG(8, 8))
	total := 0
	for i := 0; i < 300; i++ {
		blob := randomBase64(r, "gAAAAA", 8<<10)
		_, n := redactDoc(t, []byte(`{"encrypted_content":`+jstr(blob)+`,"args":`+jstr(`{"file":"`+blob+`"}`)+`}`), false)
		total += n
	}
	if total > 2 {
		t.Fatalf("%d detections in 600 opaque blobs of 11 KB", total)
	}
}

// The rules must not become a way to hide text: anything that is not a long signed base64 string
// is inspected exactly as before.
func TestOpaqueRulesDoNotHideText(t *testing.T) {
	pad := strings.Repeat("A", 300)
	for name, s := range map[string]string{
		"data url without a signature":   "data:text/plain;base64," + pad + "/AKIAIOSFODNN7EXAMPLE",
		"fake media type, plain key":     "data:image/png;base64, AKIAIOSFODNN7EXAMPLE " + pad,
		"signature then spaces and text": "iVBORw0KGgo" + pad + " card 4111 1111 1111 1111",
		"short signed string":            "iVBORw0KGgo/AKIAIOSFODNN7EXAMPLE",
		"prose after a blob":             pad + " cvv 737 and 4111111111111111",
		"key inside an unsigned blob":    pad + "+AKIAIOSFODNN7EXAMPLE+" + pad,
	} {
		out, n := redactDoc(t, []byte(`{"v":`+jstr(s)+`}`), false)
		if n == 0 {
			t.Errorf("%s: nothing detected: %.120s", name, out)
		}
	}
}

func TestBinaryAudioEventsPassUnchanged(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 9))
	insp := newResp(EmptyDelta, nil)
	var events [][]byte
	for i := 0; i < 200; i++ {
		events = append(events, []byte(`{"type":"response.output_audio.delta","sequence_number":1,"delta":"`+randomBase64(r, "", 180)+`"}`))
	}
	outs, v := runResp(t, insp, events)
	if v.Blocked {
		t.Fatal(v)
	}
	for i, o := range outs {
		if o.kind != Verbatim {
			t.Fatalf("audio event %d was rewritten: %s", i, o.data)
		}
	}
}
