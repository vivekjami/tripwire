package detect

import (
	"encoding/base64"
	"math/rand"
	"net/url"
	"strings"
	"testing"
)

func decRun(text string, cuts []int) string {
	b, _ := runStage(&DecodeScan{}, []byte(text), cuts)
	return string(b)
}

func TestDecodeFindsHiddenValues(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	pos := []struct{ name, text, hidden string }{
		{"base64 AWS key", "blob " + b64("creds AKIAIOSFODNN7EXAMPLE end") + " done", "creds AKIAIOSFODNN7EXAMPLE end"},
		{"base64 card", "x=" + b64("4111 1111 1111 1111 exp") + "&y=1", "4111"},
		{"base64url token", "t " + base64.RawURLEncoding.EncodeToString([]byte("password=Hunter2!x and more text here")) + " .", "password"},
		{"percent card", "q=" + url.PathEscape("card 4111111111111111 now") + " ok", "4111"},
		{"percent key", "u=%41%4B%49%41%49%4F%53%46%4F%44%4E%4E%37%45%58%41%4D%50%4C%45 z", "AKIA"},
		{"double base64", "d " + b64(b64("key AKIAIOSFODNN7EXAMPLE here ok")) + " .", "AKIA"},
	}
	for _, c := range pos {
		out := decRun(c.text, nil)
		if !strings.Contains(out, "[REDACTED:") {
			t.Errorf("%s: not detected: %q", c.name, out)
			continue
		}
		if strings.Contains(out, "==") && strings.Contains(c.text, b64("4111 1111 1111 1111 exp")) && strings.Contains(out, b64("4111 1111 1111 1111 exp")[:12]) {
			t.Errorf("%s: encoded token survived: %q", c.name, out)
		}
	}
}

func TestDecodeLeavesOrdinaryTextAlone(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	img := make([]byte, 3000)
	r.Read(img)
	for _, s := range []string{
		"the extraordinarily long word antidisestablishmentarianism and others", "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 end",
		"image " + base64.StdEncoding.EncodeToString(img) + " end", "uuid 123e4567-e89b-12d3-a456-426614174000 ok",
		"path /usr/local/lib/python3.11/site-packages/numpy/core/__init__.py", "100%25 sure 50%25 off 20%25 more",
		"hello " + base64.StdEncoding.EncodeToString([]byte("a perfectly ordinary sentence about the weather")) + " bye",
	} {
		if out := decRun(s, nil); out != s {
			t.Errorf("false positive: %q -> %q", s, out)
		}
	}
}

func TestDecodeIsSplitInvariant(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("note AKIAIOSFODNN7EXAMPLE end of note"))
	text := "start " + b64 + " mid q=" + url.PathEscape("pan 4111111111111111") + " tail words here"
	want := decRun(text, nil)
	if strings.Count(want, "[REDACTED:") != 2 {
		t.Fatalf("expected two redactions: %s", want)
	}
	for c := 1; c < len(text); c++ {
		if got := decRun(text, []int{c}); got != want {
			t.Fatalf("cut %d:\n got %s\nwant %s", c, got, want)
		}
	}
	var cuts []int
	for c := 1; c < len(text); c++ {
		cuts = append(cuts, c)
	}
	if got := decRun(text, cuts); got != want {
		t.Fatalf("bytewise:\n got %s\nwant %s", got, want)
	}
}

func FuzzDecodeStage(f *testing.F) {
	f.Add("x "+base64.StdEncoding.EncodeToString([]byte("key AKIAIOSFODNN7EXAMPLE"))+" y", 7)
	f.Add("q=%41%4B%49%41%49%4F%53%46%4F%44%4E%4E%37%45%58%41%4D%50%4C%45", 11)
	f.Fuzz(func(t *testing.T, text string, cut int) {
		if len(text) > 8192 || len(text) < 2 {
			return
		}
		if cut < 0 {
			cut = -cut
		}
		want := decRun(text, nil)
		if got := decRun(text, []int{1 + cut%(len(text)-1)}); got != want {
			t.Fatalf("split changed output:\n got %q\nwant %q", got, want)
		}
	})
}
