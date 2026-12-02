package detect

import (
	"testing"
	"unicode/utf8"
)

// FuzzNormalizer checks the offset map of the tokenizer (WP3.2): token spans are in order, never empty, begin
// on character boundaries, and together cover the text exactly, so any detection can be mapped back to
// original byte offsets and a rewrite touches only the bytes it should.
func FuzzNormalizer(f *testing.F) {
	for _, s := range []string{"4111 1111 1111 1111", "4​1​1 1", "４１１１", "AKIAΑBC", "é", "\xff\xfe", "a-b‐c", "", "٠١"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		toks := tokenize(nil, text, true)
		pos := int32(0)
		for i, tk := range toks {
			if tk.kind == kEnd {
				t.Fatalf("final text produced an end sentinel at token %d", i)
			}
			if tk.s != pos {
				t.Fatalf("token %d starts at %d, expected %d (gap or overlap) in %q", i, tk.s, pos, text)
			}
			if tk.e <= tk.s || int(tk.e) > len(text) {
				t.Fatalf("token %d has a bad span [%d,%d) in a %d-byte text", i, tk.s, tk.e, len(text))
			}
			if utf8.Valid(text) && int(tk.s) < len(text) && !utf8.RuneStart(text[tk.s]) {
				t.Fatalf("token %d starts inside a character", i)
			}
			pos = tk.e
		}
		if int(pos) != len(text) {
			t.Fatalf("the tokens cover %d of %d bytes", pos, len(text))
		}
		// not final: the same prefix of tokens, and any trailing partial character is an end sentinel
		if len(text) > 0 {
			part := tokenize(nil, text[:len(text)-1], false)
			for i, tk := range part {
				if tk.kind == kEnd {
					if i != len(part)-1 {
						t.Fatalf("an end sentinel in the middle")
					}
					continue
				}
				if i < len(toks) && tk.s != toks[i].s {
					t.Fatalf("a shorter prefix tokenizes differently at token %d", i)
				}
			}
		}
	})
}
