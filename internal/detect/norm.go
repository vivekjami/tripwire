package detect

import "unicode/utf8"

// Token kinds (see doc.go, "Tokens").
const (
	kOther uint8 = iota
	kDigit
	kSep
	kLetter
	kSkip
	kEnd // sentinel: an incomplete UTF-8 sequence ends the text (only when not final)
)

// maxSkips is how many consecutive Skip tokens stay transparent; the next one is
// an Other token, which breaks every candidate.
const maxSkips = 8

// tok is one normalized token.
type tok struct {
	s, e int32 // byte span in the pending text
	kind uint8
	ch   byte // ASCII byte (digits folded to '0'-'9', Sep normalized); 0 for non-ASCII
	alt  byte // like ch, but confusable letters map to their ASCII lookalike (prefix matching only)
}

func isSkipRune(r rune) bool {
	switch r {
	case 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD:
		return true
	}
	return false
}

// foldDigit returns the digit value of a non-ASCII digit rune.
func foldDigit(r rune) (int, bool) {
	switch {
	case r >= 0xFF10 && r <= 0xFF19:
		return int(r - 0xFF10), true
	case r >= 0x0660 && r <= 0x0669:
		return int(r - 0x0660), true
	case r >= 0x06F0 && r <= 0x06F9:
		return int(r - 0x06F0), true
	case r >= 0x0966 && r <= 0x096F:
		return int(r - 0x0966), true
	}
	return 0, false
}

// sepRune normalizes a non-ASCII separator rune.
func sepRune(r rune) (byte, bool) {
	switch r {
	case 0x00A0:
		return ' ', true
	case 0x2010, 0x2011:
		return '-', true
	}
	return 0, false
}

// confusable maps visually identical Cyrillic and Greek capitals/lowercase to
// ASCII. It is applied ONLY to the input of prefix-literal matching (the output
// text is never altered), so a homoglyph in "АKIA..." cannot hide a key.
func confusable(r rune) byte {
	switch r {
	// Cyrillic
	case 0x0410:
		return 'A'
	case 0x0412:
		return 'B'
	case 0x0415:
		return 'E'
	case 0x041A:
		return 'K'
	case 0x041C:
		return 'M'
	case 0x041D:
		return 'H'
	case 0x041E:
		return 'O'
	case 0x0420:
		return 'P'
	case 0x0421:
		return 'C'
	case 0x0422:
		return 'T'
	case 0x0425:
		return 'X'
	case 0x0430:
		return 'a'
	case 0x0435:
		return 'e'
	case 0x043E:
		return 'o'
	case 0x0440:
		return 'p'
	case 0x0441:
		return 'c'
	case 0x0445:
		return 'x'
	case 0x0456:
		return 'i'
	// Greek
	case 0x0391:
		return 'A'
	case 0x0392:
		return 'B'
	case 0x0395:
		return 'E'
	case 0x0396:
		return 'Z'
	case 0x0397:
		return 'H'
	case 0x0399:
		return 'I'
	case 0x039A:
		return 'K'
	case 0x039C:
		return 'M'
	case 0x039D:
		return 'N'
	case 0x039F:
		return 'O'
	case 0x03A1:
		return 'P'
	case 0x03A4:
		return 'T'
	case 0x03A7:
		return 'X'
	case 0x03BF:
		return 'o'
	}
	return 0
}

var asciiKind = func() (t [128]uint8) {
	for c := 0; c < 128; c++ {
		switch {
		case c >= '0' && c <= '9':
			t[c] = kDigit
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			t[c] = kLetter
		case c == ' ' || c == '-' || c == '.' || c == '/':
			t[c] = kSep
		default:
			t[c] = kOther
		}
	}
	return
}()

// tokenize converts text into tokens, appending to dst[:0]. When final is false
// and the text ends inside a UTF-8 sequence, a kEnd sentinel marks where it
// begins. It returns the tokens.
func tokenize(dst []tok, text []byte, final bool) []tok {
	dst = dst[:0]
	skips := 0
	for i := 0; i < len(text); {
		c := text[i]
		if c < utf8.RuneSelf {
			k := asciiKind[c]
			t := tok{s: int32(i), e: int32(i + 1), kind: k, ch: c, alt: c}
			dst = append(dst, t)
			skips = 0
			i++
			continue
		}
		if !final && !utf8.FullRune(text[i:]) {
			dst = append(dst, tok{s: int32(i), e: int32(len(text)), kind: kEnd})
			return dst
		}
		r, n := utf8.DecodeRune(text[i:])
		t := tok{s: int32(i), e: int32(i + n), kind: kOther}
		switch {
		case r == utf8.RuneError && n == 1: // invalid byte
		case isSkipRune(r):
			skips++
			if skips > maxSkips {
				skips = 0 // the 9th consecutive Skip is a hard break (Other)
			} else {
				t.kind = kSkip
			}
			dst = append(dst, t)
			i += n
			continue
		default:
			if v, ok := foldDigit(r); ok {
				t.kind, t.ch, t.alt = kDigit, byte('0'+v), byte('0'+v)
			} else if sc, ok := sepRune(r); ok {
				t.kind, t.ch, t.alt = kSep, sc, sc
			} else if a := confusable(r); a != 0 {
				t.alt = a
			}
		}
		skips = 0
		dst = append(dst, t)
		i += n
	}
	return dst
}
