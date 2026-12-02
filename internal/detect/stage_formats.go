package detect

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Format is one vendor secret format loaded from a data file: a literal prefix followed by a body
// drawn from a character set. Formats are data, so a new vendor token shape needs no code change.
type Format struct {
	Class    Class
	Prefix   string
	Charset  string // "alnum", "hex", "b64url", "any" (non-space, non-quote)
	Min, Max int    // body length bounds
	Conf     uint8
}

// ParseFormats reads a formats file. One format per line:
//
//	CLASS  prefix  charset  min  max  [conf]
//
// Fields are separated by blanks; '#' starts a comment. CLASS is a class name such as SECRET.GENERIC.
func ParseFormats(r io.Reader) ([]Format, error) {
	var out []Format
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 5 || len(f) > 6 {
			return nil, fmt.Errorf("line %d: want CLASS prefix charset min max [conf]", n)
		}
		cl, ok := ClassByName(f[0])
		if !ok {
			return nil, fmt.Errorf("line %d: unknown class %q", n, f[0])
		}
		if len(f[1]) < 2 || len(f[1]) > 32 {
			return nil, fmt.Errorf("line %d: prefix must be 2..32 bytes", n)
		}
		switch f[2] {
		case "alnum", "hex", "b64url", "any":
		default:
			return nil, fmt.Errorf("line %d: unknown charset %q", n, f[2])
		}
		lo, e1 := strconv.Atoi(f[3])
		hi, e2 := strconv.Atoi(f[4])
		if e1 != nil || e2 != nil || lo < 1 || hi < lo || hi > 512 {
			return nil, fmt.Errorf("line %d: bad length bounds", n)
		}
		conf := uint8(90)
		if len(f) == 6 {
			c, err := strconv.Atoi(f[5])
			if err != nil || c < 1 || c > 100 {
				return nil, fmt.Errorf("line %d: bad confidence", n)
			}
			conf = uint8(c)
		}
		out = append(out, Format{Class: cl, Prefix: f[1], Charset: f[2], Min: lo, Max: hi, Conf: conf})
	}
	return out, sc.Err()
}

// FormatScan finds secrets by their vendor format.
type FormatScan struct {
	Formats []Format
	buf     []byte
}

var _ StageScanner = (*FormatScan)(nil)

func inCharset(cs string, c byte) bool {
	switch cs {
	case "hex":
		return isDig(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
	case "b64url":
		return isAlnum(c) || c == '-' || c == '_'
	case "alnum":
		return isAlnum(c)
	}
	return c > ' ' && c != '"' && c != '\'' && c != '`' && c < 0x7f
}

// Scan implements StageScanner. A format only matches at a token boundary (the byte before the
// prefix is not alphanumeric). The trailing partial prefix or open body is held.
func (s *FormatScan) Scan(prefix, w []byte, final bool) ([]Span, int) {
	s.buf = append(append(s.buf[:0], prefix...), w...)
	b, off := s.buf, len(prefix)
	safe := len(b)
	var spans []Span
	for i := off; i < len(b); i++ {
		if i > 0 && isAlnum(b[i-1]) {
			continue
		}
		for fi := range s.Formats {
			f := &s.Formats[fi]
			rest := b[i:]
			if len(rest) < len(f.Prefix) {
				// the window may end inside the prefix: hold it
				if !final && string(rest) == f.Prefix[:len(rest)] && i < safe {
					safe = i
				}
				continue
			}
			if string(rest[:len(f.Prefix)]) != f.Prefix {
				continue
			}
			j := i + len(f.Prefix)
			for j < len(b) && j-i-len(f.Prefix) < f.Max && inCharset(f.Charset, b[j]) {
				j++
			}
			body := j - i - len(f.Prefix)
			open := j == len(b) && body < f.Max
			if open && !final {
				if i < safe {
					safe = i
				}
				continue
			}
			if body >= f.Min && (j == len(b) || body == f.Max || !inCharset(f.Charset, b[j])) {
				spans = append(spans, Span{Class: f.Class, Start: i, End: j, Conf: f.Conf})
			}
		}
	}
	out, sf := finishSpans(spans, off, safe, final)
	return out, sf
}
