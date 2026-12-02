package detect

import (
	"encoding/base64"
)

// DecodeScan finds values hidden behind base64 or percent-encoding (WP3.2): a candidate token is
// decoded (at most two levels, at most 4 KiB), the decoded text is scanned with T1 (and the
// keyword-secret rules), and a detection there redacts the WHOLE encoded token. The offset map is
// therefore trivial (decoded offsets never leak into the output), and it cannot be monotone-broken.
//
// Hold-back: the trailing run of token bytes is held until a delimiter ends it (up to 4 KiB), so a
// word is held for as long as it is open; enable the stage only where that cost is acceptable.
type DecodeScan struct {
	det Detector
	t3  T3
	buf []byte
	dec []byte
}

var _ StageScanner = (*DecodeScan)(nil)

const (
	decodeMaxRun   = 4096
	decodeMaxOut   = 4096
	decodeMinB64   = 24
	decodeMaxDepth = 2
)

func isTokenByte(c byte) bool {
	return isAlnum(c) || c == '+' || c == '/' || c == '_' || c == '-' || c == '%' || c == '.' || c == '~'
}

// Scan implements StageScanner.
func (d *DecodeScan) Scan(prefix, w []byte, final bool) ([]Span, int) {
	d.buf = append(append(d.buf[:0], prefix...), w...)
	b, off := d.buf, len(prefix)
	safe := len(b)
	var spans []Span
	for i := off; i < len(b); {
		if !isTokenByte(b[i]) || i > 0 && isTokenByte(b[i-1]) {
			i++
			continue
		}
		e := i
		for e < len(b) && isTokenByte(b[e]) && e-i <= decodeMaxRun {
			e++
		}
		for k := 0; k < 2 && e < len(b) && b[e] == '='; k++ { // base64 padding belongs to the token
			e++
		}
		if e-i > decodeMaxRun {
			for e < len(b) && isTokenByte(b[e]) { // too long to be a candidate: skip the whole run
				e++
			}
			i = e
			continue
		}
		if e == len(b) && !final {
			if i < safe {
				safe = i
			}
			break
		}
		if cl, conf, ok := d.examine(b[i:e]); ok {
			spans = append(spans, Span{Class: cl, Start: i, End: e, Conf: conf})
		}
		i = e
	}
	for i := range spans {
		spans[i].Start -= off
		spans[i].End -= off
	}
	return spans, safe - off
}

// examine decodes token up to the depth limit and reports the first strong detection inside.
func (d *DecodeScan) examine(tok []byte) (Class, uint8, bool) {
	cur := tok
	for depth := 0; depth < decodeMaxDepth; depth++ {
		next, ok := d.decodeOnce(cur, depth)
		if !ok {
			return 0, 0, false
		}
		if cl, conf, hit := d.scanDecoded(next); hit {
			return cl, conf, true
		}
		cur = append([]byte(nil), next...) // a second level starts from this level's text
	}
	return 0, 0, false
}

func (d *DecodeScan) decodeOnce(tok []byte, depth int) ([]byte, bool) {
	out := d.dec[:0]
	defer func() { d.dec = out[:0] }()
	if pct := countPercent(tok); pct >= 1 {
		for i := 0; i < len(tok); i++ {
			if tok[i] == '%' && i+2 < len(tok) && hexVal(tok[i+1]) >= 0 && hexVal(tok[i+2]) >= 0 {
				out = append(out, byte(hexVal(tok[i+1])<<4|hexVal(tok[i+2])))
				i += 2
				continue
			}
			out = append(out, tok[i])
		}
		return d.keep(out)
	}
	if len(tok) < decodeMinB64 {
		return nil, false
	}
	s := tok
	for len(s) > 0 && s[len(s)-1] == '=' {
		s = s[:len(s)-1]
	}
	if len(s)%4 == 1 || len(s) > decodeMaxOut*4/3+4 {
		return nil, false
	}
	enc := base64.RawStdEncoding
	for _, c := range s {
		if c == '-' || c == '_' {
			enc = base64.RawURLEncoding
			break
		}
	}
	n := enc.DecodedLen(len(s))
	if cap(out) < n {
		out = make([]byte, n)
	}
	out = out[:n]
	m, err := enc.Decode(out, s)
	if err != nil {
		return nil, false
	}
	out = out[:m]
	return d.keep(out)
}

// keep accepts decoded bytes only if they are small and look like text.
func (d *DecodeScan) keep(p []byte) ([]byte, bool) {
	if len(p) == 0 || len(p) > decodeMaxOut {
		return nil, false
	}
	printable := 0
	for _, c := range p {
		if c >= 0x20 && c < 0x7f || c == '\t' || c == '\n' || c == '\r' {
			printable++
		}
	}
	if printable*10 < len(p)*9 {
		return nil, false
	}
	return p, true
}

// scanDecoded returns the class and confidence of the first strong detection in decoded text. The
// confidence is the inner one less 3: a value found behind an encoding is slightly less certain.
func (d *DecodeScan) scanDecoded(p []byte) (Class, uint8, bool) {
	for _, x := range d.det.Detect(p) {
		if x.Conf >= 80 && !x.KeywordOnly() {
			return x.Class, x.Conf - 3, true
		}
	}
	d.t3.Opt = T3Options{NoEmail: true, NoPhone: true, NoINPAN: true}
	spans, _ := d.t3.Scan(nil, p, true)
	for _, x := range spans {
		if x.Class == SecretURLCred || x.Class == SecretGeneric || x.Class == SecretAWSSecret {
			return x.Class, x.Conf - 3, true
		}
	}
	return 0, 0, false
}

func countPercent(b []byte) int {
	n := 0
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && hexVal(b[i+1]) >= 0 && hexVal(b[i+2]) >= 0 {
			n++
			i += 2
		}
	}
	return n
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}
