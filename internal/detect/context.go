package detect

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 32
	}
	return b
}

func isLetterByte(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

// hasKeyword reports whether any keyword occurs in w (case-insensitive, ASCII)
// with a non-letter (or the window edge) on both sides.
func hasKeyword(w []byte, kws []string) bool {
	for _, kw := range kws {
		n := len(kw)
		for p := 0; p+n <= len(w); p++ {
			if p > 0 && isLetterByte(w[p-1]) && isLetterByte(kw[0]) {
				continue
			}
			ok := true
			for k := 0; k < n; k++ {
				if lowerASCII(w[p+k]) != kw[k] {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			if p+n < len(w) && isLetterByte(w[p+n]) && isLetterByte(kw[n-1]) {
				continue
			}
			return true
		}
	}
	return false
}

// window assembles the last ctxWindow original bytes before offset s of
// pending, drawing on ring (the original bytes that precede pending).
func window(buf *[ctxWindow]byte, ring, pending []byte, s int) []byte {
	if s >= ctxWindow {
		return pending[s-ctxWindow : s]
	}
	need := ctxWindow - s // bytes wanted from the ring
	if need > len(ring) {
		need = len(ring)
	}
	n := copy(buf[:], ring[len(ring)-need:])
	n += copy(buf[n:], pending[:s])
	return buf[:n]
}

// letterMask has bit (c-'a') set for every ASCII letter c (any case) in w.
func letterMask(w []byte) (m uint32) {
	for _, b := range w {
		if b|0x20 >= 'a' && b|0x20 <= 'z' {
			m |= 1 << (b | 0x20 - 'a')
		}
	}
	return
}

// kwEntry is a keyword with the letters it needs.
type kwEntry struct {
	word string
	mask uint32
}

type kwSet []kwEntry

func mkKwSet(words []string) kwSet {
	s := make(kwSet, len(words))
	for i, w := range words {
		s[i] = kwEntry{word: w, mask: letterMask([]byte(w))}
	}
	return s
}

var (
	fastPAN     = mkKwSet(kwPAN)
	fastSSN     = mkKwSet(kwSSN)
	fastABA     = mkKwSet(kwABA)
	fastAadhaar = mkKwSet(kwAadhaar)
	fastCVV     = mkKwSet(kwCVV)
	fastExpiry  = mkKwSet(kwExpiry)
)

// hasKeywordFast is hasKeyword with a letter-presence pre-filter: a keyword can
// only occur if every letter it contains occurs in the window. wmask must be
// letterMask(w).
func hasKeywordFast(w []byte, wmask uint32, set kwSet) bool {
	for _, k := range set {
		if k.mask&^wmask != 0 {
			continue
		}
		if hasKeyword(w, []string{k.word}) {
			return true
		}
	}
	return false
}
