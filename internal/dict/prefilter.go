package dict

// Prefilter is a Bloom filter over the first four bytes of every term. A term can only occur in a text that
// contains its first four bytes, so a window with none of them cannot contain any term and the (much
// slower) automaton need not run over it. It is a performance device, never a source of results: a false
// positive only costs a scan.
//
// It needs every term to be at least four bytes long; Build returns nil otherwise and callers scan always.
type Prefilter struct {
	bits []uint64
	mask uint32
	fold bool
}

const prefilterGram = 4

// NewPrefilter builds a prefilter for terms, or returns nil when a term is shorter than four bytes.
func NewPrefilter(terms []Term, fold bool) *Prefilter {
	for _, t := range terms {
		if len(t.Text) < prefilterGram {
			return nil
		}
	}
	// Two hash functions need a sparse filter to be selective: about 2,048 bits per term keeps the
	// false-positive rate per four-byte gram near 1e-7 for a few thousand terms, so a 64 KiB window of
	// prose without a term passes in microseconds. The filter grows linearly with the dictionary, so it is
	// refused above 20,000 terms (a million-term dictionary would need hundreds of megabytes).
	if len(terms) > 20000 {
		return nil
	}
	n := 1 << 16
	for n < len(terms)*2048 {
		n <<= 1
	}
	p := &Prefilter{bits: make([]uint64, n/64), mask: uint32(n - 1), fold: fold}
	for _, t := range terms {
		var g [prefilterGram]byte
		for i := 0; i < prefilterGram; i++ {
			g[i] = t.Text[i]
			if fold {
				g[i] = lowerASCII(g[i])
			}
		}
		p.set(gramKey(g[0], g[1], g[2], g[3]))
	}
	return p
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 32
	}
	return b
}

func gramKey(a, b, c, d byte) uint32 { return uint32(a) | uint32(b)<<8 | uint32(c)<<16 | uint32(d)<<24 }

func (p *Prefilter) h1(k uint32) uint32 { return (k * 2654435761) >> 7 & p.mask }
func (p *Prefilter) h2(k uint32) uint32 { return (k*2246822519 + 0x9e3779b9) >> 11 & p.mask }

func (p *Prefilter) set(k uint32) {
	for _, h := range [2]uint32{p.h1(k), p.h2(k)} {
		p.bits[h/64] |= 1 << (h % 64)
	}
}

func (p *Prefilter) has(k uint32) bool {
	h1, h2 := p.h1(k), p.h2(k)
	return p.bits[h1/64]&(1<<(h1%64)) != 0 && p.bits[h2/64]&(1<<(h2%64)) != 0
}

// MayMatch reports whether w might contain a term. False is certain: no term occurs in w. The last three
// bytes of w can begin a term whose first four bytes are not all present yet; the caller handles them.
func (p *Prefilter) MayMatch(w []byte) bool {
	if len(w) < prefilterGram {
		return false
	}
	for i := 0; i+prefilterGram <= len(w); i++ {
		a, b, c, d := w[i], w[i+1], w[i+2], w[i+3]
		if p.fold {
			a, b, c, d = lowerASCII(a), lowerASCII(b), lowerASCII(c), lowerASCII(d)
		}
		if p.has(gramKey(a, b, c, d)) {
			return true
		}
	}
	return false
}
