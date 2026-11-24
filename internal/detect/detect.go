package detect

// ringKeep is how many original bytes are remembered before the current text
// for keyword context (it equals the keyword window).
const ringKeep = ctxWindow

// appendRing appends tail bytes of p to ring keeping only the last ringKeep.
func appendRing(ring, p []byte) []byte {
	if len(p) >= ringKeep {
		return append(ring[:0], p[len(p)-ringKeep:]...)
	}
	if len(ring)+len(p) > ringKeep {
		drop := len(ring) + len(p) - ringKeep
		ring = append(ring[:0], ring[drop:]...)
	}
	return append(ring, p...)
}

// privateKeyConf is the confidence reported for a recognised private-key block.
const privateKeyConf = 98

// Detector scans whole texts (request path, tests, the reference oracle).
// Not safe for concurrent use; create one per goroutine.
type Detector struct{ sc scanner }

// Detect returns every detection in text, in order, as if the entire text were
// available at once. It is the semantic reference for the streaming scanner.
func (d *Detector) Detect(text []byte) []Detection {
	var out []Detection
	var ring []byte
	pa := false
	pos := 0
	for pos <= len(text) {
		d.sc.scan(text[pos:], ring, true, pa, false)
		for _, x := range d.sc.dets {
			x.Start += pos
			x.End += pos
			out = append(out, x)
		}
		if d.sc.pem == nil {
			return out
		}
		p := *d.sc.pem
		end, _ := PEMBlockEnd(text[pos:], p.hdrEnd)
		out = append(out, Detection{Class: SecretPrivateKey, Start: pos + p.start, End: pos + end, Conf: privateKeyConf})
		next := pos + end
		ring = appendRing(ring[:0], text[max(0, next-ringKeep):next])
		pos, pa = next, false
		if pos == len(text) {
			return out
		}
	}
	return out
}
