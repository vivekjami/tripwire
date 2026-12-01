package detect

// ringKeep is how many original bytes are remembered before the current text
// for keyword context (it equals the keyword window).
const ringKeep = ctxWindow

// privateKeyConf is the confidence reported for a recognised private-key block.
const privateKeyConf = 98

// Detector scans whole texts (request path, tests, the reference oracle).
// Not safe for concurrent use; create one per goroutine.
type Detector struct{ sc T1 }

// Detect returns every detection in text, in order, as if the entire text were
// available at once. It is the semantic reference for the streaming scanner.
func (d *Detector) Detect(text []byte) []Detection {
	var out []Detection
	d.sc.Restore(State{})
	pos := 0
	for pos <= len(text) {
		done, safe := d.sc.Feed(text[pos:], true)
		for _, x := range done {
			x.Start += pos
			x.End += pos
			out = append(out, x)
		}
		hdr, ok := d.sc.Header()
		if !ok {
			return out
		}
		end, _ := PEMBlockEnd(text[pos:], safe+hdr)
		out = append(out, Detection{Class: SecretPrivateKey, Start: pos + safe, End: pos + end, Conf: privateKeyConf})
		next := pos + end
		d.sc.Restore(State{})
		d.sc.Skip(text[max(0, next-ringKeep):next])
		pos = next
		if pos == len(text) {
			return out
		}
	}
	return out
}
