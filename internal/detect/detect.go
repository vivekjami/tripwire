package detect

// ringKeep is how many original bytes are remembered before the current text
// for keyword context (it equals the keyword window).
const ringKeep = ctxWindow

// privateKeyConf is the confidence reported for a recognised private-key block.
const privateKeyConf = 98

// Detector scans whole texts (request path, tests, the reference oracle).
// Not safe for concurrent use; create one per goroutine.
type Detector struct {
	sc T1
	// Stages, when set, run over the whole text after T1 (WP3.1/3.2); their spans are merged in.
	Stages []StageScanner
	buf    []Detection
}

// Detect returns every detection in text, in order, as if the entire text were
// available at once. It is the semantic reference for the streaming scanner.
// PanicInjector, when set (tests only), is called with every text a Detector scans, so a test can
// make the detector panic on chosen input and prove the failure semantics.
var PanicInjector func(text []byte)

func (d *Detector) Detect(text []byte) []Detection {
	if PanicInjector != nil {
		PanicInjector(text)
	}
	out := d.detectT1(text)
	if len(d.Stages) > 0 {
		d.buf = DetectStages(text, out, d.Stages, d.buf)
		return d.buf
	}
	return out
}

func (d *Detector) detectT1(text []byte) []Detection {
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
