package inspect

import (
	"bytes"

	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/dict"
	"github.com/vivekjami/tripwire/internal/jsonscan"
)

// Text kinds for the cache key and rendering.
const (
	DocText uint8 = 1 // any string value
	DocArgs uint8 = 2 // a tool-call "arguments" string (JSON inside a string)
)

const minDetectable = 5

// DocParams configures one document inspection.
type DocParams struct {
	Tenant     string
	Ver        uint32 // detector bundle version (part of the cache key)
	Cache      *Cache // nil disables caching
	Decider    detect.Decider
	MaxMatches int
	// SkipBase64 skips every purely base64 string, whatever its length: for events the protocol
	// defines as carrying binary data (audio and partial-image deltas).
	SkipBase64 bool
	// Leaves, in document order, are application-data values to be inspected with their member
	// name as context (and integers, and the names themselves): see AppendLeaves.
	Leaves []Leaf
	// ZeroNumbers replaces a redacted JSON number with 0 instead of a placeholder string, for
	// documents whose declared schema requires a number there (a tool's structured output).
	ZeroNumbers bool
	// Stages are the tenant's Phase-3 stages (dictionary, labels, T3); nil runs T1 only. A change of
	// Stages.Version changes the cache key.
	Stages *detect.StageSet
	// Resolver, when set, runs after detection (and after the cache): stage 3 may confirm or drop
	// uncertain spans. Its result is never cached.
	Resolver Resolver
	// SessionLits is the automaton of values this session has seen (tier T2); SessionClass maps its term ids
	// to classes. When set the detection cache is bypassed: the cache key does not cover session state.
	SessionLits  *dict.Automaton
	SessionClass func(id uint32) detect.Class
}

// Resolver settles uncertain detections (stage 3).
type Resolver interface {
	Resolve(text []byte, dets []detect.Detection) []detect.Detection
}

// DocResult is the outcome of inspecting a whole document.
type DocResult struct {
	Edits        []jsonscan.Edit
	Verdict      Verdict
	Stats        Stats
	Scanned      int // strings that were scanned (cache misses)
	ScannedBytes int // bytes of decoded text that were actually scanned (cache misses): the cost measure
	Hits         int // strings answered from the cache
	// Clean is true when no detection of any kind was found anywhere: the only
	// case in which a response may prime the cache for the next turn.
	Clean bool
}

// Doc inspects whole JSON documents (request bodies, non-stream responses). It
// holds scratch buffers; use one per goroutine (pool them).
type Doc struct {
	det    detect.Detector
	stages *detect.StageSet // the set d.det.Stages was built from
	dbuf   []byte
	offs   []int32
	edits  []jsonscan.Edit
	arena  []byte
	rr     [][2]int
	dets   []detect.Detection
	ctxbuf []byte
}

// Inspect examines every LocAny location of a ScanAll result, plus the application-data leaves
// of p.Leaves (which replace the plain locations they cover). The document must outlive the
// returned edits (they point into scratch memory valid until the next call).
func (d *Doc) Inspect(doc []byte, locs []jsonscan.Loc, p DocParams) (res DocResult) {
	defer func() {
		if r := recover(); r != nil {
			res = DocResult{Verdict: panicVerdict()}
		}
	}()
	res.Clean = true
	d.edits, d.arena, d.rr = d.edits[:0], d.arena[:0], d.rr[:0]
	li := 0
	for _, l := range locs { // both lists are in document order: merge them
		if l.Kind != jsonscan.LocAny {
			continue
		}
		covered := false
		for ; li < len(p.Leaves) && p.Leaves[li].Start <= int(l.Start); li++ {
			covered = covered || p.Leaves[li].Start == int(l.Start)
			if !d.value(doc, p, &res, d.leafItem(p.Leaves[li])) {
				return res
			}
		}
		if covered {
			continue
		}
		kind := DocText
		if l.Tool == 1 {
			kind = DocArgs
		}
		if !d.value(doc, p, &res, item{start: int(l.Start), end: int(l.End), kind: kind}) {
			return res
		}
	}
	for ; li < len(p.Leaves); li++ {
		if !d.value(doc, p, &res, d.leafItem(p.Leaves[li])) {
			return res
		}
	}
	for i := range d.edits { // arena is stable now: materialize the replacement slices
		d.edits[i].Repl = d.arena[d.rr[i][0]:d.rr[i][1]]
	}
	res.Edits = d.edits
	return res
}

// item is one value to inspect.
type item struct {
	start, end int // raw span (strings include their quotes)
	kind       uint8
	context    []byte
	number     bool
	isName     bool
}

func (d *Doc) leafItem(l Leaf) item {
	return item{start: l.Start, end: l.End, kind: DocText, context: l.Context, number: l.Number, isName: l.IsName}
}

// value inspects one value and records its edits. It reports false when the document is blocked.
func (d *Doc) value(doc []byte, p DocParams, res *DocResult, it item) bool {
	rawStart, rawEnd := it.start+1, it.end-1
	if it.number {
		rawStart, rawEnd = it.start, it.end
	}
	// A detection needs at least 5 characters of text (the shortest, "cvv 123", has 7 with its keyword).
	if rawEnd-rawStart+len(it.context) < minDetectable || rawEnd <= rawStart {
		return true
	}
	raw := doc[rawStart:rawEnd]
	escaped := !it.number && bytes.IndexByte(raw, '\\') >= 0
	text := raw
	if escaped {
		var err error
		d.dbuf, err = decodeFull(d.dbuf[:0], raw)
		if err != nil {
			res.Verdict = Verdict{Blocked: true, Reason: ReasonBadEvent}
			return false
		}
		text = d.dbuf
	}
	if !it.number && (binaryPayload(text) || (p.SkipBase64 && allBase64(text))) {
		return true // not text: see opaque.go
	}
	// With a member name as context the scanned text is "name: value"; only detections inside
	// the value count, with offsets relative to it.
	scan, skip := text, 0
	if len(it.context) > 0 {
		d.ctxbuf = append(append(append(d.ctxbuf[:0], it.context...), ':', ' '), text...)
		scan, skip = d.ctxbuf, len(it.context)+2
	}
	dets, _ := d.lookup(p, it.kind, scan, res)
	var offsReady bool
	for _, x := range dets {
		if x.Start < skip {
			continue
		}
		x.Start -= skip // x is a copy: cached detections are never modified
		x.End -= skip
		if x.KeywordOnly() && inOpaqueRun(text, x.Start, x.End) {
			continue
		}
		res.Clean = false
		res.Stats.Detections++
		if p.MaxMatches > 0 && res.Stats.Detections > p.MaxMatches {
			res.Verdict = Verdict{Blocked: true, Reason: ReasonTooManyMatches}
			return false
		}
		dec := p.Decider.Decide(x)
		if o, ok := p.Decider.(detect.Observer); ok {
			o.Observe(x, text[x.Start:x.End])
		}
		if it.isName && dec.Action == detect.Redact {
			dec.Action = detect.Block // renaming a member would change the structure (and could collide): fail closed
		}
		switch dec.Action {
		case detect.Block:
			res.Stats.Blocks++
			res.Verdict = Verdict{Blocked: true, Reason: ReasonPolicy, Class: x.Class, Approval: dec.Approval}
			return false
		case detect.Redact:
			res.Stats.Redactions++
			var repl []byte
			if dec.Replacement != nil {
				repl = dec.Replacement
			} else {
				off := len(d.arena)
				d.arena = dec.Render(d.arena, x.Class, text[x.Start:x.End])
				repl = d.arena[off:]
				if it.kind == DocArgs && !inJSONString(text[:x.Start]) {
					q := append(append([]byte{'"'}, repl...), '"')
					d.arena = append(d.arena[:off], q...)
					repl = d.arena[off:]
				}
			}
			if it.number && p.ZeroNumbers { // keep the declared type: the value is gone, the shape stays
				off := len(d.arena)
				d.arena = append(d.arena, '0')
				d.edits = append(d.edits, jsonscan.Edit{Start: it.start, End: it.end})
				d.rr = append(d.rr, [2]int{off, len(d.arena)})
				return true
			}
			if it.number { // the whole number becomes a string holding the placeholder
				off := len(d.arena)
				body := append([]byte(nil), repl...)
				d.arena = append(d.arena, '"')
				d.arena = jsonscan.AppendEscaped(d.arena, body)
				d.arena = append(d.arena, '"')
				d.edits = append(d.edits, jsonscan.Edit{Start: it.start, End: it.end})
				d.rr = append(d.rr, [2]int{off, len(d.arena)})
				return true // one number, one replacement
			}
			rs, re := rawStart+x.Start, rawStart+x.End
			if escaped {
				if !offsReady {
					var err error
					d.dbuf, d.offs, err = jsonscan.DecodeMap(d.dbuf[:0], d.offs[:0], raw)
					if err != nil {
						res.Verdict = Verdict{Blocked: true, Reason: ReasonBadEvent}
						return false
					}
					if len(d.dbuf) != len(text) {
						res.Verdict = Verdict{Blocked: true, Reason: ReasonBadEvent} // fail closed: the two decodings must agree
						return false
					}
					text = d.dbuf
					offsReady = true
				}
				a, b := jsonscan.RawRange(d.offs, x.Start, x.End)
				rs, re = rawStart+a, rawStart+b
			}
			off := len(d.arena)
			d.arena = jsonscan.AppendEscaped(d.arena, repl)
			d.edits = append(d.edits, jsonscan.Edit{Start: rs, End: re})
			d.rr = append(d.rr, [2]int{off, len(d.arena)})
		}
	}
	return true
}

// lookup returns the detections of text, via the cache when it applies.
func (d *Doc) lookup(p DocParams, kind uint8, text []byte, res *DocResult) ([]detect.Detection, bool) {
	var key Key
	useCache := p.Cache != nil && len(text) >= MinCacheText && p.SessionLits == nil
	if useCache {
		key = p.Cache.KeyFor(p.Tenant, stageVer(p), kind, text)
		if dets, ok := p.Cache.Get(key); ok {
			res.Hits++
			if p.Resolver != nil {
				d.dets = append(d.dets[:0], dets...) // never modify the cache's copy
				return p.Resolver.Resolve(text, d.dets), true
			}
			return dets, true
		}
	}
	res.Scanned++
	res.ScannedBytes += len(text)
	if p.SessionLits != nil {
		d.stages = nil // rebuilt next time: the literals are per session
		d.det.Stages = append(p.Stages.Scanners(), &detect.LiteralStage{Auto: p.SessionLits, ClassOf: p.SessionClass, Conf: 95})
	} else if p.Stages != d.stages || d.stages == nil && len(d.det.Stages) > 0 {
		d.stages = p.Stages
		d.det.Stages = p.Stages.Scanners() // nil-safe: a nil set yields no scanners
	}
	d.dets = append(d.dets[:0], d.det.Detect(text)...)
	if useCache {
		p.Cache.Put(key, d.dets)
	}
	if p.Resolver != nil {
		d.dets = append(d.dets[:0], p.Resolver.Resolve(text, d.dets)...)
	}
	return d.dets, false
}

// Prime records that text (the assistant message exactly as the client will
// resend it) has no detections, so the next turn's history scan is a cache hit.
// Call it only for responses whose inspection was Clean.
func Prime(c *Cache, tenant string, ver uint32, kind uint8, text []byte) {
	if c == nil || len(text) < MinCacheText {
		return
	}
	c.Put(c.KeyFor(tenant, ver, kind, text), nil)
}

// decodeFull decodes a complete JSON string body.
func decodeFull(dst, raw []byte) ([]byte, error) {
	var u jsonscan.Unescaper
	dst, err := u.Feed(dst, raw)
	if err != nil {
		return dst, err
	}
	return u.Flush(dst)
}

// inJSONString reports whether, after text, a JSON parser would be inside a string.
func inJSONString(text []byte) bool {
	in, esc := false, false
	for _, b := range text {
		switch {
		case in && esc:
			esc = false
		case in && b == '\\':
			esc = true
		case b == '"':
			in = !in
		}
	}
	return in
}

// stageVer folds the stage set's version into the cache version, so publishing a new dictionary
// invalidates cached detections.
func stageVer(p DocParams) uint32 {
	if p.Stages == nil {
		return p.Ver
	}
	return p.Ver ^ (p.Stages.Version+1)*0x9e3779b1
}
