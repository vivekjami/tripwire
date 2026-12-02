package inspect

import (
	"bytes"
	"strconv"
	"time"

	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/jsonscan"
)

// Responses API streaming (WP2.8). Event types and field names are from the
// official SDK's generated types (docs/openai-notes.md). Two rules matter most:
//
//   - delta events carry text fragments: they go through the hold-back engine,
//     one stream per (event family, item_id, output_index, content/summary index);
//   - every other event (".done", output_item.*, response.completed|failed, and
//     anything unknown) is re-inspected as a whole document, because those events
//     carry the FULL original text and would otherwise undo the redaction.

// respFamily groups the delta event types.
type respFamily uint8

const (
	famText respFamily = iota + 1 // output_text, refusal, reasoning text/summary, audio transcript
	famArgs                       // function_call_arguments, mcp_call_arguments, custom_tool_call_input, code_interpreter code
)

// responsesDeltaTypes maps a delta event type to its family.
var responsesDeltaTypes = map[string]respFamily{
	"response.output_text.delta":                famText,
	"response.refusal.delta":                    famText,
	"response.reasoning_summary_text.delta":     famText,
	"response.reasoning_text.delta":             famText,
	"response.audio.transcript.delta":           famText,
	"response.function_call_arguments.delta":    famArgs,
	"response.mcp_call_arguments.delta":         famArgs,
	"response.custom_tool_call_input.delta":     famArgs,
	"response.code_interpreter_call_code.delta": famArgs,
}

// binaryEvents carry base64 audio or image data, not text.
var binaryEvents = map[string]bool{"response.audio.delta": true, "response.output_audio.delta": true, "response.image_generation_call.partial_image": true}

var responsesTerminal = map[string]bool{"response.completed": true, "response.failed": true, "response.incomplete": true, "error": true}

type respKey struct {
	typ         string
	item        string
	outIdx, sub int64
}

type respStream struct {
	key    respKey
	ts     textStream
	last   []byte // the most recent delta event for this key (template for a synthesized flush event)
	dS, dE int    // the delta string body within last
}

// ResponsesInspector processes the events of ONE streamed Responses call.
type ResponsesInspector struct {
	core
	streams []*respStream
	done    bool
	respID  []byte
	seq     int64

	sc    jsonscan.Scanner
	doc   Doc
	dsc   jsonscan.Scanner
	docP  DocParams
	synth []byte
	evbuf []byte
	arena []byte
}

// NewResponses returns an inspector. cfg.NewDecider supplies the policy decider
// (called with KindContent for text and KindToolArgs for argument streams).
func NewResponses(cfg Config, docDecider detect.Decider, tenant string, ver uint32) *ResponsesInspector {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	r := &ResponsesInspector{core: core{cfg: cfg}}
	lim := jsonscan.DefaultLimits()
	lim.AllowLoneSurrogates = true // a surrogate pair may be split across delta events
	r.sc.Init(lim)
	r.dsc.Init(lim)
	r.docP = DocParams{Tenant: tenant, Ver: ver, Decider: docDecider, MaxMatches: cfg.MaxMatches}
	return r
}

// Stats returns the counters so far.
func (r *ResponsesInspector) Stats() Stats { return r.stats }

// Done reports whether a terminal event (completed, failed, incomplete, error) was processed.
func (r *ResponsesInspector) Done() bool { return r.done }

type respHeader struct {
	typ    string
	item   string
	outIdx int64
	sub    int64
	delta  jsonscan.Span
	hasD   bool
	seq    int64
}

func (r *ResponsesInspector) header(data []byte) (h respHeader, ok bool) {
	root, err := r.sc.Scan(data)
	if err != nil || root.Kind != jsonscan.Object {
		return h, false
	}
	jsonscan.Fields(data, root, func(f jsonscan.Field) bool {
		switch string(f.Key) {
		case "type":
			h.typ, _ = jsonscan.StringValue(data, f.Value)
		case "item_id":
			h.item, _ = jsonscan.StringValue(data, f.Value)
		case "output_index":
			h.outIdx, _ = jsonscan.Int(data, f.Value)
		case "content_index", "summary_index":
			h.sub, _ = jsonscan.Int(data, f.Value)
		case "delta":
			if f.Value.Kind == jsonscan.String {
				h.delta, h.hasD = f.Value, true
			}
		case "sequence_number":
			h.seq, _ = jsonscan.Int(data, f.Value)
		}
		return true
	})
	return h, h.typ != ""
}

func (r *ResponsesInspector) stream(k respKey, fam respFamily) *respStream {
	for _, s := range r.streams {
		if s.key == k {
			return s
		}
	}
	s := &respStream{key: k}
	kind := KindContent
	if fam == famArgs {
		kind = KindToolArgs
	}
	r.initStream(&s.ts, kind)
	r.streams = append(r.streams, s)
	return s
}

// Event processes one event payload.
func (r *ResponsesInspector) Event(data []byte, _ []jsonscan.Loc, emit Emit) (v Verdict) {
	defer func() {
		if rec := recover(); rec != nil {
			v = panicVerdict()
			r.markBlocked(v)
		}
	}()
	if r.blocked.Blocked {
		return r.blocked
	}
	h, ok := r.header(data)
	if !ok {
		return r.stop(Verdict{Blocked: true, Reason: ReasonBadEvent})
	}
	if h.seq > r.seq {
		r.seq = h.seq
	}
	if h.typ == "response.created" && len(r.respID) == 0 {
		r.captureID(data)
	}
	if fam, isDelta := responsesDeltaTypes[h.typ]; isDelta && h.hasD {
		return r.delta(data, h, fam, emit)
	}
	// A done / terminal event: release held text FIRST, then inspect the event itself.
	if responsesTerminal[h.typ] || endsWith(h.typ, ".done") {
		if v := r.flushFor(h, emit); v.Blocked {
			return r.stop(v)
		}
	}
	if h.typ == "response.output_item.added" || h.typ == "response.output_item.done" {
		if v := r.checkItemTool(data); v.Blocked {
			return r.stop(v)
		}
	}
	v = r.inspectWhole(data, binaryEvents[h.typ], emit)
	if v.Blocked {
		return r.stop(v)
	}
	if responsesTerminal[h.typ] {
		r.done = true
	}
	return Verdict{}
}

func endsWith(s, suf string) bool { return len(s) >= len(suf) && s[len(s)-len(suf):] == suf }

func (r *ResponsesInspector) stop(v Verdict) Verdict { r.blocked = v; return v }

func (r *ResponsesInspector) captureID(data []byte) {
	root, err := jsonscan.Validate(data, jsonscan.DefaultLimits())
	if err != nil {
		return
	}
	if resp, ok := jsonscan.Lookup(data, root, "response"); ok {
		if id, ok := jsonscan.Lookup(data, resp, "id"); ok && id.Kind == jsonscan.String {
			if v, ok := jsonscan.StringValue(data, id); ok {
				r.respID = []byte(v)
			}
		}
	}
}

// checkItemTool refuses a function call whose name is outside the agent's scope
// at the moment the item appears, before any of its arguments stream.
func (r *ResponsesInspector) checkItemTool(data []byte) Verdict {
	if r.cfg.ToolAllowed == nil {
		return Verdict{}
	}
	root, err := jsonscan.Validate(data, jsonscan.DefaultLimits())
	if err != nil {
		return Verdict{}
	}
	item, ok := jsonscan.Lookup(data, root, "item")
	if !ok || item.Kind != jsonscan.Object {
		return Verdict{}
	}
	t, _ := jsonscan.Lookup(data, item, "type")
	tv, _ := jsonscan.StringValue(data, t)
	if tv != "function_call" && tv != "custom_tool_call" {
		return Verdict{}
	}
	n, ok := jsonscan.Lookup(data, item, "name")
	if !ok {
		return Verdict{}
	}
	name, _ := jsonscan.StringValue(data, n)
	if name != "" && !r.cfg.ToolAllowed(name) {
		return Verdict{Blocked: true, Reason: ReasonToolNotAllowed, Tool: name}
	}
	return Verdict{}
}

func (r *ResponsesInspector) delta(data []byte, h respHeader, fam respFamily, emit Emit) Verdict {
	s := r.stream(respKey{h.typ, h.item, h.outIdx, h.sub}, fam)
	raw := data[h.delta.Start+1 : h.delta.End-1]
	frag, out, v := r.feed(&s.ts, raw)
	if v.Blocked {
		return r.stop(v)
	}
	s.last = append(s.last[:0], data...)
	s.dS, s.dE = h.delta.Start+1, h.delta.End-1
	if bytes.Equal(out, frag) && !s.ts.split { // see ChatInspector.Event: a split surrogate pair is delivered whole
		emit(Verbatim, nil)
		return Verdict{}
	}
	if r.cfg.Mode != EmptyDelta && len(out) == 0 {
		return Verdict{} // an event that carried only held text is dropped (Elide/Coalesce)
	}
	r.arena = jsonscan.AppendEscaped(r.arena[:0], out)
	var err error
	r.evbuf, err = jsonscan.Splice(r.evbuf[:0], data, []jsonscan.Edit{{Start: h.delta.Start + 1, End: h.delta.End - 1, Repl: r.arena}})
	if err != nil {
		return r.stop(Verdict{Blocked: true, Reason: ReasonBadEvent})
	}
	emit(Rewritten, r.evbuf)
	return Verdict{}
}

// flushFor releases held text. A ".done" event flushes the streams of its item;
// a terminal event flushes everything.
func (r *ResponsesInspector) flushFor(h respHeader, emit Emit) Verdict {
	all := responsesTerminal[h.typ]
	for _, s := range r.streams {
		if !all && s.key.item != h.item {
			continue
		}
		if s.ts.st.Held() == 0 && !s.ts.un.Pending() {
			continue
		}
		out, v := r.flushStream(&s.ts)
		if v.Blocked {
			return v
		}
		if len(out) == 0 || len(s.last) == 0 {
			continue
		}
		r.arena = jsonscan.AppendEscaped(r.arena[:0], out)
		var err error
		r.synth, err = jsonscan.Splice(r.synth[:0], s.last, []jsonscan.Edit{{Start: s.dS, End: s.dE, Repl: r.arena}})
		if err != nil {
			return Verdict{Blocked: true, Reason: ReasonBadEvent}
		}
		emit(Synthesized, r.synth)
	}
	return Verdict{}
}

// inspectWhole scans every string of an event and rewrites it in place.
func (r *ResponsesInspector) inspectWhole(data []byte, binary bool, emit Emit) Verdict {
	if _, err := r.dsc.ScanAll(data); err != nil {
		return Verdict{Blocked: true, Reason: ReasonBadEvent}
	}
	params := r.docP
	params.SkipBase64 = binary
	res := r.doc.Inspect(data, r.dsc.Locs, params)
	r.stats.Detections += res.Stats.Detections
	r.stats.Redactions += res.Stats.Redactions
	r.stats.Blocks += res.Stats.Blocks
	if res.Verdict.Blocked {
		return res.Verdict
	}
	if len(res.Edits) == 0 {
		emit(Verbatim, nil)
		return Verdict{}
	}
	var err error
	r.evbuf, err = jsonscan.Splice(r.evbuf[:0], data, res.Edits)
	if err != nil {
		return Verdict{Blocked: true, Reason: ReasonBadEvent}
	}
	emit(Rewritten, r.evbuf)
	return Verdict{}
}

// Finish ends the stream (upstream closed): everything held is released.
func (r *ResponsesInspector) Finish(emit Emit) (v Verdict) {
	defer func() {
		if rec := recover(); rec != nil {
			v = panicVerdict()
			r.markBlocked(v)
		}
	}()
	if r.blocked.Blocked {
		return r.blocked
	}
	if v := r.flushFor(respHeader{typ: "response.completed"}, emit); v.Blocked {
		return r.stop(v)
	}
	return Verdict{}
}

// HeldSince reports the oldest time at which some stream began holding bytes.
func (r *ResponsesInspector) HeldSince() (t0 time.Time, ok bool) {
	for _, s := range r.streams {
		if s.ts.st.Held() > 0 && (!ok || s.ts.held.Before(t0)) {
			t0, ok = s.ts.held, true
		}
	}
	return
}

// Expire is the max-hold timer.
func (r *ResponsesInspector) Expire(emit Emit) (v Verdict) {
	defer func() {
		if rec := recover(); rec != nil {
			v = panicVerdict()
			r.markBlocked(v)
		}
	}()
	if r.blocked.Blocked {
		return r.blocked
	}
	now := r.cfg.Now()
	for _, s := range r.streams {
		if s.ts.st.Held() == 0 || now.Sub(s.ts.held) < r.cfg.MaxHold {
			continue
		}
		out, err := s.ts.st.ForceResolve(s.ts.out[:0])
		s.ts.out = out
		r.accumulate(&s.ts, out)
		if v := r.after(&s.ts, err); v.Blocked {
			return r.stop(v)
		}
		if len(out) == 0 || len(s.last) == 0 {
			continue
		}
		r.arena = jsonscan.AppendEscaped(r.arena[:0], out)
		var e error
		r.synth, e = jsonscan.Splice(r.synth[:0], s.last, []jsonscan.Edit{{Start: s.dS, End: s.dE, Repl: r.arena}})
		if e != nil {
			return r.stop(Verdict{Blocked: true, Reason: ReasonBadEvent})
		}
		emit(Synthesized, r.synth)
	}
	return Verdict{}
}

// AbortEvents emits the Responses form of the mid-stream block (ADR-26): a
// response.failed event carrying a tripwire_blocked error. Held text is discarded.
func (r *ResponsesInspector) AbortEvents(emit Emit) {
	b := r.synth[:0]
	b = append(b, `{"type":"response.failed","sequence_number":`...)
	b = strconv.AppendInt(b, r.seq+1, 10)
	b = append(b, `,"response":{"id":`...)
	if len(r.respID) > 0 {
		b = append(b, '"')
		b = jsonscan.AppendEscaped(b, r.respID)
		b = append(b, '"')
	} else {
		b = append(b, `null`...)
	}
	b = append(b, `,"object":"response","status":"failed","error":{"code":"tripwire_blocked","message":"stream stopped by policy"}}}`...)
	r.synth = b
	emit(Synthesized, b)
}
