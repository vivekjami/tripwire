package inspect

import (
	"bytes"
	"strconv"
	"time"

	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/jsonscan"
)

// textStream is one hold-back stream plus its JSON-string decoder.
type textStream struct {
	kind    Kind
	st      detect.Stream
	un      jsonscan.Unescaper
	frag    []byte // decoded fragment of the current event
	out     []byte // releasable text for the current event
	held    time.Time
	emitted int    // st.Emitted when the hold clock was last looked at
	acc     []byte // everything released for this stream (content only; for cache priming)
	over    bool   // acc exceeded its cap
	json    jsonState
	split   bool // the last feed began or ended inside a surrogate pair that straddles two events
	quote   bool // wrap redactions in quotes when they fall outside an inner JSON string (tool arguments)
}

// jsonState tracks whether the OUTPUT text of tool arguments currently sits
// inside a JSON string, so a redaction of an unquoted value (a bare number) can
// be rendered as a quoted placeholder and keep the arguments valid JSON.
type jsonState struct{ inString, esc bool }

func (j *jsonState) observe(p []byte) {
	for _, b := range p {
		switch {
		case j.inString && j.esc:
			j.esc = false
		case j.inString && b == '\\':
			j.esc = true
		case b == '"':
			j.inString = !j.inString
		}
	}
}

type toolState struct {
	idx     int32
	args    textStream
	name    []byte
	nameUn  jsonscan.Unescaper
	checked bool
}

type choiceState struct {
	idx     int32
	content textStream
	refusal textStream
	tools   []*toolState
}

// core is the state and logic shared by the chat and Responses inspectors.
type core struct {
	cfg          Config
	stats        Stats
	blocked      Verdict
	lastDetect   detect.Class
	lastApproval bool // the last policy block was a require_approval
}

// ChatInspector processes the events of ONE streamed chat completion.
type ChatInspector struct {
	core
	choices []*choiceState

	tmpl  []byte // {"id":..,"object":..,"created":..,"model":..  (without a trailing comma)
	haveT bool

	arena  []byte // replacement text for the current event
	esc    []byte // JSON-escaped replacements for the current event
	edits  []jsonscan.Edit
	refs   []editRef
	evbuf  []byte
	synth  []byte
	outs   []locOut
	fins   []int32
	synths []synthItem
}

type editRef struct{ s, e, off, n int }

type escRef struct{ off, n int }

// New returns an inspector.
func New(cfg Config) *ChatInspector {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &ChatInspector{core: core{cfg: cfg}}
}

// Stats returns the counters so far.
func (c *ChatInspector) Stats() Stats { return c.stats }

type countingDecider struct {
	c     *core
	inner detect.Decider
	ts    *textStream
}

// Observe passes the value on to the wrapped decider when it wants it.
func (d countingDecider) Observe(x detect.Detection, value []byte) {
	if o, ok := d.inner.(detect.Observer); ok {
		o.Observe(x, value)
	}
}

func (d countingDecider) Decide(x detect.Detection) detect.Decision {
	d.c.stats.Detections++
	d.c.lastDetect = x.Class
	dec := d.inner.Decide(x)
	switch dec.Action {
	case detect.Redact:
		d.c.stats.Redactions++
		if d.ts.quote && !d.ts.json.inString && dec.Replacement == nil {
			if tk := dec.Tokenize; tk != nil {
				// inside tool-call arguments outside a JSON string the replacement must be a quoted string
				dec.Tokenize = func(c detect.Class, v []byte) ([]byte, bool) {
					if t, ok := tk(c, v); ok {
						return append(append([]byte{'"'}, t...), '"'), true
					}
					return []byte(`"[REDACTED:` + c.String() + `]"`), true
				}
			} else {
				dec.Replacement = []byte(`"[REDACTED:` + x.Class.String() + `]"`)
			}
		}
	case detect.Block:
		d.c.stats.Blocks++
		d.c.lastApproval = dec.Approval
	}
	return dec
}

func (c *core) initStream(ts *textStream, k Kind) {
	ts.kind = k
	ts.quote = k == KindToolArgs
	var inner detect.Decider = detect.DeciderFunc(func(detect.Detection) detect.Decision { return detect.Decision{} })
	if c.cfg.NewDecider != nil {
		inner = c.cfg.NewDecider(k)
	}
	ts.st.Chain(nil)
	if c.cfg.NewStages != nil {
		ts.st.Chain(c.cfg.NewStages(k))
	}
	ts.st.Reset(countingDecider{c: c, inner: inner, ts: ts})
	if ts.quote {
		ts.st.OnEmit = ts.json.observe
	}
}

func (c *ChatInspector) choice(idx int32) *choiceState {
	for _, cs := range c.choices {
		if cs.idx == idx {
			return cs
		}
	}
	cs := &choiceState{idx: idx}
	c.initStream(&cs.content, KindContent)
	c.initStream(&cs.refusal, KindRefusal)
	c.choices = append(c.choices, cs)
	return cs
}

func (cs *choiceState) tool(c *ChatInspector, idx int32) *toolState {
	for _, t := range cs.tools {
		if t.idx == idx {
			return t
		}
	}
	t := &toolState{idx: idx}
	c.initStream(&t.args, KindToolArgs)
	cs.tools = append(cs.tools, t)
	return t
}

// feed decodes a raw JSON string body, runs it through the hold-back stream and
// returns the decoded fragment and the releasable text (both valid until the
// next feed on the same stream).
func (c *core) feed(ts *textStream, raw []byte) (frag, out []byte, v Verdict) {
	var err error
	before := ts.un.HighPending()
	ts.frag, err = ts.un.Feed(ts.frag[:0], raw)
	if err != nil {
		return nil, nil, Verdict{Blocked: true, Reason: ReasonBadEvent}
	}
	ts.split = before || ts.un.HighPending()
	ts.out, err = ts.st.Feed(ts.frag, ts.out[:0])
	c.accumulate(ts, ts.out)
	return ts.frag, ts.out, c.after(ts, err)
}

// maxAcc bounds the text remembered for cache priming.
const maxAcc = 64 << 10

func (c *core) accumulate(ts *textStream, out []byte) {
	if ts.kind != KindContent || ts.over || len(out) == 0 {
		return
	}
	if len(ts.acc)+len(out) > maxAcc {
		ts.over, ts.acc = true, nil
		return
	}
	ts.acc = append(ts.acc, out...)
}

// EmittedContent returns the text the client has been sent for a choice, with whatever was
// redacted already applied. ok is false when the stream was too long to keep.
func (c *ChatInspector) EmittedContent(choice int32) ([]byte, bool) {
	for _, cs := range c.choices {
		if cs.idx == choice {
			return cs.content.acc, !cs.content.over
		}
	}
	return nil, false
}

// FinalContent returns the text the client has been sent for a choice, valid for
// cache priming only when the stream had no detections at all (the text is then
// byte-for-byte what the model said, so scanning it again would find nothing).
func (c *ChatInspector) FinalContent(choice int32) ([]byte, bool) {
	if c.stats.Detections != 0 || c.blocked.Blocked {
		return nil, false
	}
	for _, cs := range c.choices {
		if cs.idx == choice {
			return cs.content.acc, !cs.content.over
		}
	}
	return nil, false
}

// after updates hold bookkeeping and converts a stream error into a verdict.
func (c *core) after(ts *textStream, err error) Verdict {
	if h := ts.st.Held(); h > c.stats.HeldMax {
		c.stats.HeldMax = h
	}
	if ts.st.Held() > 0 {
		if ts.held.IsZero() {
			ts.held = c.cfg.Now()
		} else if ts.st.Emitted != ts.emitted {
			// text was released in this call while something is still held: the held region is new (a stage that
			// always holds the last word is not a hold that has lasted since the stream began)
			ts.held = c.cfg.Now()
		}
		ts.emitted = ts.st.Emitted
	} else if !ts.held.IsZero() { // a hold just ended: measure how long text waited for a decision
		d := c.cfg.Now().Sub(ts.held)
		ts.held = time.Time{}
		if d > c.stats.HoldMax {
			c.stats.HoldMax = d
		}
		c.stats.Holds++
		if c.cfg.OnHold != nil {
			c.cfg.OnHold(d)
		}
	}
	if err == detect.ErrBlocked {
		c.blocked = Verdict{Blocked: true, Reason: ReasonPolicy, Class: c.lastDetect, Approval: c.lastApproval}
		return c.blocked
	}
	if c.cfg.MaxMatches > 0 && c.stats.Detections > c.cfg.MaxMatches {
		c.blocked = Verdict{Blocked: true, Reason: ReasonTooManyMatches}
		return c.blocked
	}
	return Verdict{}
}

// flushStream ends a stream's text: the Unescaper's pending half becomes U+FFFD,
// and everything held is evaluated and released.
func (c *core) flushStream(ts *textStream) (out []byte, v Verdict) {
	var err error
	ts.frag, err = ts.un.Flush(ts.frag[:0])
	if err != nil {
		ts.un.Reset()
	}
	var o1, o2 []byte
	o1, err = ts.st.Feed(ts.frag, ts.out[:0])
	if err == nil {
		o2, err = ts.st.Flush(o1)
	} else {
		o2 = o1
	}
	ts.out = o2
	if c.cfg.OnLeak != nil {
		for _, l := range ts.st.StageLeaks() {
			c.cfg.OnLeak(l.Class, l.Bytes)
		}
	}
	c.accumulate(ts, ts.out)
	return ts.out, c.after(ts, err)
}

// locOut is the (possibly rewritten) text of one location in the current event.
type locOut struct {
	l      jsonscan.Loc
	frag   bool // text was changed
	off, n int  // in c.arena
	ts     *textStream
}

// Event processes one event payload (a JSON document already validated by the
// scanner, with its locations) and calls emit zero or more times.
func (c *ChatInspector) Event(data []byte, locs []jsonscan.Loc, emit Emit) (v Verdict) {
	defer func() {
		if rec := recover(); rec != nil {
			v = panicVerdict()
			c.markBlocked(v)
		}
	}()
	if c.blocked.Blocked {
		return c.blocked
	}
	if !c.haveT {
		c.captureTemplate(data)
	}
	c.arena = c.arena[:0]
	c.outs, c.fins, c.synths = c.outs[:0], c.fins[:0], c.synths[:0]
	for _, l := range locs {
		switch l.Kind {
		case jsonscan.LocFinish:
			c.fins = append(c.fins, l.Choice)
			continue
		case jsonscan.LocToolName:
			ts := c.choice(l.Choice).tool(c, l.Tool)
			var err error
			ts.name, err = decodeAppend(&ts.nameUn, ts.name, data[l.Start+1:l.End-1])
			if err != nil {
				return c.stop(Verdict{Blocked: true, Reason: ReasonBadEvent})
			}
			continue
		case jsonscan.LocPart:
			continue // content parts do not occur in streamed deltas
		}
		cs := c.choice(l.Choice)
		var ts *textStream
		switch l.Kind {
		case jsonscan.LocContent:
			ts = &cs.content
		case jsonscan.LocRefusal:
			ts = &cs.refusal
		case jsonscan.LocToolArgs:
			tool := cs.tool(c, l.Tool)
			// The name is judged when the arguments BEGIN (a non-empty fragment): an
			// empty "arguments":"" beside a still-incomplete name does not count.
			if l.End-l.Start > 2 {
				if v := c.checkTool(tool); v.Blocked {
					return c.stop(v)
				}
			}
			ts = &tool.args
		default:
			continue
		}
		frag, out, v := c.feed(ts, data[l.Start+1:l.End-1])
		if v.Blocked {
			return c.stop(v)
		}
		lo := locOut{l: l, ts: ts}
		// A surrogate pair split across two events is delivered whole in the second one (its
		// decoded form), so both events of the pair are rewritten: forwarding the first verbatim
		// would leave the client with a lone high surrogate whenever the second one changes.
		if !bytes.Equal(out, frag) || ts.split {
			lo.frag = true
		}
		lo.off = len(c.arena)
		c.arena = append(c.arena, out...)
		lo.n = len(out)
		c.outs = append(c.outs, lo)
	}
	outs := c.outs
	// A choice that finishes in this event: release everything it still holds
	// BEFORE the terminal event goes out, so held text never trails it.
	for _, ci := range c.fins {
		cs := c.choice(ci)
		items, v := c.flushChoice(cs, outs)
		if v.Blocked {
			return c.stop(v)
		}
		for i := range items {
			if items[i].merged != nil {
				// the text rides in the finishing event's own location
				o := items[i].merged
				o.frag = true
				start := len(c.arena)
				c.arena = append(c.arena, c.arena[o.off:o.off+o.n]...)
				c.arena = append(c.arena, items[i].text...)
				o.off, o.n = start, o.n+len(items[i].text)
			} else {
				c.synths = append(c.synths, items[i])
			}
		}
	}
	for _, s := range c.synths {
		emit(Synthesized, c.buildSynth(s))
	}
	// Assemble edits for the locations whose text changed.
	c.refs = c.refs[:0]
	changed := false
	for _, o := range outs {
		if o.frag {
			changed = true
			c.refs = append(c.refs, editRef{s: int(o.l.Start) + 1, e: int(o.l.End) - 1, off: o.off, n: o.n})
		}
	}
	if !changed {
		emit(Verbatim, nil)
		return Verdict{}
	}
	// escape every replacement into one arena first (it must not move once slices are taken)
	c.esc = c.esc[:0]
	var escs [8]escRef
	er := escs[:0]
	for _, r := range c.refs {
		o := len(c.esc)
		c.esc = jsonscan.AppendEscaped(c.esc, c.arena[r.off:r.off+r.n])
		er = append(er, escRef{o, len(c.esc) - o})
	}
	c.edits = c.edits[:0]
	for i, r := range c.refs {
		c.edits = append(c.edits, jsonscan.Edit{Start: r.s, End: r.e, Repl: c.esc[er[i].off : er[i].off+er[i].n]})
	}
	var err error
	c.evbuf, err = jsonscan.Splice(c.evbuf[:0], data, c.edits)
	if err != nil {
		return c.stop(Verdict{Blocked: true, Reason: ReasonBadEvent})
	}
	if c.cfg.Mode != EmptyDelta && allEmpty(c.refs) && isPureContentChunk(data) {
		return Verdict{} // elided: the event carried nothing but text that is now held
	}
	emit(Rewritten, c.evbuf)
	return Verdict{}
}

func allEmpty(refs []editRef) bool {
	for _, r := range refs {
		if r.n != 0 {
			return false
		}
	}
	return true
}

func (c *ChatInspector) stop(v Verdict) Verdict {
	c.blocked = v
	return v
}

// decodeAppend decodes a string body through un and appends it to dst.
func decodeAppend(un *jsonscan.Unescaper, dst, raw []byte) ([]byte, error) {
	if len(dst) > 512 {
		return dst, nil // a tool name is short; ignore the absurd remainder
	}
	return un.Feed(dst, raw)
}

// checkTool resolves a tool call's name the first time its arguments appear (or
// when the call ends) and refuses names outside the agent's scope.
func (c *ChatInspector) checkTool(t *toolState) Verdict {
	if t.checked {
		return Verdict{}
	}
	t.checked = true
	if c.cfg.ToolAllowed != nil && len(t.name) > 0 && !c.cfg.ToolAllowed(string(t.name)) {
		return Verdict{Blocked: true, Reason: ReasonToolNotAllowed, Tool: string(t.name)}
	}
	return Verdict{}
}

type synthItem struct {
	choice int32
	kind   Kind
	tool   int32
	text   []byte
	merged *locOut // when set, the text is appended to this location instead of a new event
}

// flushChoice ends every text stream of a choice.
func (c *ChatInspector) flushChoice(cs *choiceState, outs []locOut) ([]synthItem, Verdict) {
	var items []synthItem
	add := func(ts *textStream, k Kind, tool int32) Verdict {
		out, v := c.flushStream(ts)
		if v.Blocked {
			return v
		}
		if len(out) == 0 {
			return Verdict{}
		}
		it := synthItem{choice: cs.idx, kind: k, tool: tool, text: append([]byte(nil), out...)}
		for i := range outs {
			if outs[i].ts == ts {
				it.merged = &outs[i]
			}
		}
		items = append(items, it)
		return Verdict{}
	}
	if v := add(&cs.content, KindContent, -1); v.Blocked {
		return nil, v
	}
	if v := add(&cs.refusal, KindRefusal, -1); v.Blocked {
		return nil, v
	}
	for _, t := range cs.tools {
		if v := c.checkTool(t); v.Blocked {
			return nil, v
		}
		if v := add(&t.args, KindToolArgs, t.idx); v.Blocked {
			return nil, v
		}
	}
	return items, Verdict{}
}

// Finish ends the whole stream ([DONE] or end of input): every choice is flushed.
func (c *ChatInspector) Finish(emit Emit) (v Verdict) {
	defer func() {
		if rec := recover(); rec != nil {
			v = panicVerdict()
			c.markBlocked(v)
		}
	}()
	if c.blocked.Blocked {
		return c.blocked
	}
	for _, cs := range c.choices {
		items, v := c.flushChoice(cs, nil)
		if v.Blocked {
			return c.stop(v)
		}
		for _, it := range items {
			emit(Synthesized, c.buildSynth(it))
		}
	}
	return Verdict{}
}

// HeldSince reports the oldest time at which some stream began holding bytes.
func (c *ChatInspector) HeldSince() (time.Time, bool) {
	var oldest time.Time
	see := func(ts *textStream) {
		if ts.st.Held() > 0 && (oldest.IsZero() || ts.held.Before(oldest)) {
			oldest = ts.held
		}
	}
	for _, cs := range c.choices { // no slice building: this runs once per event
		see(&cs.content)
		see(&cs.refusal)
		for _, t := range cs.tools {
			see(&t.args)
		}
	}
	return oldest, !oldest.IsZero()
}

func (c *ChatInspector) streams(cs *choiceState) []*textStream {
	s := []*textStream{&cs.content, &cs.refusal}
	for _, t := range cs.tools {
		s = append(s, &t.args)
	}
	return s
}

// Expire implements the max-hold timer: every stream whose held bytes are older
// than MaxHold is resolved as-is and the released text is emitted.
func (c *ChatInspector) Expire(emit Emit) (v Verdict) {
	defer func() {
		if rec := recover(); rec != nil {
			v = panicVerdict()
			c.markBlocked(v)
		}
	}()
	if c.blocked.Blocked {
		return c.blocked
	}
	now := c.cfg.Now()
	for _, cs := range c.choices {
		for _, ts := range c.streams(cs) {
			if ts.st.Held() == 0 || now.Sub(ts.held) < c.cfg.MaxHold {
				continue
			}
			out, err := ts.st.ForceResolve(ts.out[:0])
			ts.out = out
			c.accumulate(ts, out)
			if v := c.after(ts, err); v.Blocked {
				return c.stop(v)
			}
			if len(out) == 0 {
				continue
			}
			it := synthItem{choice: cs.idx, kind: ts.kind, tool: -1, text: append([]byte(nil), out...)}
			for _, t := range cs.tools {
				if &t.args == ts {
					it.tool = t.idx
				}
			}
			emit(Synthesized, c.buildSynth(it))
		}
	}
	return Verdict{}
}

// ---- synthesized events -----------------------------------------------------------------------------------

// captureTemplate remembers the chunk envelope (id, created, model, ...) so a
// synthesized event looks like its neighbours.
func (c *ChatInspector) captureTemplate(data []byte) {
	root, err := jsonscan.Validate(data, jsonscan.DefaultLimits())
	if err != nil || root.Kind != jsonscan.Object {
		return
	}
	c.tmpl = append(c.tmpl[:0], '{')
	first := true
	for _, key := range []string{"id", "object", "created", "model", "system_fingerprint", "service_tier"} {
		if v, ok := jsonscan.Lookup(data, root, key); ok {
			if !first {
				c.tmpl = append(c.tmpl, ',')
			}
			first = false
			c.tmpl = append(c.tmpl, '"')
			c.tmpl = append(c.tmpl, key...)
			c.tmpl = append(c.tmpl, '"', ':')
			c.tmpl = append(c.tmpl, v.Bytes(data)...)
		}
	}
	c.haveT = true
}

func (c *ChatInspector) buildSynth(it synthItem) []byte {
	b := c.synth[:0]
	if c.haveT {
		b = append(b, c.tmpl...)
	} else {
		b = append(b, `{"object":"chat.completion.chunk"`...)
	}
	b = append(b, `,"choices":[{"index":`...)
	b = strconv.AppendInt(b, int64(it.choice), 10)
	b = append(b, `,"delta":{`...)
	switch it.kind {
	case KindRefusal:
		b = append(b, `"refusal":"`...)
	case KindToolArgs:
		b = append(b, `"tool_calls":[{"index":`...)
		b = strconv.AppendInt(b, int64(it.tool), 10)
		b = append(b, `,"function":{"arguments":"`...)
	default:
		b = append(b, `"content":"`...)
	}
	b = jsonscan.AppendEscaped(b, it.text)
	b = append(b, '"')
	if it.kind == KindToolArgs {
		b = append(b, `}}]`...)
	}
	b = append(b, `},"finish_reason":null}]}`...)
	c.synth = b
	return b
}

// isPureContentChunk reports whether an event carries nothing except one
// choice's content text: only then may Elide drop it without losing information.
func isPureContentChunk(data []byte) bool {
	root, err := jsonscan.Validate(data, jsonscan.DefaultLimits())
	if err != nil {
		return false
	}
	okTop := map[string]bool{"id": true, "object": true, "created": true, "model": true, "system_fingerprint": true, "service_tier": true, "choices": true}
	pure := true
	jsonscan.Fields(data, root, func(f jsonscan.Field) bool {
		if !okTop[string(f.Key)] {
			pure = false
		}
		return pure
	})
	if !pure {
		return false
	}
	choices, ok := jsonscan.Lookup(data, root, "choices")
	if !ok || choices.Kind != jsonscan.Array {
		return false
	}
	n := 0
	jsonscan.Elems(data, choices, func(_ int, ch jsonscan.Span) bool {
		n++
		jsonscan.Fields(data, ch, func(f jsonscan.Field) bool {
			switch string(f.Key) {
			case "index":
			case "finish_reason", "logprobs":
				if f.Value.Kind != jsonscan.Null {
					pure = false
				}
			case "delta":
				dn := 0
				jsonscan.Fields(data, f.Value, func(df jsonscan.Field) bool {
					dn++
					if string(df.Key) != "content" {
						pure = false
					}
					return pure
				})
				if dn != 1 {
					pure = false
				}
			default:
				pure = false
			}
			return pure
		})
		return pure
	})
	return pure && n == 1
}

// AbortEvents emits, for every choice seen so far, a final chunk with
// finish_reason "content_filter" (ADR-26): the first half of the mid-stream
// block protocol. Held text is discarded, never released.
func (c *ChatInspector) AbortEvents(emit Emit) {
	for _, cs := range c.choices {
		b := c.synth[:0]
		if c.haveT {
			b = append(b, c.tmpl...)
		} else {
			b = append(b, `{"object":"chat.completion.chunk"`...)
		}
		b = append(b, `,"choices":[{"index":`...)
		b = strconv.AppendInt(b, int64(cs.idx), 10)
		b = append(b, `,"delta":{},"finish_reason":"content_filter"}]}`...)
		c.synth = b
		emit(Synthesized, b)
	}
}

// Done reports whether the stream ended by itself (chat streams end with [DONE], handled by the caller).
func (c *ChatInspector) Done() bool { return false }
