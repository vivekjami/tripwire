package policy

import "github.com/vivekjami/tripwire/internal/detect"

// SpanContext is the part of a decision that is fixed for a whole stream or
// message: who is calling and where the data is going.
type SpanContext struct {
	Agent *AgentInfo
	Dir   Direction
	Dest  Destination
	// Tokenizer turns a span into a vault token (nil: tokenize rules fall back to redaction).
	Tokenizer func(c detect.Class, value []byte) ([]byte, bool)
	// Approved says a one-time grant covers this call.
	Approved bool
	// Session is the state of the session (nil: unknown).
	Session SessionView
	// Observe, when set, receives every span's text right after its decision (see detect.Observer).
	Observe func(d detect.Detection, dec Decision, value []byte)
}

// Record receives every decision (for lineage and the shadow report). It runs on
// the goroutine that feeds the stream and must not block.
type Record func(d detect.Detection, dec Decision)

// Decider adapts a Snapshot to the detector's decision interface for one
// stream/message. A request captures one Snapshot and one Decider.
func (s *Snapshot) Decider(ctx SpanContext, rec Record) detect.Decider {
	return &spanDecider{s: s, ctx: ctx, rec: rec}
}

// spanDecider is the per-stream decider: it decides, and hands the span's text to ctx.Observe. It is used
// from one goroutine (the one feeding the stream), so it keeps the last decision for Observe.
type spanDecider struct {
	s    *Snapshot
	ctx  SpanContext
	rec  Record
	last Decision
}

// Decide implements detect.Decider.
func (d *spanDecider) Decide(x detect.Detection) detect.Decision {
	ctx := d.ctx
	dec := d.s.Decide(Input{Class: x.Class, Conf: x.Conf, Direction: ctx.Dir, Agent: ctx.Agent, Dest: ctx.Dest, Approved: ctx.Approved, Session: ctx.Session})
	d.last = dec
	if d.rec != nil {
		d.rec(x, dec)
	}
	switch dec.Action {
	case Block:
		return detect.Decision{Action: detect.Block}
	case RequireApproval:
		return detect.Decision{Action: detect.Block, Approval: true}
	case Tokenize:
		// without a vault the span is redacted, never allowed through
		return detect.Decision{Action: detect.Redact, Style: detect.Style(dec.Style), Tokenize: ctx.Tokenizer}
	case Redact:
		return detect.Decision{Action: detect.Redact, Style: detect.Style(dec.Style)}
	}
	return detect.Decision{Action: detect.Pass}
}

// Observe implements detect.Observer.
func (d *spanDecider) Observe(x detect.Detection, value []byte) {
	if d.ctx.Observe != nil {
		d.ctx.Observe(x, d.last, value)
	}
}
