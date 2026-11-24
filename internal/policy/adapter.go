package policy

import "github.com/vivekjami/tripwire/internal/detect"

// SpanContext is the part of a decision that is fixed for a whole stream or
// message: who is calling and where the data is going.
type SpanContext struct {
	Agent *AgentInfo
	Dir   Direction
	Dest  Destination
}

// Record receives every decision (for lineage and the shadow report). It runs on
// the goroutine that feeds the stream and must not block.
type Record func(d detect.Detection, dec Decision)

// Decider adapts a Snapshot to the detector's decision interface for one
// stream/message. A request captures one Snapshot and one Decider.
func (s *Snapshot) Decider(ctx SpanContext, rec Record) detect.Decider {
	return detect.DeciderFunc(func(d detect.Detection) detect.Decision {
		dec := s.Decide(Input{Class: d.Class, Conf: d.Conf, Direction: ctx.Dir, Agent: ctx.Agent, Dest: ctx.Dest})
		if rec != nil {
			rec(d, dec)
		}
		switch dec.Action {
		case Block:
			return detect.Decision{Action: detect.Block}
		case Redact:
			return detect.Decision{Action: detect.Redact, Style: detect.Style(dec.Style)}
		}
		return detect.Decision{Action: detect.Pass}
	})
}
