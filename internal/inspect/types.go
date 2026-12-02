// Package inspect applies detection and policy to OpenAI-style traffic:
// streamed chat events (this file and chat_stream.go) and whole documents
// (request bodies and non-stream responses, document.go). It owns the rewriting
// rules: text that is unchanged is forwarded byte-for-byte; rewritten text is
// spliced into the original bytes, never re-serialized.
package inspect

import (
	"time"

	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/jsonscan"
)

// Mode is how a held event is presented to the client (ARCHITECTURE §5.6).
type Mode uint8

// Event modes.
const (
	EmptyDelta Mode = iota // the event is kept, with its text emptied (default)
	Elide                  // an event that carried only held text is dropped
	Coalesce               // like Elide; held text rides on the next event, and a trailing event is synthesized at the end
)

// ParseMode converts a configuration value.
func ParseMode(s string) (Mode, bool) {
	switch s {
	case "empty-delta", "":
		return EmptyDelta, true
	case "elide":
		return Elide, true
	case "coalesce":
		return Coalesce, true
	}
	return EmptyDelta, false
}

// Kind identifies the text stream within a choice.
type Kind uint8

// Text kinds.
const (
	KindContent Kind = iota
	KindRefusal
	KindToolArgs
)

// Reason says why a stream was stopped.
type Reason uint8

// Verdict reasons.
const (
	ReasonNone Reason = iota
	ReasonPolicy
	ReasonToolNotAllowed
	ReasonTooManyMatches
	ReasonBadEvent
	ReasonHostedMCP
	ReasonDetectorPanic // a detector panicked; the stream or request failed closed
)

func (r Reason) String() string {
	return [...]string{"none", "policy", "tool_not_allowed", "too_many_matches", "bad_event", "hosted_mcp", "detector_panic"}[r]
}

// Verdict is the result of processing an event.
type Verdict struct {
	Blocked bool
	Reason  Reason
	Class   detect.Class // the class behind a policy block
	Tool    string       // the offending tool name
	// Approval says the policy block is a require_approval a grant can lift.
	Approval bool
}

// EmitKind says what Emit is being asked to send.
type EmitKind uint8

// Emit kinds.
const (
	Verbatim    EmitKind = iota // forward the original event bytes unchanged (data is nil)
	Rewritten                   // forward data in place of the original event
	Synthesized                 // an extra event inserted by the inspector (data is its JSON)
)

// Emit receives the output of the inspector. data is valid only for the duration of the call.
type Emit func(k EmitKind, data []byte)

// Stats are per-stream counters for the request event.
type Stats struct {
	Detections int
	Redactions int
	Blocks     int
	HeldMax    int // largest number of bytes held back at once, over all text streams
	Holds      int // text holds that ended (a candidate was held, then released, redacted or blocked)
	// HoldMax is the longest time any text waited between being received and being released:
	// 0 on prose by construction (nothing is held), up to one upstream inter-event gap or the
	// max-hold timer on a candidate.
	HoldMax time.Duration
}

// Config configures a ChatInspector.
type Config struct {
	Mode Mode
	// NewDecider returns the decider for text of kind k (policy adapter). Called
	// once per text stream.
	NewDecider func(k Kind) detect.Decider
	// ToolAllowed reports whether the model may call the named tool (agent scope
	// and the tools declared in the request). nil allows everything.
	ToolAllowed func(name string) bool
	MaxMatches  int           // detections per stream before it is stopped (0 = unlimited)
	MaxHold     time.Duration // held candidates older than this are resolved as-is
	Now         func() time.Time
	// NewStages, when set, returns the chain of Phase-3 stages for text of kind k (nil: none). It is
	// called once per text stream; the chain's decisions go through the same decider as T1's.
	NewStages func(k Kind) *detect.StageStream
	// OnLeak, when set, is called for every T3 value that had already been emitted in part.
	OnLeak func(class detect.Class, bytes int)
	// OnHold, when set, is called with the duration of each text hold when it ends.
	OnHold func(time.Duration)
}

// StreamInspector is what the gateway's stream loop needs from an inspector;
// ChatInspector and ResponsesInspector implement it.
type StreamInspector interface {
	Event(data []byte, locs []jsonscan.Loc, emit Emit) Verdict
	Finish(emit Emit) Verdict
	Expire(emit Emit) Verdict
	HeldSince() (time.Time, bool)
	AbortEvents(emit Emit)
	Stats() Stats
	Done() bool
}

var (
	_ StreamInspector = (*ChatInspector)(nil)
	_ StreamInspector = (*ResponsesInspector)(nil)
)

// OnDetectorPanic, when set, is called whenever an inspector recovers a detector panic. The gateway
// counts it (tw_detector_panics_total).
var OnDetectorPanic func()

func panicVerdict() Verdict {
	if OnDetectorPanic != nil {
		OnDetectorPanic()
	}
	return Verdict{Blocked: true, Reason: ReasonDetectorPanic}
}

// markBlocked makes a verdict sticky: every later event of the stream gets it too.
func (c *core) markBlocked(v Verdict) { c.blocked = v }
