package lineage

import (
	"crypto/sha256"
	"hash/fnv"
	"time"

	"github.com/vivekjami/tripwire/internal/session"
)

// Edge kinds of a flow row.
const (
	EdgeExact         uint8 = 1 // the same fingerprint was seen entering this session
	EdgeShingle       uint8 = 2 // reserved: record-level (shingle) matching, not implemented
	EdgeUnknownSource uint8 = 3 // a sensitive value at a sink whose origin this session has not seen
)

// Source kinds of a tag row.
const (
	SourceToolResult uint8 = 1
	SourceResource   uint8 = 2
	SourceUser       uint8 = 3
	SourceModel      uint8 = 4
	SourceHeader     uint8 = 5
	SourceInferred   uint8 = 6 // inferred from the tool call that produced the value
)

// Sink kinds of a flow row.
const (
	SinkModel      uint8 = 1
	SinkTool       uint8 = 2
	SinkUser       uint8 = 3
	SinkToolHeader uint8 = 4
)

// Actions recorded on a flow, matching policy actions.
const (
	ActAllow uint8 = iota + 1
	ActRedact
	ActTokenize
	ActRequireApproval
	ActBlock
)

// Ctx is what a request knows about itself.
type Ctx struct {
	Tenant, Session, Agent string
	TraceID                [16]byte
	PolicyVer              uint32
	MsgIndex               uint16
}

// SourceInfo describes where a value entered.
type SourceInfo struct {
	Kind        uint8
	Server      string
	Tool        string
	CallID      string
	ResourceRef string
}

// SinkInfo describes where a value is going.
type SinkInfo struct {
	Kind      uint8
	Name      string
	Tier      string
	Direction uint8
}

// Outcome is what policy did with the span.
type Outcome struct {
	Action, Mode, WouldHave uint8
	RuleID                  string
	SpanStart               uint32
	SpanLen                 uint16
}

// Linker turns detections into tag and flow events (WP4.3). It sees a value only to fingerprint it, and
// never stores or emits it.
type Linker struct {
	Tagger   *Tagger
	Sessions *session.Manager
	Emit     func(*Event) bool
	IDs      *IDGen
	Now      func() time.Time
	// OnAudit, when set, receives flow events whose action was block or require_approval: they take the
	// durable path (WP4.4) instead of the best-effort one.
	OnAudit func(*Event) bool
	// OnLiteral, when set, is told about every value that becomes a new tag, with its text: the gateway uses it to
	// remember chosen classes as session literals. The text exists only for the duration of the call.
	OnLiteral func(c Ctx, class string, raw []byte)
}

func (l *Linker) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// SessionID16 maps a session string to the 16 bytes stored in the tables.
func SessionID16(s string) (out [16]byte) {
	h := sha256.Sum256([]byte("session\x00" + s))
	copy(out[:], h[:])
	return out
}

func hash64(s string) uint64 {
	if s == "" {
		return 0
	}
	h := fnv.New64a()
	h.Write([]byte(s))
	return h.Sum64()
}

// ObserveSource records that a value of class entered the session. The tag is new to the session on its
// first sighting only; later sightings emit nothing.
func (l *Linker) ObserveSource(c Ctx, src SourceInfo, class string, conf uint8, raw []byte) {
	tag, epoch, ok, err := l.Tagger.Fingerprint(c.Tenant, c.Session, class, raw)
	if err != nil || !ok {
		return
	}
	info := session.TagInfo{Class: class, Epoch: epoch, SourceKind: src.Kind, Server: src.Server, Tool: src.Tool, CallHash: hash64(src.CallID), FirstSeen: l.now()}
	if !l.Sessions.AddTag(c.Tenant, c.Session, tag, info) {
		return
	}
	e := NewEvent(KindTag)
	e.Tag = TagEvent{TenantID: c.Tenant, SessionID: SessionID16(c.Session), TS: info.FirstSeen, EventID: l.IDs.Next(), TagID: tag, KeyEpoch: epoch,
		DataClass: class, SourceKind: src.Kind, SourceServer: src.Server, SourceTool: src.Tool, SourceCallHash: info.CallHash, SourceRefHash: hash64(src.ResourceRef),
		AgentID: c.Agent, Confidence: conf, TraceID: c.TraceID}
	l.Emit(e)
	if l.OnLiteral != nil {
		l.OnLiteral(c, class, raw)
	}
}

// ObserveSink records that a value of class is leaving toward a sink. If the session has seen the value
// enter, the flow is EXACT and names the tag; otherwise it is recorded as an unknown-source flow with the
// tag it would have, so a later investigation by tag still finds it.
func (l *Linker) ObserveSink(c Ctx, sk SinkInfo, class string, raw []byte, out Outcome) {
	tag, _, ok, err := l.Tagger.Fingerprint(c.Tenant, c.Session, class, raw)
	if err != nil || !ok {
		return
	}
	edge := EdgeUnknownSource
	if _, seen := l.Sessions.LookupTag(c.Tenant, c.Session, tag); seen {
		edge = EdgeExact
	}
	e := NewEvent(KindFlow)
	e.Flow = FlowEvent{TenantID: c.Tenant, SessionID: SessionID16(c.Session), TS: l.now(), EventID: l.IDs.Next(), TagID: tag, EdgeKind: edge,
		SinkKind: sk.Kind, SinkName: sk.Name, SinkTier: sk.Tier, Direction: sk.Direction, AgentID: c.Agent, DataClass: class,
		Action: out.Action, Mode: out.Mode, RuleID: out.RuleID, PolicyVer: c.PolicyVer, MsgIndex: c.MsgIndex,
		SpanStart: out.SpanStart, SpanLen: out.SpanLen, WouldHave: out.WouldHave, TraceID: c.TraceID}
	if (out.Action == ActBlock || out.Action == ActRequireApproval) && l.OnAudit != nil {
		l.OnAudit(e)
		return
	}
	l.Emit(e)
}

// ObserveToModel handles a value found in text on its way to the model (a request body: the user's words
// and whatever the agent resends from earlier turns). A value the session has already seen enter is a flow
// to the model; a value it has not seen is something the user brought, and becomes a tag.
func (l *Linker) ObserveToModel(c Ctx, sk SinkInfo, class string, conf uint8, raw []byte, out Outcome) {
	tag, _, ok, err := l.Tagger.Fingerprint(c.Tenant, c.Session, class, raw)
	if err != nil || !ok {
		return
	}
	if _, seen := l.Sessions.LookupTag(c.Tenant, c.Session, tag); seen {
		l.ObserveSink(c, sk, class, raw, out)
		return
	}
	l.ObserveSource(c, SourceInfo{Kind: SourceUser}, class, conf, raw)
}
