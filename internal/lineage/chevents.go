package lineage

import (
	"fmt"
	"hash/fnv"

	"github.com/ClickHouse/ch-go/proto"
)

// Column builders for tag_events, flow_events and finding_events. Enum8 columns are written by name; the
// numeric codes in the event structs follow the DDL (1-based), so the mapping is a table lookup.

var (
	tagSourceNames = [...]string{"", "tool_result", "resource", "user_input", "model_output", "header", "inferred_tool"}
	edgeNames      = [...]string{"", "exact", "shingle", "unknown_source"}
	sinkNames      = [...]string{"", "model", "tool", "user", "tool_header"}
	dirNames       = [...]string{"", "to_model", "from_model", "to_tool", "from_tool", "to_user", "to_tool_header"}
	actionNames    = [...]string{"", "allow", "redact", "tokenize", "require_approval", "block"}
	wouldNames     = [...]string{"none", "allow", "redact", "tokenize", "require_approval", "block"}
	modeNames      = [...]string{"", "enforce", "monitor", "shadow"}
	findingSrc     = [...]string{"", "tool_result", "resource", "tool_meta", "user_input", "model_output"}
)

func name(tab []string, i uint8, fallback string) string {
	if int(i) < len(tab) && tab[i] != "" {
		return tab[i]
	}
	return fallback
}

func u128(b [16]byte) proto.UInt128 { return proto.UInt128{Low: be64(b[8:]), High: be64(b[:8])} }

type tagColumns struct {
	tenantC, agentC, classC, serverC, toolC proto.ColStr
	tenant, agent, class, server, tool      *proto.ColLowCardinality[string]
	session, tag                            proto.ColUInt128
	ts                                      *proto.ColDateTime64
	eventID, callHash, refHash              proto.ColUInt64
	epoch                                   proto.ColUInt16
	srcKind                                 proto.ColEnum
	conf                                    proto.ColUInt8
	preview, trace                          proto.ColFixedStr
}

func newTagColumns() *tagColumns {
	c := &tagColumns{ts: new(proto.ColDateTime64).WithPrecision(proto.PrecisionMilli), preview: proto.ColFixedStr{Size: 4}, trace: proto.ColFixedStr{Size: 16}}
	c.tenant, c.agent, c.class, c.server, c.tool = c.tenantC.LowCardinality(), c.agentC.LowCardinality(), c.classC.LowCardinality(), c.serverC.LowCardinality(), c.toolC.LowCardinality()
	return c
}

func (c *tagColumns) input() proto.Input {
	return proto.Input{{Name: "tenant_id", Data: c.tenant}, {Name: "session_id", Data: &c.session}, {Name: "ts", Data: c.ts}, {Name: "event_id", Data: &c.eventID},
		{Name: "tag_id", Data: &c.tag}, {Name: "key_epoch", Data: &c.epoch}, {Name: "data_class", Data: c.class}, {Name: "source_kind", Data: &c.srcKind},
		{Name: "source_server", Data: c.server}, {Name: "source_tool", Data: c.tool}, {Name: "source_call_hash", Data: &c.callHash}, {Name: "source_ref_hash", Data: &c.refHash},
		{Name: "agent_id", Data: c.agent}, {Name: "confidence", Data: &c.conf}, {Name: "preview", Data: &c.preview}, {Name: "trace_id", Data: &c.trace}}
}

func (c *tagColumns) append(e *TagEvent) {
	c.tenant.Append(e.TenantID)
	c.session.Append(u128(e.SessionID))
	c.ts.Append(e.TS)
	c.eventID.Append(e.EventID)
	c.tag.Append(u128(e.TagID))
	c.epoch.Append(e.KeyEpoch)
	c.class.Append(e.DataClass)
	c.srcKind.Append(name(tagSourceNames[:], e.SourceKind, "tool_result"))
	c.server.Append(e.SourceServer)
	c.tool.Append(e.SourceTool)
	c.callHash.Append(e.SourceCallHash)
	c.refHash.Append(e.SourceRefHash)
	c.agent.Append(e.AgentID)
	c.conf.Append(e.Confidence)
	c.preview.Append(e.Preview[:])
	c.trace.Append(e.TraceID[:])
}

type flowColumns struct {
	tenantC, agentC, classC, sinkNameC, tierC, ruleC proto.ColStr
	tenant, agent, class, sinkName, tier, rule       *proto.ColLowCardinality[string]
	session, tag                                     proto.ColUInt128
	ts                                               *proto.ColDateTime64
	eventID                                          proto.ColUInt64
	edge, sinkKind, dir, action, mode, would         proto.ColEnum
	polVer, spanStart                                proto.ColUInt32
	msgIndex, spanLen                                proto.ColUInt16
	trace                                            proto.ColFixedStr
}

func newFlowColumns() *flowColumns {
	c := &flowColumns{ts: new(proto.ColDateTime64).WithPrecision(proto.PrecisionMilli), trace: proto.ColFixedStr{Size: 16}}
	c.tenant, c.agent, c.class, c.sinkName, c.tier, c.rule = c.tenantC.LowCardinality(), c.agentC.LowCardinality(), c.classC.LowCardinality(), c.sinkNameC.LowCardinality(), c.tierC.LowCardinality(), c.ruleC.LowCardinality()
	return c
}

func (c *flowColumns) input() proto.Input {
	return proto.Input{{Name: "tenant_id", Data: c.tenant}, {Name: "session_id", Data: &c.session}, {Name: "ts", Data: c.ts}, {Name: "event_id", Data: &c.eventID},
		{Name: "tag_id", Data: &c.tag}, {Name: "edge_kind", Data: &c.edge}, {Name: "sink_kind", Data: &c.sinkKind}, {Name: "sink_name", Data: c.sinkName},
		{Name: "sink_tier", Data: c.tier}, {Name: "direction", Data: &c.dir}, {Name: "agent_id", Data: c.agent}, {Name: "data_class", Data: c.class},
		{Name: "action", Data: &c.action}, {Name: "mode", Data: &c.mode}, {Name: "rule_id", Data: c.rule}, {Name: "policy_ver", Data: &c.polVer},
		{Name: "msg_index", Data: &c.msgIndex}, {Name: "span_start", Data: &c.spanStart}, {Name: "span_len", Data: &c.spanLen},
		{Name: "would_have", Data: &c.would}, {Name: "trace_id", Data: &c.trace}}
}

func (c *flowColumns) append(e *FlowEvent) {
	c.tenant.Append(e.TenantID)
	c.session.Append(u128(e.SessionID))
	c.ts.Append(e.TS)
	c.eventID.Append(e.EventID)
	c.tag.Append(u128(e.TagID))
	c.edge.Append(name(edgeNames[:], e.EdgeKind, "exact"))
	c.sinkKind.Append(name(sinkNames[:], e.SinkKind, "tool"))
	c.sinkName.Append(e.SinkName)
	c.tier.Append(e.SinkTier)
	c.dir.Append(name(dirNames[:], e.Direction, "to_tool"))
	c.agent.Append(e.AgentID)
	c.class.Append(e.DataClass)
	c.action.Append(name(actionNames[:], e.Action, "allow"))
	c.mode.Append(name(modeNames[:], e.Mode, "enforce"))
	c.rule.Append(e.RuleID)
	c.polVer.Append(e.PolicyVer)
	c.msgIndex.Append(e.MsgIndex)
	c.spanStart.Append(e.SpanStart)
	c.spanLen.Append(e.SpanLen)
	c.would.Append(name(wouldNames[:], e.WouldHave, "none"))
	c.trace.Append(e.TraceID[:])
}

type findingColumns struct {
	tenantC, agentC, classC, serverC, toolC proto.ColStr
	tenant, agent, class, server, tool      *proto.ColLowCardinality[string]
	detectors                               *proto.ColArr[string]
	detC                                    proto.ColStr
	session                                 proto.ColUInt128
	ts                                      *proto.ColDateTime64
	eventID, callHash, contentFP            proto.ColUInt64
	score                                   proto.ColUInt8
	srcKind                                 proto.ColEnum
	trace                                   proto.ColFixedStr
}

func newFindingColumns() *findingColumns {
	c := &findingColumns{ts: new(proto.ColDateTime64).WithPrecision(proto.PrecisionMilli), trace: proto.ColFixedStr{Size: 16}}
	c.tenant, c.agent, c.class, c.server, c.tool = c.tenantC.LowCardinality(), c.agentC.LowCardinality(), c.classC.LowCardinality(), c.serverC.LowCardinality(), c.toolC.LowCardinality()
	c.detectors = proto.NewArray[string](c.detC.LowCardinality())
	return c
}

func (c *findingColumns) input() proto.Input {
	return proto.Input{{Name: "tenant_id", Data: c.tenant}, {Name: "session_id", Data: &c.session}, {Name: "ts", Data: c.ts}, {Name: "event_id", Data: &c.eventID},
		{Name: "finding_class", Data: c.class}, {Name: "detectors", Data: c.detectors}, {Name: "score", Data: &c.score}, {Name: "source_kind", Data: &c.srcKind},
		{Name: "source_server", Data: c.server}, {Name: "source_tool", Data: c.tool}, {Name: "source_call_hash", Data: &c.callHash}, {Name: "content_fp", Data: &c.contentFP},
		{Name: "agent_id", Data: c.agent}, {Name: "trace_id", Data: &c.trace}}
}

func (c *findingColumns) append(e *FindingEvent) {
	c.tenant.Append(e.TenantID)
	c.session.Append(u128(e.SessionID))
	c.ts.Append(e.TS)
	c.eventID.Append(e.EventID)
	c.class.Append(e.FindingClass)
	c.detectors.Append(e.Detectors)
	c.score.Append(e.Score)
	c.srcKind.Append(name(findingSrc[:], e.SourceKind, "tool_result"))
	c.server.Append(e.SourceServer)
	c.tool.Append(e.SourceTool)
	c.callHash.Append(e.SourceCallHash)
	c.contentFP.Append(e.ContentFP)
	c.agent.Append(e.AgentID)
	c.trace.Append(e.TraceID[:])
}

// batchToken is the insert_deduplication_token of one table's part of a batch: deterministic in the event ids
// it carries, so a retry of the same batch is deduplicated by the server and a different batch never is.
func batchToken(node, table string, ids []uint64) string {
	h := fnv.New64a()
	var b [8]byte
	for _, id := range ids {
		for i := 0; i < 8; i++ {
			b[i] = byte(id >> (8 * i))
		}
		h.Write(b[:])
	}
	return fmt.Sprintf("%s:%s:%d:%x", node, table, len(ids), h.Sum64())
}
