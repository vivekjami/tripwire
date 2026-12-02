package gateway

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/vivekjami/tripwire/internal/auth"
	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/dict"
	"github.com/vivekjami/tripwire/internal/lineage"
	"github.com/vivekjami/tripwire/internal/policy"
	"github.com/vivekjami/tripwire/internal/session"
)

// newLinker builds the lineage linker when tagging is enabled.
func (s *Server) newLinker(sess *session.Manager) (*lineage.Linker, error) {
	c := s.cfg.Lineage.Tagging
	if !c.Enabled {
		return nil, nil
	}
	b, err := os.ReadFile(c.MasterKeyFile) //nolint:gosec // operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("lineage.tagging.master_key_file: %w", err)
	}
	if t := strings.TrimSpace(string(b)); len(t) >= 64 {
		if raw, err := hex.DecodeString(t); err == nil {
			b = raw
		}
	}
	kr, err := lineage.OpenKeyring(b, c.KeyringFile)
	if err != nil {
		return nil, fmt.Errorf("lineage.tagging: %w", err)
	}
	mode := lineage.LinkTenant
	if c.Linkability == "session" {
		mode = lineage.LinkSession
	}
	l := &lineage.Linker{Tagger: &lineage.Tagger{Keys: kr, Default: mode}, Sessions: sess, IDs: s.ids, Emit: s.lin.Emit, OnAudit: s.lin.EmitAudit}
	if len(c.SessionLiterals) > 0 {
		classes := map[string]detect.Class{}
		for _, name := range c.SessionLiterals {
			cl, ok := detect.ClassByName(name)
			if !ok {
				return nil, fmt.Errorf("lineage.tagging.session_literals: unknown class %q", name)
			}
			classes[name] = cl
		}
		l.OnLiteral = func(ctx lineage.Ctx, class string, raw []byte) {
			if cl, ok := classes[class]; ok {
				sess.AddLiteral(ctx.Tenant, ctx.Session, uint32(cl), string(raw))
			}
		}
	}
	return l, nil
}

// linkObserver returns the per-document observer: it turns each detection into a tag (the value entered
// the session) or a flow (the value is leaving toward a sink), by the direction of travel.
func (in *inspection) linkObserver(a *auth.Agent, ver uint32, dir policy.Direction, dest policy.Destination, rec *decisionLog) func(d detect.Detection, dec policy.Decision, value []byte) {
	sess := rec.session
	if sess == "" {
		sess = "agent:" + a.ID
	}
	c := lineage.Ctx{Tenant: a.Tenant, Session: sess, Agent: a.ID, PolicyVer: ver}
	return func(d detect.Detection, dec policy.Decision, value []byte) {
		class := d.Class.String()
		out := lineage.Outcome{Action: actionCode(dec.Action), Mode: 1, RuleID: dec.RuleID, SpanStart: uint32(d.Start), SpanLen: uint16(min(d.End-d.Start, 65535))}
		if dec.Differs() {
			out.WouldHave = actionCode(dec.WouldHave) // 0 means "none"
			out.Mode = uint8(dec.WouldMode) + 1
		}
		sink := lineage.SinkInfo{Name: dest.Name, Tier: dest.Tier.String(), Direction: uint8(dir) + 1}
		switch dir {
		case policy.FromTool:
			in.link.ObserveSource(c, lineage.SourceInfo{Kind: lineage.SourceToolResult, Server: dest.Name, Tool: rec.tool, CallID: rec.callID}, class, d.Conf, value)
		case policy.ToModel:
			sink.Kind = lineage.SinkModel
			in.link.ObserveToModel(c, sink, class, d.Conf, value, out)
		case policy.ToTool:
			sink.Kind = lineage.SinkTool
			sink.Name = firstNonEmpty(rec.tool, dest.Name)
			in.link.ObserveSink(c, sink, class, value, out)
		case policy.ToToolHeader:
			sink.Kind = lineage.SinkToolHeader
			in.link.ObserveSink(c, sink, class, value, out)
		case policy.FromModel, policy.ToUser:
			sink.Kind = lineage.SinkUser
			in.link.ObserveSink(c, sink, class, value, out)
		}
	}
}

func actionCode(a policy.Action) uint8 {
	switch a {
	case policy.Redact:
		return lineage.ActRedact
	case policy.Tokenize:
		return lineage.ActTokenize
	case policy.RequireApproval:
		return lineage.ActRequireApproval
	case policy.Block:
		return lineage.ActBlock
	}
	return lineage.ActAllow
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func sessionClass(id uint32) detect.Class { return detect.Class(id) }

// sessionLits returns the automaton of values the session has seen, when session literals are configured.
func (in *inspection) sessionLits(a *auth.Agent, rec *decisionLog) *dict.Automaton {
	if in.link == nil || in.link.OnLiteral == nil {
		return nil
	}
	sess := rec.session
	if sess == "" {
		sess = "agent:" + a.ID
	}
	return in.sess.Literals(a.Tenant, sess)
}
