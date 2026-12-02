package policy

import (
	"path"

	"github.com/vivekjami/tripwire/internal/detect"
)

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func anyIn(have, want []string) bool {
	for _, h := range have {
		if contains(want, h) {
			return true
		}
	}
	return false
}

// residual evaluates the predicates the decision table does not index.
func (r *crule) residual(in *Input, ci int) bool {
	if in.Conf < r.minConf {
		return false
	}
	a := in.Agent
	if len(r.agentIDs)+len(r.tenants)+len(r.groups) > 0 {
		if a == nil {
			return false
		}
		if len(r.agentIDs) > 0 && !contains(r.agentIDs, a.ID) {
			return false
		}
		if len(r.tenants) > 0 && !contains(r.tenants, a.Tenant) {
			return false
		}
		if len(r.groups) > 0 && !anyIn(a.Groups, r.groups) {
			return false
		}
	}
	if r.lacks && a != nil && a.Clearances.Has(ci) {
		return false
	}
	if r.has && (a == nil || !a.Clearances.Has(ci)) {
		return false
	}
	if !r.sess.matches(in.Session) {
		return false
	}
	if len(r.destKinds) > 0 && !contains(r.destKinds, in.Dest.Kind) {
		return false
	}
	if len(r.destNames) > 0 && !contains(r.destNames, in.Dest.Name) {
		return false
	}
	return true
}

// pick selects the winning rule among cands (already ordered most specific
// first): the strongest action wins, ties go to the more specific rule, and an
// override rule cuts off every less specific rule after it. Monitor and shadow
// rules take part only when includeNonEnforce is set.
func pick(cands []*crule, in *Input, ci int, includeNonEnforce bool) *crule {
	var best *crule
	for _, r := range cands {
		if r.mode != Enforce && !includeNonEnforce {
			continue
		}
		if in.Approved && r.action == RequireApproval {
			continue // a grant lifts a require_approval rule for this call only
		}
		if !r.residual(in, ci) {
			continue
		}
		if best == nil || r.action > best.action {
			best = r
		}
		if r.override {
			break
		}
	}
	return best
}

// CanDetokenize reports whether a tool may receive the real value of a token of class c: some
// enforced tokenize rule covering the class lists a glob that matches the tool name.
func (s *Snapshot) CanDetokenize(c detect.Class, tool string) bool {
	ci := s.tax.IndexOf(c)
	if ci < 0 {
		return false
	}
	for _, r := range s.rules {
		if r.action != Tokenize || r.mode != Enforce || !r.classes.Has(ci) {
			continue
		}
		for _, g := range r.detokenizeFor {
			if ok, _ := path.Match(g, tool); ok {
				return true
			}
		}
	}
	return false
}

// Decide returns the decision for one detected span. It performs no allocation.
//
// Monitor and shadow rules never change what is applied: enforcement is chosen
// from enforce rules only, and a monitor/shadow rule that would have decided
// differently is reported in WouldHave/WouldRule. Monitoring can therefore
// never weaken protection.
func (s *Snapshot) Decide(in Input) Decision {
	d := Decision{Action: s.defaultAction, Style: s.defaultStyle, PolicyVer: s.Version}
	d.WouldHave = d.Action
	ci := s.tax.IndexOf(in.Class)
	if ci < 0 || in.Direction >= numDirections || in.Dest.Tier >= numTiers {
		return d
	}
	cands := s.table[ci][in.Direction][in.Dest.Tier]
	if len(cands) == 0 {
		return d
	}
	if enf := pick(cands, &in, ci, false); enf != nil {
		d.Action, d.Style, d.RuleID, d.WouldHave, d.DetokenizeFor = enf.action, enf.style, enf.id, enf.action, enf.detokenizeFor
	}
	if would := pick(cands, &in, ci, true); would != nil && would.mode != Enforce && would.action != d.Action {
		d.WouldHave, d.WouldRule, d.WouldMode = would.action, would.id, would.mode
	}
	return d
}
