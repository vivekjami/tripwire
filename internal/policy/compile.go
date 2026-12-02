package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/vivekjami/tripwire/internal/detect"
	"sort"

	"gopkg.in/yaml.v3"
)

const allDirs = uint8(1<<numDirections - 1)
const allTiers = uint8(1<<numTiers - 1)

// crule is a compiled rule.
type crule struct {
	id            string
	mode          Mode
	action        Action
	detokenizeFor []string
	style         Style
	priority      int
	override      bool
	classes       ClassSet
	dirs          uint8
	tiers         uint8
	minConf       uint8
	spec          int

	agentIDs, tenants, groups []string
	lacks, has                bool
	destKinds, destNames      []string
	sess                      sessionPred

	line int
}

// Snapshot is an immutable compiled policy. Obtain one from Parse; publish it
// with a Holder. A request captures one Snapshot and uses it for its whole life.
type Snapshot struct {
	Version uint32 // assigned when published
	Hash    string // SHA-256 of the source bytes

	tax           *Taxonomy
	defaultAction Action
	defaultStyle  Style
	rules         []*crule
	table         [64][numDirections][numTiers][]*crule
}

// Rules returns the number of compiled rules.
func (s *Snapshot) Rules() int { return len(s.rules) }

var (
	actionByName = map[string]Action{"allow": Allow, "redact": Redact, "tokenize": Tokenize, "require_approval": RequireApproval, "block": Block}
	modeByName   = map[string]Mode{"enforce": Enforce, "monitor": Monitor, "shadow": Shadow}
	styleByName  = map[string]Style{"label": StyleLabel, "mask": StyleMask, "mask_last4": StyleMaskLast4}
	dirByName    = func() map[string]Direction {
		m := map[string]Direction{}
		for i, n := range directionNames {
			m[n] = Direction(i)
		}
		return m
	}()
	tierByName = func() map[string]Tier {
		m := map[string]Tier{}
		for i, n := range tierNames {
			m[n] = Tier(i)
		}
		return m
	}()
	kindNames = map[string]bool{"model": true, "tool": true, "user": true}
)

// Parse strictly parses, validates, lints and compiles a policy. Findings that
// are errors stop compilation (the returned Problems then has errors); warnings
// are returned alongside a usable Snapshot.
func Parse(raw []byte, tax *Taxonomy) (*Snapshot, Problems) {
	f, root, ps := decodeFile(raw)
	if ps != nil {
		return nil, ps
	}
	add := func(line int, path, msg string, warn bool) {
		ps = append(ps, Problem{Line: line, Path: path, Msg: msg, Warning: warn})
	}
	if f.Version != 1 {
		add(lineOf(root, "version"), "version", fmt.Sprintf("unsupported policy version %d (this build understands 1)", f.Version), false)
	}
	s := &Snapshot{tax: tax, defaultAction: Allow, defaultStyle: StyleLabel}
	sum := sha256.Sum256(raw)
	s.Hash = hex.EncodeToString(sum[:])
	if f.DefaultAction != "" {
		if a, ok := actionByName[f.DefaultAction]; ok {
			s.defaultAction = a
		} else {
			add(lineOf(root, "default_action"), "default_action", fmt.Sprintf("unknown action %q", f.DefaultAction), false)
		}
	}
	if f.DefaultStyle != "" {
		if st, ok := styleByName[f.DefaultStyle]; ok {
			s.defaultStyle = st
		} else {
			add(lineOf(root, "default_style"), "default_style", fmt.Sprintf("unknown style %q", f.DefaultStyle), false)
		}
	}
	seen := map[string]int{}
	for i, ry := range f.Rules {
		p := fmt.Sprintf("rules[%d]", i)
		line := func(k ...string) int {
			path := []any{"rules", i}
			for _, x := range k {
				path = append(path, x)
			}
			return lineOf(root, path...)
		}
		r := &crule{id: ry.ID, priority: ry.Priority, override: ry.Override, dirs: allDirs, tiers: allTiers, line: line()}
		if ry.ID == "" {
			add(line("id"), p+".id", "must be set", false)
		} else if prev, dup := seen[ry.ID]; dup {
			add(line("id"), p+".id", fmt.Sprintf("duplicate rule id %q (first defined at line %d)", ry.ID, prev), false)
		} else {
			seen[ry.ID] = line()
		}
		if m, ok := modeByName[orDefault(ry.Mode, "enforce")]; ok {
			r.mode = m
		} else {
			add(line("mode"), p+".mode", fmt.Sprintf("unknown mode %q (enforce, monitor, shadow)", ry.Mode), false)
		}
		switch ry.Action {
		case "":
			add(line("action"), p+".action", "must be set", false)
		default:
			if a, ok := actionByName[ry.Action]; ok {
				r.action = a
			} else {
				add(line("action"), p+".action", fmt.Sprintf("unknown action %q (allow, redact, tokenize, require_approval, block)", ry.Action), false)
			}
		}
		if len(ry.DetokenizeFor) > 0 {
			if r.action != Tokenize {
				add(line("detokenize_for"), p+".detokenize_for", "only a tokenize rule can name tools that receive the real value", false)
			}
			r.detokenizeFor = ry.DetokenizeFor
		}
		r.style = s.defaultStyle
		if ry.Style != "" {
			if st, ok := styleByName[ry.Style]; ok {
				r.style = st
			} else {
				add(line("style"), p+".style", fmt.Sprintf("unknown style %q (label, mask, mask_last4)", ry.Style), false)
			}
		}
		// class
		if len(ry.Match.Class) == 0 {
			r.classes = allClassSet(tax)
		}
		for _, pat := range ry.Match.Class {
			set, ok := tax.Expand(pat)
			if !ok {
				add(line("match", "class"), p+".match.class", fmt.Sprintf("pattern %q matches no class in the taxonomy", pat), false)
			}
			r.classes |= set
		}
		// direction
		if len(ry.Match.Direction) > 0 {
			r.dirs = 0
			for _, d := range ry.Match.Direction {
				if dd, ok := dirByName[d]; ok {
					r.dirs |= 1 << dd
				} else {
					add(line("match", "direction"), p+".match.direction", fmt.Sprintf("unknown direction %q", d), false)
				}
			}
		}
		// destination
		if len(ry.Match.Destination.Tier) > 0 {
			r.tiers = 0
			for _, t := range ry.Match.Destination.Tier {
				if tt, ok := tierByName[t]; ok {
					r.tiers |= 1 << tt
				} else {
					add(line("match", "destination", "tier"), p+".match.destination.tier", fmt.Sprintf("unknown tier %q", t), false)
				}
			}
		}
		for _, k := range ry.Match.Destination.Kind {
			if !kindNames[k] {
				add(line("match", "destination", "kind"), p+".match.destination.kind", fmt.Sprintf("unknown destination kind %q (model, tool, user)", k), false)
			}
		}
		r.destKinds, r.destNames = ry.Match.Destination.Kind, ry.Match.Destination.Name
		if c := ry.Match.MinConfidence; c < 0 || c > 100 {
			add(line("match", "min_confidence"), p+".match.min_confidence", "must be 0-100", false)
		} else {
			r.minConf = uint8(c)
		}
		am := ry.Match.Agent
		r.agentIDs, r.tenants, r.groups, r.lacks, r.has = am.ID, am.Tenant, am.Group, am.LacksClearance, am.HasClearance
		if am.LacksClearance && am.HasClearance {
			add(line("match", "agent"), p+".match.agent", "lacks_clearance and has_clearance cannot both be set (the rule could never match)", false)
		}
		sm := ry.Match.Session
		if sm.InjectionFlag != nil {
			r.sess.flag = 1
			if !*sm.InjectionFlag {
				r.sess.flag = -1
			}
		}
		for _, pat := range sm.HasTagClass {
			set, ok := tax.Expand(pat)
			if !ok {
				add(line("match", "session", "has_tag_class"), p+".match.session.has_tag_class", fmt.Sprintf("pattern %q matches no class in the taxonomy", pat), false)
			}
			for ci := 0; ci < tax.Len(); ci++ {
				if set.Has(ci) {
					r.sess.tags = append(r.sess.tags, tax.Name(ci))
				}
			}
		}
		if sm.MinDistinctDestinations < 0 {
			add(line("match", "session", "min_distinct_destinations"), p+".match.session.min_distinct_destinations", "must not be negative", false)
		}
		r.sess.dests = sm.MinDistinctDestinations
		// specificity: how many dimensions the rule constrains
		spec := 0
		if r.sess.any() {
			spec++
		}
		if r.classes != allClassSet(tax) {
			spec++
		}
		if r.dirs != allDirs {
			spec++
		}
		if len(am.ID)+len(am.Tenant)+len(am.Group) > 0 || am.LacksClearance || am.HasClearance {
			spec++
		}
		if r.tiers != allTiers || len(r.destKinds)+len(r.destNames) > 0 {
			spec++
		}
		if r.minConf > 0 {
			spec++
		}
		r.spec = spec
		s.rules = append(s.rules, r)
	}
	if len(ps.Errors()) > 0 {
		return nil, ps
	}
	ps = append(ps, lint(s)...)
	if len(ps.Errors()) > 0 {
		return nil, ps
	}
	s.buildTable()
	for i, g := range f.Tests {
		if msg := s.runGolden(g); msg != "" {
			ps = append(ps, Problem{Line: lineOf(root, "tests", i), Path: fmt.Sprintf("tests[%d] %s", i, g.Name), Msg: msg})
		}
	}
	if len(ps.Errors()) > 0 {
		return nil, ps
	}
	return s, ps
}

// runGolden evaluates one golden test and returns what is wrong with it ("" when it passes).
func (s *Snapshot) runGolden(g GoldenY) string {
	c, ok := detect.ClassByName(g.Class)
	if !ok {
		return fmt.Sprintf("unknown class %q", g.Class)
	}
	want, ok := actionByName[g.Expect]
	if !ok {
		return fmt.Sprintf("expect must be one of allow, redact, tokenize, require_approval, block; got %q", g.Expect)
	}
	dir := FromModel
	if g.Direction != "" {
		if dir, ok = dirByName[g.Direction]; !ok {
			return fmt.Sprintf("unknown direction %q", g.Direction)
		}
	}
	tier := TierUnknown
	if g.Tier != "" {
		if tier, ok = tierByName[g.Tier]; !ok {
			return fmt.Sprintf("unknown tier %q", g.Tier)
		}
	}
	conf := uint8(100)
	if g.Confidence > 0 {
		conf = uint8(min(g.Confidence, 100))
	}
	in := Input{Class: c, Conf: conf, Direction: dir, Dest: Destination{Kind: g.Kind, Name: g.Dest, Tier: tier}, Approved: g.Approved}
	if g.Agent != "" || g.Tenant != "" {
		in.Agent = &AgentInfo{ID: g.Agent, Tenant: g.Tenant}
	}
	d := s.Decide(in)
	if d.Action != want {
		return fmt.Sprintf("golden decision failed: %s %s flowing %s gave %s (rule %q), expected %s", g.Class, g.Direction, tier, d.Action, d.RuleID, want)
	}
	if g.Rule != "" && d.RuleID != g.Rule {
		return fmt.Sprintf("golden decision failed: decided by rule %q, expected %q", d.RuleID, g.Rule)
	}
	return ""
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func allClassSet(t *Taxonomy) ClassSet {
	if t.Len() >= 64 {
		return ^ClassSet(0)
	}
	return ClassSet(1)<<uint(t.Len()) - 1
}

// less orders rules by specificity (desc), priority (desc), then id (asc), so
// a lookup walks the most specific rules first and ties are deterministic.
func less(a, b *crule) bool {
	if a.spec != b.spec {
		return a.spec > b.spec
	}
	if a.priority != b.priority {
		return a.priority > b.priority
	}
	return a.id < b.id
}

func (s *Snapshot) buildTable() {
	for _, r := range s.rules {
		for ci := 0; ci < s.tax.Len(); ci++ {
			if !r.classes.Has(ci) {
				continue
			}
			for d := 0; d < int(numDirections); d++ {
				if r.dirs&(1<<uint(d)) == 0 {
					continue
				}
				for t := 0; t < int(numTiers); t++ {
					if r.tiers&(1<<uint(t)) != 0 {
						s.table[ci][d][t] = append(s.table[ci][d][t], r)
					}
				}
			}
		}
	}
	for ci := range s.table {
		for d := range s.table[ci] {
			for t := range s.table[ci][d] {
				c := s.table[ci][d][t]
				sort.SliceStable(c, func(i, j int) bool { return less(c[i], c[j]) })
			}
		}
	}
}

// superset reports whether every input that matches b also matches a.
func superset(a, b *crule) bool {
	if a.classes&b.classes != b.classes || a.dirs&b.dirs != b.dirs || a.tiers&b.tiers != b.tiers || a.minConf > b.minConf {
		return false
	}
	if !subsetStr(b.agentIDs, a.agentIDs) || !subsetStr(b.tenants, a.tenants) || !subsetStr(b.groups, a.groups) ||
		!subsetStr(b.destKinds, a.destKinds) || !subsetStr(b.destNames, a.destNames) {
		return false
	}
	if a.lacks && !b.lacks || a.has && !b.has {
		return false
	}
	if a.sess.any() && !a.sess.equal(b.sess) { // a is more specific in the session dimension unless it is the same
		return false
	}
	return true
}

// subsetStr: constraint list sub is at least as narrow as sup. An empty list is
// "unconstrained" (matches everything), so it is a superset of any list.
func subsetStr(sub, sup []string) bool {
	if len(sup) == 0 {
		return true
	}
	if len(sub) == 0 {
		return false
	}
	for _, x := range sub {
		found := false
		for _, y := range sup {
			if x == y {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// sessionPred is the session part of a rule.
type sessionPred struct {
	flag  int8 // 0: not constrained, 1: must be flagged, -1: must not be
	tags  []string
	dests int
}

func (p sessionPred) any() bool { return p.flag != 0 || len(p.tags) > 0 || p.dests > 0 }

func (p sessionPred) equal(q sessionPred) bool {
	if p.flag != q.flag || p.dests != q.dests || !subsetStr(p.tags, q.tags) || !subsetStr(q.tags, p.tags) {
		return false
	}
	return true
}

// matches evaluates the predicate against a session view (nil = an unknown, empty session).
func (p sessionPred) matches(v SessionView) bool {
	if !p.any() {
		return true
	}
	flagged, dests := false, 0
	if v != nil {
		flagged, dests = v.InjectionFlag(), v.DistinctDestinations()
	}
	if p.flag == 1 && !flagged || p.flag == -1 && flagged || dests < p.dests {
		return false
	}
	if len(p.tags) > 0 {
		if v == nil {
			return false
		}
		ok := false
		for _, t := range p.tags {
			if v.HasTagClass(t) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func sameMatch(a, b *crule) bool { return superset(a, b) && superset(b, a) }

// lint finds contradictions (errors) and shadowed or redundant rules (warnings).
func lint(s *Snapshot) Problems {
	var ps Problems
	for i, a := range s.rules {
		for j, b := range s.rules {
			if i >= j || a.mode != b.mode {
				continue
			}
			// same-specificity contradiction: identical matches, different actions, nothing to break the tie
			if sameMatch(a, b) && a.action != b.action && a.priority == b.priority && a.override == b.override {
				ps = append(ps, Problem{Line: b.line, Path: "rule " + b.id,
					Msg: fmt.Sprintf("contradicts rule %q (line %d): identical match, different action (%s vs %s), same priority; set a priority or make one more specific", a.id, a.line, a.action, b.action)})
			}
		}
	}
	for _, r := range s.rules {
		if r.mode != Enforce {
			continue
		}
		for _, o := range s.rules {
			if o == r || o.mode != Enforce || r.override {
				continue
			}
			if superset(o, r) && o.action > r.action && !(sameMatch(o, r)) {
				ps = append(ps, Problem{Line: r.line, Path: "rule " + r.id, Warning: true,
					Msg: fmt.Sprintf("shadowed: rule %q (line %d) matches everything this rule matches and has a stronger action (%s over %s), so this rule can never decide", o.id, o.line, o.action, r.action)})
				break
			}
			if sameMatch(o, r) && o.action == r.action && o.id < r.id {
				ps = append(ps, Problem{Line: r.line, Path: "rule " + r.id, Warning: true,
					Msg: fmt.Sprintf("redundant: rule %q (line %d) has the identical match and action", o.id, o.line)})
				break
			}
		}
	}
	return ps
}

// ParseYAMLNode is exposed for tooling that needs the raw schema (docs, editors).
func ParseYAMLNode(raw []byte) (*yaml.Node, error) {
	var n yaml.Node
	return &n, yaml.Unmarshal(raw, &n)
}
