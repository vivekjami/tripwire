package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/vivekjami/tripwire/internal/detect"
)

func tax(t testing.TB) *Taxonomy {
	t.Helper()
	x, err := DefaultTaxonomy()
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func compile(t testing.TB, src string) *Snapshot {
	t.Helper()
	s, ps := Parse([]byte(src), tax(t))
	if s == nil {
		t.Fatalf("policy rejected:\n%v", ps)
	}
	return s
}

const basePolicy = `
version: 1
default_action: allow
rules:
  - id: secrets-block
    match: { class: "SECRET.*", direction: [to_model, from_model] }
    action: block
  - id: pan-redact
    match: { class: PCI.PAN, min_confidence: 90 }
    action: redact
  - id: pan-redact-last4-internal
    match: { class: PCI.PAN, min_confidence: 90, destination: { tier: internal } }
    action: redact
    style: mask_last4
  - id: pan-low-conf-monitor
    mode: monitor
    match: { class: PCI.PAN, min_confidence: 30 }
    action: block
  - id: ssn-cleared-allow
    override: true
    match: { class: GOV.US_SSN, agent: { has_clearance: true } }
    action: allow
  - id: ssn-redact
    match: { class: GOV.US_SSN }
    action: redact
`

func agent(clear ...string) *AgentInfo {
	x, _ := DefaultTaxonomy()
	return &AgentInfo{ID: "bot", Tenant: "acme", Groups: []string{"support"}, Clearances: x.ClearanceSet(clear)}
}

func TestGoldenDecisions(t *testing.T) {
	s := compile(t, basePolicy)
	type tc struct {
		name   string
		in     Input
		action Action
		style  Style
		rule   string
		would  Action
		wrule  string
	}
	pan := func(conf uint8, tier Tier) Input {
		return Input{Class: detect.PCIPAN, Conf: conf, Direction: FromModel, Agent: agent(), Dest: Destination{Kind: "user", Tier: tier}}
	}
	for _, c := range []tc{
		{"pan high confidence external", pan(98, TierExternal), Redact, StyleLabel, "pan-redact", Redact, ""},
		{"pan internal: the more specific rule picks mask_last4", pan(98, TierInternal), Redact, StyleMaskLast4, "pan-redact-last4-internal", Redact, ""},
		{"pan low confidence: only the monitor rule matches; nothing is applied but would_have records the block",
			pan(40, TierExternal), Allow, StyleLabel, "", Allow, ""},
		{"secret to model blocks", Input{Class: detect.SecretAWSAccessKey, Conf: 95, Direction: ToModel, Agent: agent(), Dest: Destination{Tier: TierExternal}}, Block, StyleLabel, "secrets-block", Block, ""},
		{"secret to a tool is not covered by the rule: default allow", Input{Class: detect.SecretAWSAccessKey, Conf: 95, Direction: ToTool, Agent: agent()}, Allow, StyleLabel, "", Allow, ""},
		{"ssn for an agent without clearance is redacted", Input{Class: detect.GOVUSSSN, Conf: 97, Direction: FromModel, Agent: agent()}, Redact, StyleLabel, "ssn-redact", Redact, ""},
		{"ssn for a cleared agent: the override rule cuts off nothing more specific, but allow loses to redact by precedence only among equals; override beats LESS specific rules",
			Input{Class: detect.GOVUSSSN, Conf: 97, Direction: FromModel, Agent: agent("GOV.*")}, Allow, StyleLabel, "ssn-cleared-allow", Allow, ""},
		{"an uncovered class falls to the default", Input{Class: detect.FINIBAN, Conf: 95, Direction: FromModel, Agent: agent()}, Allow, StyleLabel, "", Allow, ""},
	} {
		got := s.Decide(c.in)
		if got.Action != c.action || got.Style != c.style || got.RuleID != c.rule {
			t.Errorf("%s:\n got  %+v\n want action=%v style=%v rule=%q", c.name, got, c.action, c.style, c.rule)
		}
	}
	// the low-confidence PAN: monitor rule reports what it would have done
	d := s.Decide(pan(40, TierExternal))
	if d.Action != Allow || d.WouldHave != Block || d.WouldRule != "pan-low-conf-monitor" || d.WouldMode != Monitor || !d.Differs() {
		t.Errorf("monitor would_have: %+v", d)
	}
}

// Monitoring can never weaken enforcement: a monitor rule with a weaker or
// stronger action never changes what an enforce rule applies.
func TestMonitorAndShadowNeverChangeWhatIsApplied(t *testing.T) {
	s := compile(t, `
version: 1
rules:
  - id: enforce-block
    match: { class: PCI.PAN }
    action: block
  - id: monitor-allow-more-specific
    mode: monitor
    override: true
    match: { class: PCI.PAN, direction: from_model, min_confidence: 50 }
    action: allow
  - id: shadow-redact
    mode: shadow
    match: { class: PCI.PAN }
    action: redact
`)
	d := s.Decide(Input{Class: detect.PCIPAN, Conf: 99, Direction: FromModel, Agent: agent()})
	if d.Action != Block || d.RuleID != "enforce-block" {
		t.Fatalf("a monitor rule weakened enforcement: %+v", d)
	}
	if d.WouldRule != "monitor-allow-more-specific" || d.WouldHave != Allow || d.WouldMode != Monitor {
		t.Fatalf("would_have not recorded: %+v", d)
	}
	// with no enforce rule, monitor/shadow rules apply nothing
	s2 := compile(t, "version: 1\nrules:\n  - {id: m, mode: monitor, match: {class: PCI.PAN}, action: block}\n  - {id: sh, mode: shadow, match: {class: PCI.PAN}, action: redact}\n")
	d2 := s2.Decide(Input{Class: detect.PCIPAN, Conf: 99, Direction: FromModel, Agent: agent()})
	if d2.Action != Allow || d2.WouldHave != Block {
		t.Fatalf("%+v", d2)
	}
}

func TestPrecedenceAndOverride(t *testing.T) {
	// two enforce rules match the same span: the stronger action wins unless an override cuts it off
	s := compile(t, `
version: 1
rules:
  - {id: broad-block, match: {class: "PCI.*"}, action: block}
  - {id: specific-allow, match: {class: PCI.PAN, direction: to_user}, action: allow}
  - {id: specific-allow-override, override: true, match: {class: PCI.PAN, direction: to_tool, min_confidence: 10}, action: allow}
`)
	in := Input{Class: detect.PCIPAN, Conf: 99, Agent: agent()}
	in.Direction = ToUser
	if d := s.Decide(in); d.Action != Block || d.RuleID != "broad-block" {
		t.Errorf("without override, block beats a more specific allow: %+v", d)
	}
	in.Direction = ToTool
	if d := s.Decide(in); d.Action != Allow || d.RuleID != "specific-allow-override" {
		t.Errorf("an override rule must cut off the less specific block: %+v", d)
	}
}

func TestAgentPredicates(t *testing.T) {
	s := compile(t, `
version: 1
rules:
  - {id: by-id, match: {class: PCI.PAN, agent: {id: [alice, bob]}}, action: allow}
  - {id: by-tenant, match: {class: PCI.PAN, agent: {tenant: globex}}, action: allow}
  - {id: by-group, match: {class: PCI.PAN, agent: {group: [finance]}}, action: allow}
  - {id: lacks, match: {class: PCI.PAN, agent: {lacks_clearance: true}}, action: redact}
`)
	x := tax(t)
	in := func(a *AgentInfo) Decision {
		return s.Decide(Input{Class: detect.PCIPAN, Conf: 99, Direction: FromModel, Agent: a})
	}
	if d := in(&AgentInfo{ID: "alice"}); d.RuleID != "lacks" { // alice matches by-id (allow) but also lacks clearance (redact): redact is stronger
		t.Errorf("alice: %+v", d)
	}
	if d := in(&AgentInfo{ID: "alice", Clearances: x.ClearanceSet([]string{"PCI.PAN"})}); d.RuleID != "by-id" || d.Action != Allow {
		t.Errorf("cleared alice: %+v", d)
	}
	if d := in(&AgentInfo{ID: "carol", Tenant: "globex", Clearances: x.ClearanceSet([]string{"PCI.*"})}); d.RuleID != "by-tenant" {
		t.Errorf("tenant: %+v", d)
	}
	if d := in(&AgentInfo{ID: "dan", Groups: []string{"ops", "finance"}, Clearances: x.ClearanceSet([]string{"*"})}); d.RuleID != "by-group" {
		t.Errorf("group: %+v", d)
	}
	if d := in(nil); d.RuleID != "lacks" { // no agent identity: lacks every clearance
		t.Errorf("nil agent: %+v", d)
	}
}

func TestDestinationPredicates(t *testing.T) {
	s := compile(t, `
version: 1
rules:
  - {id: third-party, match: {class: "PII.*", destination: {tier: [external, third_party], kind: model}}, action: redact}
  - {id: named, match: {class: "PCI.PAN", destination: {name: [vendor-x]}}, action: block}
`)
	d := s.Decide(Input{Class: detect.PCIPAN, Conf: 99, Direction: ToModel, Agent: agent(), Dest: Destination{Kind: "model", Name: "vendor-x", Tier: TierThirdParty}})
	if d.RuleID != "named" || d.Action != Block {
		t.Errorf("%+v", d)
	}
	if d := s.Decide(Input{Class: detect.PCIPAN, Conf: 99, Direction: ToModel, Agent: agent(), Dest: Destination{Kind: "model", Name: "other"}}); d.Action != Allow {
		t.Errorf("%+v", d)
	}
}

func TestLinterErrorsWithLines(t *testing.T) {
	for name, c := range map[string]struct {
		src  string
		want string
	}{
		"unknown class":        {"version: 1\nrules:\n  - {id: a, match: {class: NOPE.X}, action: allow}\n", "matches no class"},
		"unknown action":       {"version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN}, action: explode}\n", "unknown action"},
		"detokenize on redact": {"version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN}, action: redact, detokenize_for: [pay.*]}\n", "only a tokenize rule"},
		"duplicate id":         {"version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN}, action: allow}\n  - {id: a, match: {class: PCI.CVV}, action: allow}\n", "duplicate rule id"},
		"missing id":           {"version: 1\nrules:\n  - {match: {class: PCI.PAN}, action: allow}\n", "must be set"},
		"bad direction":        {"version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN, direction: sideways}, action: allow}\n", "unknown direction"},
		"bad tier":             {"version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN, destination: {tier: moon}}, action: allow}\n", "unknown tier"},
		"bad mode":             {"version: 1\nrules:\n  - {id: a, mode: yolo, match: {class: PCI.PAN}, action: allow}\n", "unknown mode"},
		"bad confidence":       {"version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN, min_confidence: 150}, action: allow}\n", "0-100"},
		"wrong version":        {"version: 2\n", "unsupported policy version"},
		"unknown field":        {"version: 1\nrules:\n  - {id: a, matchh: {}, action: allow}\n", "matchh"},
		"contradiction":        {"version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN}, action: allow}\n  - {id: b, match: {class: PCI.PAN}, action: block}\n", "contradicts"},
		"both clearances":      {"version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN, agent: {lacks_clearance: true, has_clearance: true}}, action: allow}\n", "cannot both be set"},
	} {
		s, ps := Parse([]byte(c.src), tax(t))
		if s != nil || len(ps.Errors()) == 0 {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(ps.Error(), c.want) {
			t.Errorf("%s: %q does not mention %q", name, ps.Error(), c.want)
		}
		if name != "wrong version" && name != "unknown field" && !strings.Contains(ps.Error(), "line ") {
			t.Errorf("%s: no line number in %q", name, ps.Error())
		}
	}
}

func TestLinterWarnings(t *testing.T) {
	s, ps := Parse([]byte(`
version: 1
rules:
  - {id: broad-block, match: {class: "PCI.*"}, action: block}
  - {id: shadowed, match: {class: PCI.PAN, direction: to_user}, action: redact}
  - {id: dup1, match: {class: FIN.IBAN}, action: redact}
  - {id: dup2, match: {class: FIN.IBAN}, action: redact}
`), tax(t))
	if s == nil {
		t.Fatalf("warnings must not stop compilation: %v", ps)
	}
	var shadowed, redundant bool
	for _, p := range ps {
		if !p.Warning {
			t.Errorf("unexpected error %v", p)
		}
		shadowed = shadowed || strings.Contains(p.Msg, "shadowed")
		redundant = redundant || strings.Contains(p.Msg, "redundant")
	}
	if !shadowed || !redundant {
		t.Fatalf("shadowed=%v redundant=%v in %v", shadowed, redundant, ps)
	}
}

func TestDefaultActionAndStyle(t *testing.T) {
	s := compile(t, "version: 1\ndefault_action: block\ndefault_style: mask\nrules: []\n")
	if d := s.Decide(Input{Class: detect.PCIPAN, Conf: 99, Direction: FromModel}); d.Action != Block || d.Style != StyleMask {
		t.Fatalf("%+v", d)
	}
}

func TestAdapterDrivesTheDetector(t *testing.T) {
	s := compile(t, basePolicy)
	var recs []Decision
	dec := s.Decider(SpanContext{Agent: agent(), Dir: FromModel, Dest: Destination{Kind: "user", Tier: TierExternal}}, func(_ detect.Detection, d Decision) { recs = append(recs, d) })
	st := detect.NewStream(dec)
	out, err := st.Feed([]byte("card 4111 1111 1111 1111 and AKIAIOSFODNN7EXAMPLE"), nil)
	if err == nil {
		out, err = st.Flush(out)
	}
	if err != detect.ErrBlocked {
		t.Fatalf("a SECRET.* in from_model must block: err=%v out=%q", err, out)
	}
	if strings.Contains(string(out), "AKIA") || strings.Contains(string(out), "4111") {
		t.Fatalf("sensitive bytes emitted: %q", out)
	}
	if len(recs) != 2 || recs[0].RuleID != "pan-redact" || recs[1].RuleID != "secrets-block" {
		t.Fatalf("records: %+v", recs)
	}
	// redaction styles
	st2 := detect.NewStream(compile(t, "version: 1\nrules:\n  - {id: m, match: {class: PCI.PAN}, action: redact, style: mask_last4}\n").
		Decider(SpanContext{Agent: agent(), Dir: FromModel}, nil))
	out2, _ := st2.Feed([]byte("pay 4111-1111-1111-1111 now"), nil)
	out2, _ = st2.Flush(out2)
	if string(out2) != "pay ***************1111 now" {
		t.Fatalf("%q", out2)
	}
}

// The redaction label must not be detectable (idempotence): scanning the
// redacted output finds nothing new.
func TestRedactionIsIdempotent(t *testing.T) {
	s := compile(t, "version: 1\nrules:\n  - {id: r, match: {class: \"*\"}, action: redact}\n")
	for _, in := range []string{"4111 1111 1111 1111", "AKIAIOSFODNN7EXAMPLE", "GB82 WEST 1234 5698 7654 32", "ssn 123-45-6789", "-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----"} {
		st := detect.NewStream(s.Decider(SpanContext{Agent: agent(), Dir: FromModel}, nil))
		out, _ := st.Feed([]byte(in), nil)
		out, _ = st.Flush(out)
		var d detect.Detector
		if dets := d.Detect(out); len(dets) != 0 {
			t.Errorf("redacting %q produced %q which still detects %v", in, out, dets)
		}
	}
}

func TestHolderReloadKeepsLastGood(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "p.yaml")
	good := "version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN}, action: redact}\n"
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	var h Holder
	if _, err := h.Reload(path, tax(t), nil); err != nil {
		t.Fatal(err)
	}
	v1 := h.Load()
	if v1.Version != 1 || v1.Rules() != 1 {
		t.Fatalf("%+v", v1)
	}
	_ = os.WriteFile(path, []byte("version: 1\nrules:\n  - {id: a, match: {class: NOPE}, action: redact}\n"), 0o600)
	if _, err := h.Reload(path, tax(t), nil); err == nil {
		t.Fatal("a broken policy was accepted")
	}
	if h.Load() != v1 {
		t.Fatal("a failed reload replaced the last good snapshot")
	}
	_ = os.WriteFile(path, []byte(good+"  - {id: b, match: {class: PCI.CVV}, action: redact}\n"), 0o600)
	if _, err := h.Reload(path, tax(t), nil); err != nil || h.Load().Version != 2 || h.Load().Rules() != 2 {
		t.Fatalf("%v %+v", err, h.Load())
	}
}

func TestSignatureVerification(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	path := filepath.Join(dir, "p.yaml")
	src := []byte("version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN}, action: redact}\n")
	_ = os.WriteFile(path, src, 0o600)
	var h Holder
	if _, err := h.Reload(path, tax(t), pub); err == nil {
		t.Fatal("a missing signature was accepted when a key is configured")
	}
	_ = os.WriteFile(path+".sig", ed25519.Sign(priv, src), 0o600)
	if _, err := h.Reload(path, tax(t), pub); err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), src...)
	tampered[len(tampered)-8] ^= 1
	_ = os.WriteFile(path, tampered, 0o600)
	if _, err := h.Reload(path, tax(t), pub); err == nil {
		t.Fatal("a tampered policy passed signature verification")
	}
	if h.Load().Version != 1 {
		t.Fatal("last-good must remain after a signature failure")
	}
}

// A request holds one snapshot for its whole life: readers never see a torn
// state and a publish never affects an already-loaded snapshot.
func TestReloadUnderLoad(t *testing.T) {
	var h Holder
	a := compile(t, "version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN}, action: redact}\n")
	b := compile(t, "version: 1\nrules:\n  - {id: b, match: {class: PCI.PAN}, action: block}\n")
	h.Publish(a)
	var bad atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				s := h.Load()
				d1 := s.Decide(Input{Class: detect.PCIPAN, Conf: 99, Direction: FromModel})
				d2 := s.Decide(Input{Class: detect.PCIPAN, Conf: 99, Direction: FromModel})
				if !reflect.DeepEqual(d1, d2) || (d1.RuleID != "a" && d1.RuleID != "b") || d1.PolicyVer != s.Version {
					bad.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 2000; i++ {
		x := a
		if i%2 == 0 {
			x = b
		}
		cp := *x // publish a distinct copy so versions differ
		h.Publish(&cp)
	}
	close(stop)
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d inconsistent decisions during reloads", bad.Load())
	}
}

func BenchmarkPolicyLookup(b *testing.B) {
	s := compile(b, basePolicy)
	in := Input{Class: detect.PCIPAN, Conf: 98, Direction: FromModel, Agent: agent(), Dest: Destination{Kind: "user", Tier: TierExternal}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = s.Decide(in)
	}
}

func TestEveryDetectorClassIsInTheTaxonomy(t *testing.T) {
	x := tax(t)
	for _, c := range detect.AllClasses() {
		if x.IndexOf(c) < 0 {
			t.Errorf("detector class %s is missing from eval/classes.yaml", c)
		}
	}
}

func TestBuiltInDefaultPolicy(t *testing.T) {
	s, ps := DefaultSnapshot(tax(t))
	if s == nil || len(ps.Errors()) > 0 {
		t.Fatalf("%v", ps)
	}
	for _, c := range []detect.Class{detect.PCIPAN, detect.FINIBAN, detect.GOVUSSSN, detect.SecretAWSAccessKey, detect.SecretPrivateKey, detect.SecretJWT} {
		for _, dir := range []Direction{ToModel, FromModel, FromTool} {
			if d := s.Decide(Input{Class: c, Conf: 95, Direction: dir, Agent: agent()}); d.Action != Redact {
				t.Errorf("%s %s at confidence 95: %+v", c, dir, d)
			}
		}
		if d := s.Decide(Input{Class: c, Conf: 60, Direction: FromModel, Agent: agent()}); d.Action != Allow || d.WouldHave != Redact || d.WouldMode != Monitor {
			t.Errorf("%s at confidence 60 must be monitor-only: %+v", c, d)
		}
	}
}

// FuzzPolicyParse: arbitrary bytes never panic the loader; a policy that loads decides every
// input without panicking and never returns an action outside allow/redact/block.
func FuzzPolicyParse(f *testing.F) {
	f.Add([]byte("version: 1\nrules:\n  - {id: r, match: {class: \"PCI.*\"}, action: redact}\n"))
	f.Add([]byte(""))
	f.Add([]byte("version: 1\nmode: monitor\nrules: [{id: a, match: {class: \"*\", direction: [from_model]}, action: block}]\n"))
	tx, err := DefaultTaxonomy()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, _ := Parse(raw, tx)
		if s == nil {
			return
		}
		for _, cl := range detect.AllClasses() {
			for d := Direction(0); d < numDirections+1; d++ {
				for tier := Tier(0); tier < numTiers+1; tier++ {
					dec := s.Decide(Input{Class: cl, Conf: 90, Direction: d, Dest: Destination{Tier: tier}, Agent: &AgentInfo{ID: "a", Tenant: "t"}})
					if dec.Action != Allow && dec.Action != Redact && dec.Action != Block {
						t.Fatalf("action %v", dec.Action)
					}
				}
			}
		}
	})
}

func TestTokenizeAndApprovalActions(t *testing.T) {
	src := "version: 1\nrules:\n" +
		"  - {id: tok, match: {class: PCI.PAN}, action: tokenize, detokenize_for: [pay.*, refund]}\n" +
		"  - {id: appr, match: {class: GOV.US_SSN, direction: [to_tool]}, action: require_approval}\n" +
		"  - {id: red, match: {class: SECRET.*}, action: redact}\n"
	snap, ps := Parse([]byte(src), tax(t))
	if snap == nil {
		t.Fatal(ps.Error())
	}
	d := snap.Decide(Input{Class: detect.PCIPAN, Conf: 99, Direction: FromModel})
	if d.Action != Tokenize || !reflect.DeepEqual(d.DetokenizeFor, []string{"pay.*", "refund"}) {
		t.Fatalf("tokenize decision: %+v", d)
	}
	d = snap.Decide(Input{Class: detect.GOVUSSSN, Conf: 99, Direction: ToTool})
	if d.Action != RequireApproval {
		t.Fatalf("require_approval decision: %+v", d)
	}
	if d = snap.Decide(Input{Class: detect.GOVUSSSN, Conf: 99, Direction: ToTool, Approved: true}); d.Action != Allow {
		t.Fatalf("a grant must lift require_approval for the call: %+v", d)
	}
	// through the adapter: approval is a block that a grant can lift; tokenize without a vault redacts
	dec := snap.Decider(SpanContext{Dir: ToTool}, nil).Decide(detect.Detection{Class: detect.GOVUSSSN, Conf: 99})
	if dec.Action != detect.Block || !dec.Approval {
		t.Fatalf("adapter approval: %+v", dec)
	}
	dec = snap.Decider(SpanContext{Dir: FromModel}, nil).Decide(detect.Detection{Class: detect.PCIPAN, Conf: 99})
	if dec.Action != detect.Redact || dec.Tokenize != nil {
		t.Fatalf("tokenize without a tokenizer must redact: %+v", dec)
	}
	// precedence: block beats require_approval beats tokenize beats redact
	order := []Action{Allow, Redact, Tokenize, RequireApproval, Block}
	for i := 1; i < len(order); i++ {
		if order[i] <= order[i-1] {
			t.Fatalf("precedence broken at %v", order[i])
		}
	}
}

func TestGoldenTestsRunAtLoadAndRejectAPolicyThatBreaksThem(t *testing.T) {
	base := "version: 1\nrules:\n  - {id: pan, match: {class: PCI.PAN}, action: redact}\n"
	good := base + "tests:\n  - {name: pan is redacted, class: PCI.PAN, direction: from_model, expect: redact, rule: pan}\n  - {name: ssn untouched, class: GOV.US_SSN, expect: allow}\n"
	if s, ps := Parse([]byte(good), tax(t)); s == nil {
		t.Fatalf("a policy that satisfies its goldens was rejected: %s", ps.Error())
	}
	bad := base + "tests:\n  - {name: pan must be blocked, class: PCI.PAN, expect: block}\n"
	s, ps := Parse([]byte(bad), tax(t))
	if s != nil || !strings.Contains(ps.Error(), "golden decision failed") {
		t.Fatalf("a policy that breaks a golden was accepted: %v / %s", s != nil, ps.Error())
	}
	for _, broken := range []string{
		base + "tests:\n  - {class: NOPE.X, expect: allow}\n",
		base + "tests:\n  - {class: PCI.PAN, expect: explode}\n",
		base + "tests:\n  - {class: PCI.PAN, direction: sideways, expect: allow}\n",
	} {
		if s, _ := Parse([]byte(broken), tax(t)); s != nil {
			t.Errorf("accepted a malformed golden test: %s", broken)
		}
	}
}

type fakeSession struct {
	flag  bool
	tags  map[string]bool
	dests int
}

func (f fakeSession) InjectionFlag() bool       { return f.flag }
func (f fakeSession) HasTagClass(c string) bool { return f.tags[c] }
func (f fakeSession) DistinctDestinations() int { return f.dests }

// The trifecta: an external tool receiving a card number in a session that has read an injection and
// handled card data is stopped for approval; the same span in a clean session is not.
func TestSessionPredicatesTheTrifectaRule(t *testing.T) {
	src := "version: 1\nrules:\n" +
		"  - {id: trifecta, match: {class: PCI.PAN, direction: [to_tool], destination: {tier: [external]}, session: {injection_flag: true, has_tag_class: [PCI.*]}}, action: require_approval}\n" +
		"  - {id: spread, match: {class: PCI.PAN, direction: [to_tool], session: {min_distinct_destinations: 3}}, action: block}\n" +
		"  - {id: default-pan, match: {class: PCI.PAN, direction: [to_tool]}, action: redact}\n"
	snap, ps := Parse([]byte(src), tax(t))
	if snap == nil {
		t.Fatal(ps.Error())
	}
	in := Input{Class: detect.PCIPAN, Conf: 99, Direction: ToTool, Dest: Destination{Kind: "tool", Name: "send_email", Tier: TierExternal}}
	for _, c := range []struct {
		name string
		s    SessionView
		want Action
		rule string
	}{
		{"unknown session", nil, Redact, "default-pan"},
		{"clean session", fakeSession{tags: map[string]bool{"PCI.PAN": true}}, Redact, "default-pan"},
		{"injected but no sensitive data seen", fakeSession{flag: true}, Redact, "default-pan"},
		{"sensitive data but no injection", fakeSession{tags: map[string]bool{"PCI.PAN": true}}, Redact, "default-pan"},
		{"injected and handled card data", fakeSession{flag: true, tags: map[string]bool{"PCI.PAN": true}}, RequireApproval, "trifecta"},
		{"many destinations", fakeSession{dests: 3}, Block, "spread"},
	} {
		in.Session = c.s
		d := snap.Decide(in)
		if d.Action != c.want || d.RuleID != c.rule {
			t.Errorf("%s: got %s by %q, want %s by %q", c.name, d.Action, d.RuleID, c.want, c.rule)
		}
	}
	// the trifecta rule only fires toward an external destination
	in.Session, in.Dest.Tier = fakeSession{flag: true, tags: map[string]bool{"PCI.PAN": true}}, TierInternal
	if d := snap.Decide(in); d.Action != Redact {
		t.Errorf("internal destination: %s by %q", d.Action, d.RuleID)
	}
	if _, ps := Parse([]byte("version: 1\nrules:\n  - {id: a, match: {class: PCI.PAN, session: {has_tag_class: [NOPE.*]}}, action: allow}\n"), tax(t)); !strings.Contains(ps.Error(), "matches no class") {
		t.Errorf("bad session class accepted: %s", ps.Error())
	}
}
