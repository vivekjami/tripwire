package gateway

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/vivekjami/tripwire/internal/auth"
	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/inspect"
	"github.com/vivekjami/tripwire/internal/jsonscan"
	"github.com/vivekjami/tripwire/internal/lineage"
	"github.com/vivekjami/tripwire/internal/policy"
	"github.com/vivekjami/tripwire/internal/session"
	"github.com/vivekjami/tripwire/internal/vault"
)

// inspection is the gateway's detection-and-policy machinery (Phase 2).
type inspection struct {
	on         bool
	tax        *policy.Taxonomy
	pol        policy.Holder
	pub        ed25519.PublicKey
	polPath    string
	cache      *inspect.Cache
	mode       inspect.Mode
	maxHold    time.Duration
	maxMatches int
	stages     *stageRegistry         // nil when no stage is configured
	stage3     *stage3                // nil when stage 3 is off
	vault      *vault.Vault           // nil without a vault
	appr       *approvalSvc           // nil when approvals are off
	inj        *injWire               // nil when injection defence is off
	sess       *session.Manager       // session state shared by injection, tokens and lineage
	link       *lineage.Linker        // nil unless lineage tagging is enabled
	detok      *prometheus.CounterVec // result
	leaks      *prometheus.CounterVec // class

	docs  sync.Pool // *inspect.Doc
	scans sync.Pool // *jsonscan.Scanner for whole documents (ScanAll)
	infos sync.Map  // *auth.Agent -> *policy.AgentInfo

	detections *prometheus.CounterVec // class, action
	wouldHave  *prometheus.CounterVec // class
	blocks     *prometheus.CounterVec // stage, reason
	cacheOps   *prometheus.CounterVec // result
	polReload  *prometheus.CounterVec // result
}

func (s *Server) newInspection() (*inspection, error) {
	c := s.cfg
	in := &inspection{on: c.Inspect.On(), maxHold: c.Inspect.MaxHold, maxMatches: c.Inspect.MaxMatches, polPath: c.Policy.File}
	in.mode, _ = inspect.ParseMode(c.Inspect.EventMode)
	var err error
	if in.tax, err = policy.DefaultTaxonomy(); err != nil {
		return nil, err
	}
	in.cache = inspect.NewCache(c.Inspect.CacheBytes)
	if in.stages, err = buildStages(c.Inspect.Stages); err != nil {
		return nil, err
	}
	if in.stages == nil {
		in.stages = &stageRegistry{}
	}
	in.docs.New = func() any { return new(inspect.Doc) }
	in.scans.New = func() any { var sc jsonscan.Scanner; sc.Init(jsonscan.DefaultLimits()); return &sc }
	m := s.opt.Metrics
	in.detections = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_detections_total", Help: "Detections by class and the action applied."}, []string{"class", "action"})
	in.wouldHave = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_policy_would_have_total", Help: "Spans a monitor or shadow rule would have handled differently, by class."}, []string{"class"})
	in.blocks = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_inspection_blocks_total", Help: "Requests or streams stopped by inspection."}, []string{"stage", "reason"})
	in.cacheOps = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_inspect_cache_total", Help: "Message-detection cache lookups."}, []string{"result"})
	in.polReload = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_policy_reload_total", Help: "Policy load attempts."}, []string{"result"})
	in.leaks = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_stream_leaks_total", Help: "Best-effort (T3) values that had already been emitted in part when they were recognised, by class."}, []string{"class"})
	m.MustRegister(in.detections, in.wouldHave, in.blocks, in.cacheOps, in.polReload, in.leaks)
	if in.stage3, err = newStage3(c.Inspect.Stage3, m); err != nil {
		return nil, err
	}
	dp := prometheus.NewCounter(prometheus.CounterOpts{Name: "tw_detector_panics_total", Help: "Detector panics recovered per stream or request (each failed closed)."})
	m.MustRegister(dp)
	inspect.OnDetectorPanic = func() { dp.Inc() }
	in.sess = session.New(session.Limits{})
	if in.link, err = s.newLinker(in.sess); err != nil {
		return nil, err
	}
	if in.inj, err = newInjWire(c.Inspect.Injection, m, func(msg string, kv ...any) { s.log.Info(msg, kv...) }, in.stage3, in.sess, s.lin.Emit, s.ids); err != nil {
		return nil, err
	}
	in.appr = newApprovals(c.Inspect.Approvals, m, func(msg string, kv ...any) { s.log.Info(msg, kv...) })
	if in.vault, err = newVault(c.Inspect.Vault, m); err != nil {
		return nil, err
	}
	in.detok = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_detokenize_total", Help: "Tokens found in tool-call arguments by result: revealed or denied (the tool may not receive that class)."}, []string{"result"})
	in.detok.WithLabelValues("revealed")
	in.detok.WithLabelValues("denied")
	m.MustRegister(in.detok)
	for _, cl := range detect.AllClasses() {
		for _, a := range []string{"allow", "redact", "block"} {
			in.detections.WithLabelValues(cl.String(), a)
		}
		in.wouldHave.WithLabelValues(cl.String())
		in.leaks.WithLabelValues(cl.String())
	}
	for _, st := range []string{"request", "response", "stream"} {
		for _, r := range []string{"policy", "tool_not_allowed", "too_many_matches", "bad_event", "hosted_mcp"} {
			in.blocks.WithLabelValues(st, r)
		}
	}
	for _, r := range []string{"hit", "miss"} {
		in.cacheOps.WithLabelValues(r)
	}
	for _, r := range []string{"ok", "error"} {
		in.polReload.WithLabelValues(r)
	}
	if c.Policy.PublicKeyFile != "" {
		if in.pub, err = readPublicKey(c.Policy.PublicKeyFile); err != nil {
			return nil, err
		}
	}
	if err := in.loadPolicy(); err != nil {
		return nil, err
	}
	return in, nil
}

// readPublicKey reads an ed25519 public key as 32 raw bytes or 64 hex characters.
func readPublicKey(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("policy public key: %w", err)
	}
	if len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if d, err := hex.DecodeString(strings.TrimSpace(string(b))); err == nil && len(d) == ed25519.PublicKeySize {
		return ed25519.PublicKey(d), nil
	}
	return nil, errors.New("policy public key must be 32 raw bytes or 64 hex characters")
}

// loadPolicy (re)loads the policy file, or the built-in default when none is
// configured. A failed reload keeps the last good snapshot.
func (in *inspection) loadPolicy() error {
	if in.polPath == "" {
		snap, ps := policy.DefaultSnapshot(in.tax)
		if snap == nil {
			return fmt.Errorf("built-in policy: %v", ps)
		}
		if in.pol.Load() == nil {
			in.pol.Publish(snap)
		}
		in.polReload.WithLabelValues("ok").Inc()
		return nil
	}
	ps, err := in.pol.Reload(in.polPath, in.tax, in.pub)
	if err != nil {
		in.polReload.WithLabelValues("error").Inc()
		return fmt.Errorf("policy %s: %w", in.polPath, err)
	}
	in.polReload.WithLabelValues("ok").Inc()
	_ = ps // warnings are returned to callers that print them
	return nil
}

func (in *inspection) agentInfo(a *auth.Agent) *policy.AgentInfo {
	if v, ok := in.infos.Load(a); ok {
		return v.(*policy.AgentInfo)
	}
	ai := &policy.AgentInfo{ID: a.ID, Tenant: a.Tenant, Groups: a.Groups, Clearances: in.tax.ClearanceSet(a.Clearances)}
	in.infos.Store(a, ai)
	return ai
}

func tierOf(name string) policy.Tier {
	switch name {
	case "internal":
		return policy.TierInternal
	case "third_party":
		return policy.TierThirdParty
	case "external":
		return policy.TierExternal
	}
	return policy.TierUnknown
}

// decisionLog collects what the policy decided during one request.
type decisionLog struct {
	blockRule string
	session   string // token and lineage scope (see sessionID)
	tool      string // the tool the call or result is about
	callID    string // the JSON-RPC id or tool-call id
	approved  bool   // a valid one-time grant covers this call
}

// decider builds the detector's decision callback for one stream or document.
func (in *inspection) decider(snap *policy.Snapshot, a *auth.Agent, dir policy.Direction, dest policy.Destination, rec *decisionLog) detect.Decider {
	sctx := policy.SpanContext{Agent: in.agentInfo(a), Dir: dir, Dest: dest}
	if rec != nil {
		sctx.Approved = rec.approved
		sess := rec.session
		if sess == "" {
			sess = "agent:" + a.ID
		}
		sctx.Tokenizer = in.tokenizer(a.Tenant, sess)
		if v := in.sessionView(a.Tenant, sess); v != nil {
			sctx.Session = v
		}
	}
	if in.link != nil && rec != nil {
		sctx.Observe = in.linkObserver(a, snap.Version, dir, dest, rec)
	}
	return snap.Decider(sctx, func(d detect.Detection, dec policy.Decision) {
		in.detections.WithLabelValues(d.Class.String(), dec.Action.String()).Inc()
		if in.inj != nil && dir == policy.FromTool && rec != nil {
			// sensitive data entered the session through a tool: remember its class for session predicates
			sess := rec.session
			if sess == "" {
				sess = "agent:" + a.ID
			}
			in.inj.sessions.AddTagClass(a.Tenant, sess, d.Class.String())
		}
		if dec.Differs() {
			in.wouldHave.WithLabelValues(d.Class.String()).Inc()
		}
		if dec.Action == policy.Block && rec != nil && rec.blockRule == "" {
			rec.blockRule = dec.RuleID
		}
	})
}

// docResult is the outcome of inspecting a request or response body.
type docResult struct {
	body    []byte
	res     inspect.DocResult
	changed bool
}

// inspectDoc scans every string of body and returns the (possibly rewritten) body.
func (in *inspection) inspectDoc(body []byte, snap *policy.Snapshot, a *auth.Agent, dir policy.Direction, dest policy.Destination, rec *decisionLog) (docResult, error) {
	return in.inspectData(body, snap, a, dir, dest, rec, appData{})
}

// appData describes the application-data parts of a document (MCP).
type appData struct {
	leaves      []inspect.Leaf
	zeroNumbers bool // a redacted number becomes 0 (see inspect.DocParams.ZeroNumbers)
}

func (in *inspection) inspectData(body []byte, snap *policy.Snapshot, a *auth.Agent, dir policy.Direction, dest policy.Destination, rec *decisionLog, ad appData) (docResult, error) {
	sc := in.scans.Get().(*jsonscan.Scanner)
	defer in.scans.Put(sc)
	if _, err := sc.ScanAll(body); err != nil {
		return docResult{}, err
	}
	d := in.docs.Get().(*inspect.Doc)
	defer in.docs.Put(d)
	res := d.Inspect(body, sc.Locs, inspect.DocParams{
		Tenant: a.Tenant, Ver: snap.Version, Cache: in.cache, MaxMatches: in.maxMatches,
		Decider: in.decider(snap, a, dir, dest, rec), Leaves: ad.leaves, ZeroNumbers: ad.zeroNumbers,
		Stages: in.stages.get(a.Tenant), Resolver: resolverOrNil(in.stage3),
		SessionLits: in.sessionLits(a, rec), SessionClass: sessionClass,
	})
	in.cacheOps.WithLabelValues("hit").Add(float64(res.Hits))
	in.cacheOps.WithLabelValues("miss").Add(float64(res.Scanned))
	out := docResult{body: body, res: res}
	if res.Verdict.Blocked {
		return out, nil
	}
	if len(res.Edits) > 0 {
		nb, err := jsonscan.Splice(nil, body, res.Edits)
		if err != nil {
			return docResult{}, err
		}
		out.body, out.changed = nb, true
	}
	return out, nil
}

// prime records every long string of a CLEAN response as detection-free, so the
// next turn's history rescan is a cache hit.
func (in *inspection) prime(body []byte, tenant string, ver uint32) {
	if in.cache == nil {
		return
	}
	sc := in.scans.Get().(*jsonscan.Scanner)
	defer in.scans.Put(sc)
	if _, err := sc.ScanAll(body); err != nil {
		return
	}
	for _, l := range sc.Locs {
		if l.Kind != jsonscan.LocAny || int(l.End-l.Start)-2 < inspect.MinCacheText {
			continue
		}
		raw := body[l.Start+1 : l.End-1]
		text := raw
		if strings.IndexByte(string(raw), '\\') >= 0 {
			var u jsonscan.Unescaper
			dec, err := u.Feed(nil, raw)
			if err == nil {
				dec, err = u.Flush(dec)
			}
			if err != nil {
				continue
			}
			text = dec
		}
		kind := inspect.DocText
		if l.Tool == 1 {
			kind = inspect.DocArgs
		}
		inspect.Prime(in.cache, tenant, ver, kind, text)
	}
}

// writeBlocked answers a blocked request or response. The body names the class
// and rule but never echoes any part of the matched value.
func writeBlocked(w http.ResponseWriter, r *http.Request, status int, code string, v inspect.Verdict, rule string) {
	if v.Reason == inspect.ReasonDetectorPanic { // a failure of ours, not a policy decision: fail closed with a 5xx
		status, code = http.StatusInternalServerError, "tw_inspection_failed"
	}
	type errBody struct {
		Message   string `json:"message"`
		Type      string `json:"type"`
		Code      string `json:"code"`
		Reason    string `json:"reason"`
		Class     string `json:"class,omitempty"`
		RuleID    string `json:"rule_id,omitempty"`
		Tool      string `json:"tool,omitempty"`
		RequestID string `json:"request_id"`
	}
	e := errBody{Message: "blocked by policy", Type: "policy_violation", Code: code, Reason: v.Reason.String(), RuleID: rule, Tool: v.Tool, RequestID: RequestIDFrom(r.Context())}
	if v.Class != detect.ClassNone {
		e.Class = v.Class.String()
	}
	b, _ := json.Marshal(struct {
		Error errBody `json:"error"`
	}{e})
	writeJSONBytes(w, status, append(b, '\n'), "")
}

// resolverOrNil avoids a non-nil interface holding a nil pointer.
func resolverOrNil(s *stage3) inspect.Resolver {
	if r := s.resolver(); r != nil {
		return r
	}
	return nil
}
