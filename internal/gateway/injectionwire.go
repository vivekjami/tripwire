package gateway

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/vivekjami/tripwire/internal/auth"
	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/injection"
	"github.com/vivekjami/tripwire/internal/lineage"
)

// injWire connects the injection analyzer to the gateway: it analyses what enters the model and what
// leaves it, records findings, and keeps the session state that policy predicates read.
type injWire struct {
	an       *injection.Analyzer
	sessions injection.SessionState
	flagAt   float64
	reportAt float64

	findings *prometheus.CounterVec // layer
	flags    prometheus.Counter
	log      func(msg string, kv ...any)
	emit     func(*lineage.Event) bool // lineage finding events (nil: findings stay in memory and metrics)
	ids      *lineage.IDGen

	mu   sync.Mutex
	last []injection.Finding // a small ring for tests and the admin view
}

func newInjWire(c config.Injection, reg prometheus.Registerer, log func(string, ...any), st3 *stage3, sessions injection.SessionState, emit func(*lineage.Event) bool, ids *lineage.IDGen) (*injWire, error) {
	fc := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_injection_findings_total", Help: "Injection findings recorded, by the layer that produced the evidence."}, []string{"layer"})
	for _, l := range []string{"L0", "L1", "L3", "pin_diff"} {
		fc.WithLabelValues(l)
	}
	fl := prometheus.NewCounter(prometheus.CounterOpts{Name: "tw_injection_flags_total", Help: "Sessions flagged as having seen an injection."})
	reg.MustRegister(fc, fl)
	if !c.Enabled {
		return nil, nil
	}
	opt := injection.Options{AllowedHosts: c.AllowedHosts}
	if st3 != nil {
		opt.L2 = st3.classifyInjection // L2: the classifier sidecar, under the same budget, governor and breaker as stage 3
	}
	if c.SignaturesFile != "" {
		f, err := os.Open(c.SignaturesFile) //nolint:gosec // operator-supplied path
		if err != nil {
			return nil, fmt.Errorf("inspect.injection.signatures_file: %w", err)
		}
		rules, err := injection.ParseSignatures(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("inspect.injection.signatures_file %s: %w", c.SignaturesFile, err)
		}
		if opt.Matcher, err = injection.NewMatcher(rules); err != nil {
			return nil, err
		}
	}
	if c.FingerprintKeyFile != "" {
		b, err := os.ReadFile(c.FingerprintKeyFile) //nolint:gosec // operator-supplied path
		if err != nil {
			return nil, fmt.Errorf("inspect.injection.fingerprint_key_file: %w", err)
		}
		opt.FPKey = b
	}
	an, err := injection.NewAnalyzer(opt)
	if err != nil {
		return nil, err
	}
	w := &injWire{an: an, sessions: sessions, flagAt: c.FlagThreshold, reportAt: c.ReportThreshold, findings: fc, flags: fl, log: log, emit: emit, ids: ids}
	if w.flagAt <= 0 {
		w.flagAt = 0.7
	}
	if w.reportAt <= 0 {
		w.reportAt = 0.5
	}
	return w, nil
}

// analyze scores text from a source and, above the thresholds, records a finding and flags the session.
func (w *injWire) analyze(text string, src injection.Source, tenant, session string) injection.Result {
	if w == nil || text == "" {
		return injection.Result{}
	}
	res := w.an.Analyze(text, src)
	if res.Score < w.reportAt {
		return res
	}
	f := w.an.NewFinding(res, src, text)
	seen := map[string]bool{}
	for _, l := range res.Layers {
		if !seen[l.Name] && l.Score > 0 {
			seen[l.Name] = true
			w.findings.WithLabelValues(l.Name).Inc()
		}
	}
	w.mu.Lock()
	if len(w.last) >= 64 {
		w.last = w.last[1:]
	}
	w.last = append(w.last, f)
	w.mu.Unlock()
	w.log("injection finding", "stage", strings.Join(f.Detectors, ","), "count", int(res.Score*100), "target", string(src.Kind)+":"+src.Server+"/"+src.Tool)
	w.emitFinding(f, "injection", tenant, session)
	if res.Score >= w.flagAt {
		w.sessions.SetInjectionFlag(tenant, session, f)
		w.flags.Inc()
	}
	return res
}

// emitFinding writes the finding to the lineage store: provenance without any of the text.
func (w *injWire) emitFinding(f injection.Finding, class, tenant, session string) {
	if w.emit == nil {
		return
	}
	src := map[injection.SourceKind]uint8{injection.SrcToolResult: 1, injection.SrcResource: 2, injection.SrcToolDesc: 3, injection.SrcUser: 4, injection.SrcModelOutput: 5}[f.Source.Kind]
	var fp uint64
	if b, err := hex.DecodeString(f.ContentFP); err == nil && len(b) >= 8 {
		fp = binary.BigEndian.Uint64(b)
	}
	var call uint64
	if b, err := hex.DecodeString(f.CallIDHash); err == nil && len(b) >= 8 {
		call = binary.BigEndian.Uint64(b)
	}
	e := lineage.NewEvent(lineage.KindFinding)
	e.Finding = lineage.FindingEvent{TenantID: tenant, SessionID: lineage.SessionID16(session), TS: time.Now(), EventID: w.ids.Next(), FindingClass: class,
		Detectors: f.Detectors, Score: uint8(min(f.Score*100, 100)), SourceKind: src, SourceServer: f.Source.Server, SourceTool: f.Source.Tool,
		SourceCallHash: call, ContentFP: fp}
	w.emit(e)
}

// pinFinding records a tool-definition change as evidence of tampering (a rug pull).
func (w *injWire) pinFinding(server, tool string, changed []string, tenant, session string) {
	if w == nil {
		return
	}
	src := injection.Source{Kind: injection.SrcToolDesc, Server: server, Tool: tool}
	res := injection.Result{Score: 0.8, Layers: []injection.Layer{{Name: "pin_diff", Detail: strings.Join(changed, ","), Score: 0.8}}}
	f := w.an.NewFinding(res, src, server+"/"+tool+":"+strings.Join(changed, ","))
	w.findings.WithLabelValues("pin_diff").Inc()
	w.mu.Lock()
	w.last = append(w.last, f)
	w.mu.Unlock()
	w.emitFinding(f, "pin_diff", tenant, session)
	w.sessions.SetInjectionFlag(tenant, session, f)
	w.flags.Inc()
}

// Findings returns the most recent findings.
func (w *injWire) Findings() []injection.Finding {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]injection.Finding(nil), w.last...)
}

// jsonText joins the string values of a JSON document (and nothing else), up to max bytes.
func jsonText(raw []byte, max int) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	var b strings.Builder
	var walk func(x any)
	walk = func(x any) {
		if b.Len() >= max {
			return
		}
		switch t := x.(type) {
		case string:
			b.WriteString(t)
			b.WriteByte('\n')
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	s := b.String()
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// sessionView is the policy's view of a session: empty when injection defence is off.
func (in *inspection) sessionView(tenant, session string) injection.SessionView {
	if in.inj == nil {
		return nil
	}
	return in.inj.sessions.View(tenant, session)
}

var _ = http.StatusOK
var _ = auth.Agent{}
