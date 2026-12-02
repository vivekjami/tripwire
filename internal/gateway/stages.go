package gateway

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/dict"
)

// stageRegistry holds the published StageSet of every tenant. Publishing swaps an immutable map, so
// a request or stream that already took its set keeps it (dictionary updates never touch a running
// stream); a new version number invalidates the detection cache.
type stageRegistry struct {
	mu  sync.Mutex
	cur atomic.Pointer[map[string]*detect.StageSet]
	ver atomic.Uint32
}

// get returns the tenant's set, the all-tenants set, or nil.
func (r *stageRegistry) get(tenant string) *detect.StageSet {
	if r == nil {
		return nil
	}
	m := r.cur.Load()
	if m == nil {
		return nil
	}
	if s, ok := (*m)[tenant]; ok {
		return s
	}
	return (*m)[""]
}

// publish replaces one tenant's set ("" is the default for tenants without their own).
func (r *stageRegistry) publish(tenant string, set *detect.StageSet) {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := map[string]*detect.StageSet{}
	if m := r.cur.Load(); m != nil {
		for k, v := range *m {
			next[k] = v
		}
	}
	if set == nil {
		delete(next, tenant)
	} else {
		set.Version = r.ver.Add(1)
		next[tenant] = set
	}
	r.cur.Store(&next)
}

// buildStages compiles the configured stages. It returns nil when nothing is configured.
func buildStages(c config.Stages) (*stageRegistry, error) {
	if len(c.Dictionaries) == 0 && !c.Labels && !c.T3.Enabled && !c.T3.Decode && c.FormatsFile == "" && !c.PII.Names && !c.PII.Addresses {
		return nil, nil
	}
	var labels *dict.Automaton
	if c.Labels {
		src := detect.DefaultLabels()
		if c.LabelsFile != "" {
			b, err := os.ReadFile(c.LabelsFile) //nolint:gosec // operator-supplied path
			if err != nil {
				return nil, fmt.Errorf("inspect.stages.labels_file: %w", err)
			}
			src = string(b)
		}
		var err error
		if labels, err = detect.BuildPhraseTable(strings.NewReader(src)); err != nil {
			return nil, fmt.Errorf("inspect.stages labels: %w", err)
		}
	}
	var formats []detect.Format
	if c.FormatsFile != "" {
		f, err := os.Open(c.FormatsFile) //nolint:gosec // operator-supplied path
		if err != nil {
			return nil, fmt.Errorf("inspect.stages.formats_file: %w", err)
		}
		formats, err = detect.ParseFormats(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("inspect.stages.formats_file %s: %w", c.FormatsFile, err)
		}
	}
	var pii *detect.PIIScan
	if c.PII.Names || c.PII.Addresses {
		pii = &detect.PIIScan{Names: c.PII.Names, Addresses: c.PII.Addresses}
		if c.PII.GazetteerFile != "" {
			f, err := os.Open(c.PII.GazetteerFile) //nolint:gosec // operator-supplied path
			if err != nil {
				return nil, fmt.Errorf("inspect.stages.pii.gazetteer_file: %w", err)
			}
			ts, err := detect.ReadTerms(f, 0)
			f.Close()
			if err != nil {
				return nil, fmt.Errorf("inspect.stages.pii.gazetteer_file %s: %w", c.PII.GazetteerFile, err)
			}
			pii.Gazetteer = map[string]bool{}
			for _, t := range ts {
				pii.Gazetteer[strings.ToLower(t.Text)] = true
			}
		}
	}
	var t3 *detect.T3Options
	if c.T3.Enabled {
		o := detect.T3Options{StrictTailHold: c.T3.StrictTailHold}
		for _, d := range c.T3.Disable {
			switch d {
			case "email":
				o.NoEmail = true
			case "phone":
				o.NoPhone = true
			case "url_cred":
				o.NoURLCred = true
			case "generic_secret":
				o.NoGeneric = true
			case "in_pan":
				o.NoINPAN = true
			default:
				return nil, fmt.Errorf("inspect.stages.t3.disable: unknown detector %q", d)
			}
		}
		t3 = &o
	}
	// term lists per tenant ("" = all tenants)
	byTenant := map[string][]dict.Term{}
	opts := map[string]dict.Options{}
	for i, d := range c.Dictionaries {
		terms := make([]dict.Term, 0, len(d.Terms))
		for _, t := range d.Terms {
			terms = append(terms, dict.Term{Text: t})
		}
		if d.File != "" {
			f, err := os.Open(d.File) //nolint:gosec // operator-supplied path
			if err != nil {
				return nil, fmt.Errorf("inspect.stages.dictionaries[%d]: %w", i, err)
			}
			ts, err := detect.ReadTerms(f, 0)
			f.Close()
			if err != nil {
				return nil, fmt.Errorf("inspect.stages.dictionaries[%d] %s: %w", i, d.File, err)
			}
			terms = append(terms, ts...)
		}
		o := dict.Options{Fold: d.Fold == nil || *d.Fold, WordBound: d.WordBound == nil || *d.WordBound}
		if prev, ok := opts[d.Tenant]; ok && prev != o {
			return nil, fmt.Errorf("inspect.stages.dictionaries[%d]: tenant %q mixes fold/word_bound settings; use one setting per tenant", i, d.Tenant)
		}
		opts[d.Tenant] = o
		byTenant[d.Tenant] = append(byTenant[d.Tenant], terms...)
	}
	r := &stageRegistry{}
	build := func(terms []dict.Term, o dict.Options) (*dict.Automaton, error) {
		for i := range terms {
			terms[i].ID = uint32(i)
		}
		if len(terms) == 0 {
			return nil, nil
		}
		return dict.Build(terms, o)
	}
	def, err := build(append([]dict.Term(nil), byTenant[""]...), opts[""])
	if err != nil {
		return nil, fmt.Errorf("inspect.stages dictionary: %w", err)
	}
	r.publish("", &detect.StageSet{Dict: def, Labels: labels, T3: t3, Decode: c.T3.Decode, Formats: formats, PII: pii})
	for tenant, terms := range byTenant {
		if tenant == "" {
			continue
		}
		// a tenant's own list is added to the all-tenants list
		all := append(append([]dict.Term(nil), byTenant[""]...), terms...)
		o := opts[tenant]
		a, err := build(all, o)
		if err != nil {
			return nil, fmt.Errorf("inspect.stages dictionary for tenant %q: %w", tenant, err)
		}
		r.publish(tenant, &detect.StageSet{Dict: a, Labels: labels, T3: t3, Decode: c.T3.Decode, Formats: formats, PII: pii})
	}
	return r, nil
}

// PublishDictionary atomically replaces the tenant's dictionary (nil removes it); "" is the default
// for tenants without their own. Streams and requests already running keep the automaton they
// started with; the next ones see the new one. Labels and T3 settings are kept.
func (s *Server) PublishDictionary(tenant string, a *dict.Automaton) {
	if s.insp == nil || s.insp.stages == nil {
		return
	}
	r := s.insp.stages
	next := &detect.StageSet{Dict: a}
	if cur := r.get(tenant); cur != nil {
		next.Labels, next.T3, next.Decode, next.Formats, next.PII = cur.Labels, cur.T3, cur.Decode, cur.Formats, cur.PII
	}
	r.publish(tenant, next)
}
