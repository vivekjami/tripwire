// Package cascade holds the decision logic around the three detection stages (WP3.3):
// evidence combination, per-class thresholds produced by offline calibration, and the budget
// governor that decides whether the expensive stage may run for a request.
package cascade

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
)

// Combine merges independent pieces of evidence (each a probability in [0,1]) with noisy-OR and
// caps the result at ceiling: p = min(ceiling, 1 - prod(1-e_i)). Evidence of 0 changes nothing,
// adding evidence never lowers the result (monotone), and the order does not matter.
func Combine(ceiling float64, evidence ...float64) float64 {
	q := 1.0
	for _, e := range evidence {
		e = math.Min(1, math.Max(0, e))
		q *= 1 - e
	}
	return math.Min(ceiling, 1-q)
}

// OnUncertain is what happens to a span whose confidence falls in the uncertain band when stage 3
// cannot be consulted.
type OnUncertain string

// Values.
const (
	Act    OnUncertain = "act"    // treat as a detection
	Record OnUncertain = "record" // keep the text, record a finding
	Allow  OnUncertain = "allow"  // ignore
)

// Band is where a confidence falls relative to a class's thresholds.
type Band uint8

// Bands.
const (
	Below     Band = iota // under tau_lo: not a detection
	Uncertain             // between: stage 3 decides, or on_uncertain when it cannot
	Above                 // at or over tau_hi: a detection
)

// Threshold holds one class's operating points, in the same 0-100 scale as detect.Detection.Conf.
type Threshold struct {
	Lo, Hi      float64     `json:"-"`
	TauLo       float64     `json:"tau_lo"`
	TauHi       float64     `json:"tau_hi"`
	OnUncertain OnUncertain `json:"on_uncertain"`
}

// Thresholds maps class names to thresholds. It is the file written by tools/calibrate.py.
type Thresholds struct {
	Version int                  `json:"version"`
	Classes map[string]Threshold `json:"classes"`
	Default Threshold            `json:"default"`
}

// DefaultThresholds is used when no calibration file is configured: everything at or above 85 acts,
// nothing is uncertain (stage 3 off), which is the Phase 2 behaviour.
func DefaultThresholds() *Thresholds {
	return &Thresholds{Version: 1, Default: Threshold{TauLo: 85, TauHi: 85, OnUncertain: Act}}
}

// LoadThresholds reads and validates a thresholds file.
func LoadThresholds(path string) (*Thresholds, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return nil, err
	}
	return ParseThresholds(b)
}

// ParseThresholds validates thresholds JSON.
func ParseThresholds(b []byte) (*Thresholds, error) {
	var t Thresholds
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, fmt.Errorf("thresholds: %w", err)
	}
	check := func(name string, th Threshold) error {
		if th.TauLo < 0 || th.TauHi > 100 || th.TauLo > th.TauHi {
			return fmt.Errorf("thresholds: %s: need 0 <= tau_lo <= tau_hi <= 100, got %v..%v", name, th.TauLo, th.TauHi)
		}
		switch th.OnUncertain {
		case Act, Record, Allow:
		default:
			return fmt.Errorf("thresholds: %s: on_uncertain must be act, record or allow, got %q", name, th.OnUncertain)
		}
		return nil
	}
	if err := check("default", t.Default); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(t.Classes))
	for n := range t.Classes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := check(n, t.Classes[n]); err != nil {
			return nil, err
		}
	}
	return &t, nil
}

// Has reports whether the class has its own thresholds (calibration covers it).
func (t *Thresholds) Has(class string) bool { _, ok := t.Classes[class]; return ok }

// For returns the thresholds of a class (the default when the class has none).
func (t *Thresholds) For(class string) Threshold {
	if th, ok := t.Classes[class]; ok {
		return th
	}
	return t.Default
}

// Classify places a confidence (0-100) in a band.
func (t *Thresholds) Classify(class string, conf float64) Band {
	th := t.For(class)
	switch {
	case conf >= th.TauHi:
		return Above
	case conf >= th.TauLo:
		return Uncertain
	}
	return Below
}

// Resolve gives the final verdict for a span: whether it counts as a detection. consulted says
// stage 3 ran and stage3 is its probability in [0,1] (ignored otherwise); a stage-3 probability
// of at least 0.5 confirms. Without stage 3 the class's on_uncertain applies, and degraded reports
// that this fallback was used.
func (t *Thresholds) Resolve(class string, conf float64, consulted bool, stage3 float64) (detected, degraded bool) {
	switch t.Classify(class, conf) {
	case Above:
		return true, false
	case Below:
		return false, false
	}
	if consulted {
		return stage3 >= 0.5, false
	}
	return t.For(class).OnUncertain == Act, true
}
