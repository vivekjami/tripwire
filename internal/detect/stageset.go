package detect

import "github.com/vivekjami/tripwire/internal/dict"

// StageSet describes the Phase-3 stages for one tenant. It is immutable once published; the
// gateway swaps whole sets atomically, so a running stream keeps the set it started with.
type StageSet struct {
	// Version changes whenever the set changes; it is part of the detection-cache key.
	Version uint32
	// Dict is the tenant dictionary (T2). ClassOf maps a term id to its class (nil: CUSTOM.DICT).
	Dict    *dict.Automaton
	ClassOf func(id uint32) Class
	// Labels is the classification-marking phrase table (LABEL.CONFIDENTIAL).
	Labels *dict.Automaton
	// T3 enables the best-effort detectors; nil switches them off.
	T3 *T3Options
	// Formats are vendor secret formats loaded from a data file.
	Formats []Format
	// PII finds names and addresses from context cues (and an optional gazetteer).
	PII *PIIScan
	// Decode finds values hidden in base64 or percent-encoded tokens (holds an open token).
	Decode bool
}

// Empty reports that the set adds nothing.
func (s *StageSet) Empty() bool {
	return s == nil || s.Dict == nil && s.Labels == nil && s.T3 == nil && s.PII == nil && !s.Decode && len(s.Formats) == 0
}

// scanners returns fresh scanner instances in chain order: session literals, dictionary, labels, T3.
func (s *StageSet) scanners(session *dict.Automaton, sessionClass func(uint32) Class) []StageScanner {
	var out []StageScanner
	if session != nil {
		out = append(out, &LiteralStage{Auto: session, ClassOf: sessionClass, Conf: 95})
	}
	if s != nil {
		if s.Dict != nil {
			out = append(out, &LiteralStage{Auto: s.Dict, ClassOf: s.ClassOf})
		}
		if s.Labels != nil {
			out = append(out, &LiteralStage{Auto: s.Labels, ClassOf: func(uint32) Class { return LabelConfidential }, Conf: 90})
		}
		if s.PII != nil {
			out = append(out, s.PII)
		}
		if len(s.Formats) > 0 {
			out = append(out, &FormatScan{Formats: s.Formats})
		}
		if s.Decode {
			out = append(out, &DecodeScan{})
		}
		if s.T3 != nil {
			out = append(out, &T3{Opt: *s.T3})
		}
	}
	return out
}

// Scanners returns scanners for whole-text detection (the request path).
func (s *StageSet) Scanners() []StageScanner {
	if s == nil {
		return nil
	}
	return s.scanners(nil, nil)
}

// Chain builds the chained stage streams for one text, or nil when there is nothing to run.
// session is the session's known-literal automaton (may be nil).
func (s *StageSet) Chain(dec Decider, session *dict.Automaton, sessionClass func(uint32) Class) *StageStream {
	var head, tail *StageStream
	for _, sc := range s.scanners(session, sessionClass) {
		n := NewStageStream(sc, dec)
		if head == nil {
			head, tail = n, n
		} else {
			tail = tail.Then(n)
		}
	}
	return head
}

// DetectStages runs scanners over a whole text (final) and returns their spans in the text's own
// offsets, merged with the T1 detections already found: earlier start wins, then the longer span.
// Negative starts (T3 leaks) cannot occur on a whole text.
func DetectStages(text []byte, t1 []Detection, scanners []StageScanner, dst []Detection) []Detection {
	dst = append(dst[:0], t1...)
	if len(scanners) == 0 {
		return dst
	}
	for _, sc := range scanners {
		spans, _ := sc.Scan(nil, text, true)
		dst = append(dst, spans...)
	}
	// order by start then longer first; drop spans overlapping a kept one (T1 sorts first on ties)
	for i := 1; i < len(dst); i++ {
		for j := i; j > 0 && (dst[j].Start < dst[j-1].Start ||
			dst[j].Start == dst[j-1].Start && dst[j].End > dst[j-1].End); j-- {
			dst[j], dst[j-1] = dst[j-1], dst[j]
		}
	}
	kept, last := dst[:0], -1
	for _, d := range dst {
		if d.Start < last {
			continue
		}
		kept = append(kept, d)
		last = d.End
	}
	return kept
}
