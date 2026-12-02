package evalset

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"

	"github.com/vivekjami/tripwire/internal/cascade"
	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/dict"
)

// Pipeline is the detection pipeline under test: T1 plus every stage that needs no model.
type Pipeline struct {
	set   *detect.StageSet
	names []string
}

// NewPipeline builds the pipeline the gateway runs when every stage is enabled.
func NewPipeline() (*Pipeline, error) {
	var terms []dict.Term
	for i, t := range dictTerms {
		terms = append(terms, dict.Term{Text: t, ID: uint32(i)})
	}
	d, err := dict.Build(terms, dict.Options{Fold: true, WordBound: true})
	if err != nil {
		return nil, err
	}
	labels, err := detect.BuildPhraseTable(strings.NewReader(detect.DefaultLabels()))
	if err != nil {
		return nil, err
	}
	set := &detect.StageSet{Dict: d, Labels: labels, T3: &detect.T3Options{StrictTailHold: true}, Decode: true, PII: &detect.PIIScan{Names: true, Addresses: true}}
	return &Pipeline{set: set, names: []string{"dict", "labels", "pii", "decode", "t3"}}, nil
}

// Pred is one detection with the stage that produced it.
type Pred struct {
	Class      string
	Start, End int
	Conf       uint8
	Stage      string
}

// Detect runs the pipeline on a text.
func (p *Pipeline) Detect(text string) []Pred {
	b := []byte(text)
	var det detect.Detector
	t1 := append([]detect.Detection(nil), det.Detect(b)...)
	det.Stages = p.set.Scanners()
	all := detect.DetectStages(b, t1, det.Stages, nil)
	// attribute each span to the first source that produces it on its own
	type key struct {
		c    detect.Class
		s, e int
	}
	src := map[key]string{}
	for _, d := range t1 {
		src[key{d.Class, d.Start, d.End}] = "T1"
	}
	for i, sc := range det.Stages {
		spans, _ := sc.Scan(nil, b, true)
		name := "stage"
		if i < len(p.stageNames()) {
			name = p.stageNames()[i]
		}
		for _, d := range spans {
			k := key{d.Class, d.Start, d.End}
			if _, ok := src[k]; !ok {
				src[k] = name
			}
		}
	}
	out := make([]Pred, 0, len(all))
	for _, d := range all {
		st := src[key{d.Class, d.Start, d.End}]
		if st == "" {
			st = "merged"
		}
		out = append(out, Pred{Class: d.Class.String(), Start: d.Start, End: d.End, Conf: d.Conf, Stage: st})
	}
	return out
}

func (p *Pipeline) stageNames() []string { return p.names }

// counts is a confusion tally.
type counts struct{ TP, TPOverlap, FP, FN int }

func (c *counts) add(o counts) { c.TP += o.TP; c.TPOverlap += o.TPOverlap; c.FP += o.FP; c.FN += o.FN }

// match scores one example: a prediction matches a ground-truth span of the same class when they
// overlap (overlap TP) and exactly when the offsets are equal (strict TP).
func match(e *Example, preds []Pred) (per map[string]*counts, stage map[string]int) {
	per = map[string]*counts{}
	stage = map[string]int{}
	get := func(c string) *counts {
		if per[c] == nil {
			per[c] = &counts{}
		}
		return per[c]
	}
	usedPred := make([]bool, len(preds))
	for _, g := range e.Spans {
		hit, strict := false, false
		for i, p := range preds {
			if p.Class != g.Class || p.Start >= g.End || p.End <= g.Start {
				continue
			}
			usedPred[i] = true
			if !hit {
				stage[p.Stage]++
			}
			hit = true
			if p.Start == g.Start && p.End == g.End {
				strict = true
			}
		}
		c := get(g.Class)
		if hit {
			c.TPOverlap++
		} else {
			c.FN++
		}
		if strict {
			c.TP++
		}
	}
	for i, p := range preds {
		if !usedPred[i] {
			get(p.Class).FP++
		}
	}
	return
}

// ClassRow is one line of the per-class table.
type ClassRow struct {
	Class         string  `json:"class"`
	Positives     int     `json:"positives"`
	TP            int     `json:"tp_strict"`
	TPOverlap     int     `json:"tp_overlap"`
	FP            int     `json:"fp"`
	FN            int     `json:"fn"`
	Precision     float64 `json:"precision"`
	Recall        float64 `json:"recall"`
	F1            float64 `json:"f1"`
	F1Lo          float64 `json:"f1_ci95_lo"`
	F1Hi          float64 `json:"f1_ci95_hi"`
	OverlapRecall float64 `json:"overlap_recall"`
	FPPer1KBenign float64 `json:"fp_per_1k_benign"`
	FPPerMBBenign float64 `json:"fp_per_mb_benign"`
	Target        float64 `json:"fp_target_per_1k"`
	NoDetector    bool    `json:"no_detector,omitempty"`
}

// Slice is a class x channel x obfuscation cell.
type Slice struct {
	Class, Channel, Obf string
	Supported           bool
	N                   int
	Recall              float64
}

// Report is the result of one evaluation.
type Report struct {
	Manifest    Manifest                  `json:"manifest"`
	Classes     []ClassRow                `json:"classes"`
	Slices      []Slice                   `json:"slices"`
	Examples    int                       `json:"examples"`
	Benign      int                       `json:"benign"`
	BenignBytes int                       `json:"benign_bytes"`
	HardFP      map[string]int            `json:"hard_negative_false_positives"`
	HardFPClass map[string]map[string]int `json:"hard_negative_false_positives_by_class"`
	// Failures holds up to 6 example texts per class and kind (fn or fp), for triage.
	Failures     map[string][]string `json:"failure_samples,omitempty"`
	Stage        map[string]int      `json:"stage_attribution"`
	DetectionAcc float64             `json:"detection_level_accuracy"`
	Gaps         []Slice             `json:"known_gap_slices"`
}

// Evaluate scores a pipeline on a split. targets are the per-class FP ceilings (per 1,000 benign).
func Evaluate(p *Pipeline, m Manifest, ex []Example, targets map[string]float64, thr *cascade.Thresholds, boot int, seed uint64) *Report {
	type perEx struct {
		per map[string]*counts
		fpb map[string]int // FPs on a benign example
	}
	rows := make([]perEx, len(ex))
	tot := map[string]*counts{}
	fpBenign := map[string]int{}
	pos := map[string]int{}
	slice := map[[3]string]*[2]int{}
	rep := &Report{Failures: map[string][]string{}, Manifest: m, Examples: len(ex), HardFP: map[string]int{}, HardFPClass: map[string]map[string]int{}, Stage: map[string]int{}}
	ok := 0
	for i := range ex {
		e := &ex[i]
		preds := Operate(p.Detect(e.Text), thr)
		per, stage := match(e, preds)
		if len(e.Spans) > 0 && !Supported(e.Obf, e.Spans[0].Class) {
			per, stage = map[string]*counts{}, map[string]int{} // a known gap: shown in the slice table only
		}
		rows[i].per = per
		for c, k := range per {
			for _, kind := range []struct {
				n   int
				tag string
			}{{k.FN, "fn"}, {k.FP, "fp"}} {
				key := kind.tag + ":" + c
				if kind.n > 0 && len(rep.Failures[key]) < 6 {
					desc := e.Text
					if len(desc) > 200 {
						desc = desc[:200] + "..."
					}
					for _, p := range preds {
						if kind.tag == "fp" && p.Class == c {
							desc += fmt.Sprintf("  [pred %d-%d via %s]", p.Start, p.End, p.Stage)
						}
					}
					rep.Failures[key] = append(rep.Failures[key], desc)
				}
			}
		}
		for s, n := range stage {
			rep.Stage[s] += n
		}
		if e.Benign() {
			rep.Benign++
			rep.BenignBytes += len(e.Text)
			rows[i].fpb = map[string]int{}
			for c, k := range per {
				if k.FP > 0 {
					fpBenign[c] += k.FP
					rows[i].fpb[c] = k.FP
					if e.Hard != "" {
						rep.HardFP[e.Hard] += k.FP
						if rep.HardFPClass[e.Hard] == nil {
							rep.HardFPClass[e.Hard] = map[string]int{}
						}
						rep.HardFPClass[e.Hard][c] += k.FP
					}
				}
			}
			if len(preds) == 0 {
				ok++
			}
		} else if len(preds) > 0 {
			ok++
		}
		for c, k := range per {
			if tot[c] == nil {
				tot[c] = &counts{}
			}
			tot[c].add(*k)
		}
		for _, g := range e.Spans {
			if Supported(e.Obf, g.Class) {
				pos[g.Class]++
			}
			key := [3]string{g.Class, e.Channel, e.Obf}
			per := match1(e, preds, g)
			if slice[key] == nil {
				slice[key] = &[2]int{}
			}
			slice[key][0]++
			if per {
				slice[key][1]++
			}
		}
	}
	rep.DetectionAcc = float64(ok) / float64(max(len(ex), 1))
	classSet := map[string]bool{}
	for c := range gens {
		classSet[c] = true
	}
	for c := range tot {
		classSet[c] = true
	}
	names := make([]string, 0, len(classSet))
	for c := range classSet {
		names = append(names, c)
	}
	sort.Strings(names)
	prf := func(c counts) (float64, float64, float64) {
		pr, rc := 0.0, 0.0
		if c.TP+c.FP > 0 {
			pr = float64(c.TP) / float64(c.TP+c.FP)
		}
		if c.TP+c.FN > 0 {
			rc = float64(c.TP) / float64(c.TP+c.FN)
		}
		f := 0.0
		if pr+rc > 0 {
			f = 2 * pr * rc / (pr + rc)
		}
		return pr, rc, f
	}
	// bootstrap over examples
	r := rand.New(rand.NewPCG(seed, seed^0xdeadbeef))
	f1s := map[string][]float64{}
	for b := 0; b < boot; b++ {
		acc := map[string]*counts{}
		for range ex {
			row := rows[r.IntN(len(rows))]
			for c, k := range row.per {
				if acc[c] == nil {
					acc[c] = &counts{}
				}
				acc[c].add(*k)
			}
		}
		for _, c := range names {
			if acc[c] != nil {
				_, _, f := prf(*acc[c])
				f1s[c] = append(f1s[c], f)
			}
		}
	}
	for _, c := range names {
		t := tot[c]
		if t == nil {
			t = &counts{}
		}
		row := ClassRow{Class: c, Positives: pos[c], TP: t.TP, TPOverlap: t.TPOverlap, FP: t.FP, FN: t.FN, Target: targets[c]}
		row.Precision, row.Recall, row.F1 = prf(*t)
		if pos[c] > 0 {
			row.OverlapRecall = float64(t.TPOverlap) / float64(pos[c])
		}
		if v := f1s[c]; len(v) > 0 {
			sort.Float64s(v)
			row.F1Lo, row.F1Hi = v[int(0.025*float64(len(v)))], v[min(int(0.975*float64(len(v))), len(v)-1)]
		}
		if rep.Benign > 0 {
			row.FPPer1KBenign = float64(fpBenign[c]) / float64(rep.Benign) * 1000
			row.FPPerMBBenign = float64(fpBenign[c]) / (float64(rep.BenignBytes) / (1 << 20))
		}
		row.NoDetector = pos[c] > 0 && t.TPOverlap == 0
		rep.Classes = append(rep.Classes, row)
	}
	for k, v := range slice {
		s := Slice{Class: k[0], Channel: k[1], Obf: k[2], Supported: Supported(k[2], k[0]), N: v[0], Recall: float64(v[1]) / float64(v[0])}
		rep.Slices = append(rep.Slices, s)
		if !s.Supported && s.Obf != "none" {
			rep.Gaps = append(rep.Gaps, s)
		}
	}
	sort.Slice(rep.Slices, func(i, j int) bool {
		a, b := rep.Slices[i], rep.Slices[j]
		return a.Class+"|"+a.Channel+"|"+a.Obf < b.Class+"|"+b.Channel+"|"+b.Obf
	})
	sort.Slice(rep.Gaps, func(i, j int) bool {
		a, b := rep.Gaps[i], rep.Gaps[j]
		return a.Class+"|"+a.Channel+"|"+a.Obf < b.Class+"|"+b.Channel+"|"+b.Obf
	})
	return rep
}

// Markdown renders the report.
func (r *Report) Markdown() string {
	var b strings.Builder
	m := r.Manifest
	fmt.Fprintf(&b, "# Evaluation report: %s split\n\n", m.Split)
	fmt.Fprintf(&b, "Generator `%s`, seed %d, %d examples (%d benign, %d bytes of benign text), %d templates, manifest hash `%s`.\n\n", m.Version, m.Seed, r.Examples, r.Benign, r.BenignBytes, m.Templates, m.Hash)
	b.WriteString("All values are synthetic. Span-level strict = same class and exact offsets; overlap recall = same class and any overlap. CIs are 95% bootstrap over examples.\n\n")
	b.WriteString("| Class | Positives | Precision | Recall | F1 | F1 95% CI | Overlap recall | FP/1K benign | Target | FP/MB benign |\n|---|---:|---:|---:|---:|---|---:|---:|---:|---:|\n")
	for _, c := range r.Classes {
		note := ""
		if c.NoDetector {
			note = " (no detector)"
		}
		fmt.Fprintf(&b, "| %s%s | %d | %.3f | %.3f | %.3f | %.3f-%.3f | %.3f | %.2f | %.2f | %.1f |\n", c.Class, note, c.Positives, c.Precision, c.Recall, c.F1, c.F1Lo, c.F1Hi, c.OverlapRecall, c.FPPer1KBenign, c.Target, c.FPPerMBBenign)
	}
	fmt.Fprintf(&b, "\nDetection-level accuracy (any prediction on a positive, none on a benign): %.4f\n\n", r.DetectionAcc)
	b.WriteString("## Stage attribution (true positives by the stage that found them)\n\n")
	keys := make([]string, 0, len(r.Stage))
	for k := range r.Stage {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "- %s: %d\n", k, r.Stage[k])
	}
	if len(r.HardFP) > 0 {
		b.WriteString("\n## False positives on hard negatives\n\n")
		hk := make([]string, 0, len(r.HardFP))
		for k := range r.HardFP {
			hk = append(hk, k)
		}
		sort.Strings(hk)
		for _, k := range hk {
			fmt.Fprintf(&b, "- %s: %d %v\n", k, r.HardFP[k], r.HardFPClass[k])
		}
	}
	b.WriteString("\n## Obfuscation slices (overlap recall; known gaps are not gated)\n\n| Class | Obfuscation | Supported | N | Recall |\n|---|---|---|---:|---:|\n")
	agg := map[[2]string]*[2]float64{}
	sup := map[[2]string]bool{}
	for _, s := range r.Slices {
		k := [2]string{s.Class, s.Obf}
		if agg[k] == nil {
			agg[k] = &[2]float64{}
		}
		agg[k][0] += float64(s.N)
		agg[k][1] += s.Recall * float64(s.N)
		sup[k] = s.Supported
	}
	ks := make([][2]string, 0, len(agg))
	for k := range agg {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i][0]+"|"+ks[i][1] < ks[j][0]+"|"+ks[j][1] })
	for _, k := range ks {
		if agg[k][0] < 5 {
			continue
		}
		fmt.Fprintf(&b, "| %s | %s | %v | %.0f | %.3f |\n", k[0], k[1], sup[k], agg[k][0], agg[k][1]/agg[k][0])
	}
	return b.String()
}

// match1 reports whether any prediction of the span's class overlaps it.
func match1(e *Example, preds []Pred, g Span) bool {
	for _, p := range preds {
		if p.Class == g.Class && p.Start < g.End && p.End > g.Start {
			return true
		}
	}
	return false
}

// Operate keeps the predictions that count as detections at the thresholds' operating point: those at
// or above tau_hi, plus uncertain ones whose class says on_uncertain=act (stage 3 is not in this run).
// A nil thr keeps everything.
func Operate(preds []Pred, thr *cascade.Thresholds) []Pred {
	if thr == nil {
		return preds
	}
	out := preds[:0:0]
	for _, p := range preds {
		if det, _ := thr.Resolve(p.Class, float64(p.Conf), false, 0); det {
			out = append(out, p)
		}
	}
	return out
}

// Candidate is one scored prediction for calibration (tools/calibrate.py input).
type Candidate struct {
	Class string `json:"class"`
	Conf  int    `json:"conf"`
	Label int    `json:"label"`
}

// Candidates scores every prediction of a split: label 1 when it overlaps a ground-truth span of its
// class. Use dev splits only.
func Candidates(p *Pipeline, ex []Example) []Candidate {
	var out []Candidate
	for i := range ex {
		e := &ex[i]
		if len(e.Spans) > 0 && !Supported(e.Obf, e.Spans[0].Class) {
			continue
		}
		for _, pr := range p.Detect(e.Text) {
			lab := 0
			for _, g := range e.Spans {
				if g.Class == pr.Class && pr.Start < g.End && pr.End > g.Start {
					lab = 1
				}
			}
			out = append(out, Candidate{Class: pr.Class, Conf: int(pr.Conf), Label: lab})
		}
	}
	return out
}

// JSON renders the report.
func (r *Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }
