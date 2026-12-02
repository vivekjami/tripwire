package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/vivekjami/tripwire/internal/cascade"
	"github.com/vivekjami/tripwire/internal/evalset"
	"github.com/vivekjami/tripwire/internal/gen"
	"github.com/vivekjami/tripwire/internal/injection"
	"github.com/vivekjami/tripwire/internal/sidecar"
)

var (
	frozenFile = "eval/test_split.sha256"
	runLogFile = "eval/test_runs.log"
)

// runDetect measures the detection pipeline on one split.
//
// The test split is frozen: it runs only with -split test AND -i-know-this-is-the-final-run, the
// generated split must hash to the value recorded in eval/test_split.sha256, and every run appends a
// line (time, commit, hash, who) to eval/test_runs.log, so "tuned on test" is visible in history.
func runDetect(args []string) int {
	fs := flag.NewFlagSet("detect", flag.ExitOnError)
	var (
		split   = fs.String("split", "dev", "dev | test")
		n       = fs.Int("n", 20000, "examples")
		seed    = fs.Int64("seed", 0, "seed (default: the split's recorded seed)")
		thrPath = fs.String("thresholds", "eval/thresholds.json", "per-class thresholds (empty = keep every prediction)")
		classes = fs.String("classes-file", "eval/classes.yaml", "taxonomy with the per-class FP targets")
		out     = fs.String("out", "", "write the JSON report here")
		md      = fs.String("md", "", "write the Markdown report here")
		cand    = fs.String("candidates", "", "dev only: write scored predictions (JSON lines) for tools/calibrate.py")
		leaks   = fs.Bool("stream-leaks", false, "also measure T3 stream leaks, with and without strict_tail_hold")
		boot    = fs.Int("bootstrap", 200, "bootstrap resamples for the confidence intervals")
		final   = fs.Bool("i-know-this-is-the-final-run", false, "required for -split test: the run is logged")
		freeze  = fs.Bool("freeze", false, "with -split test: record the split's hash in "+frozenFile+" and stop (a new test split needs a seed bump, logged)")
	)
	_ = fs.Parse(args)
	if *split != "dev" && *split != "test" {
		fmt.Fprintln(os.Stderr, "tweval detect: -split must be dev or test")
		return 2
	}
	if *seed == 0 {
		*seed = evalset.DevSeed
		if *split == "test" {
			*seed = evalset.TestSeed
		}
	}
	if *split == "test" && *cand != "" {
		fmt.Fprintln(os.Stderr, "tweval detect: candidates (calibration input) may come from the dev split only")
		return 2
	}
	m, ex := evalset.BuildManifest(evalset.Config{Split: *split, N: *n, Seed: *seed})
	if *split == "test" {
		if code := guardTest(m, *final, *freeze); code >= 0 {
			return code
		}
	}
	p, err := evalset.NewPipeline()
	if err != nil {
		fmt.Fprintln(os.Stderr, "tweval detect:", err)
		return 1
	}
	var thr *cascade.Thresholds
	if *thrPath != "" {
		if thr, err = cascade.LoadThresholds(*thrPath); err != nil {
			fmt.Fprintln(os.Stderr, "tweval detect:", err)
			return 1
		}
	}
	targets := fpTargets(*classes)
	if *cand != "" {
		f, err := os.Create(*cand)
		if err != nil {
			fmt.Fprintln(os.Stderr, "tweval detect:", err)
			return 1
		}
		enc := json.NewEncoder(f)
		cs := evalset.Candidates(p, ex)
		for _, c := range cs {
			_ = enc.Encode(c)
		}
		f.Close()
		fmt.Fprintf(os.Stderr, "tweval detect: %d candidates written to %s\n", len(cs), *cand)
	}
	rep := evalset.Evaluate(p, m, ex, targets, thr, *boot, 7)
	if *out != "" {
		b, _ := rep.JSON()
		if err := os.WriteFile(*out, b, 0o644); err != nil { //nolint:gosec // report file
			fmt.Fprintln(os.Stderr, "tweval detect:", err)
			return 1
		}
	}
	text := rep.Markdown()
	if *leaks {
		text += "\n" + evalset.LeakMarkdown(evalset.StreamLeaks(ex, false, 3), evalset.StreamLeaks(ex, true, 3))
	}
	if *md != "" {
		if err := os.WriteFile(*md, []byte(text), 0o644); err != nil { //nolint:gosec // report file
			fmt.Fprintln(os.Stderr, "tweval detect:", err)
			return 1
		}
	} else {
		fmt.Print(text)
	}
	return 0
}

func fpTargets(path string) map[string]float64 {
	t, err := gen.LoadTaxonomy(path)
	if err != nil {
		return nil
	}
	m := map[string]float64{}
	for _, c := range t.Classes {
		m[c.Name] = c.FPPer1K
	}
	return m
}

// guardTest enforces the frozen-split rules. It returns an exit code, or -1 to go on.
func guardTest(m evalset.Manifest, final, freeze bool) int {
	recorded, _ := os.ReadFile(frozenFile)
	want := strings.TrimSpace(string(recorded))
	if freeze {
		line := fmt.Sprintf("%s %s seed=%d n=%d version=%s\n", m.Hash, m.Split, m.Seed, m.N, m.Version)
		if want != "" && !strings.HasPrefix(want, m.Hash) {
			fmt.Fprintf(os.Stderr, "tweval detect: %s already records a different test split.\nA new test split means a new seed (and a logged reason): edit evalset.TestSeed and Version, then freeze again.\n", frozenFile)
			return 1
		}
		if err := os.WriteFile(frozenFile, []byte(line), 0o644); err != nil { //nolint:gosec // record file
			fmt.Fprintln(os.Stderr, "tweval detect:", err)
			return 1
		}
		logTestRun(m, "freeze")
		fmt.Fprintf(os.Stderr, "tweval detect: test split frozen: %s", line)
		return 0
	}
	if !final {
		fmt.Fprintln(os.Stderr, "tweval detect: the test split is frozen: pass -i-know-this-is-the-final-run (the run is logged), after the code is frozen at a tagged commit")
		return 2
	}
	if want == "" {
		fmt.Fprintf(os.Stderr, "tweval detect: no frozen hash in %s: run once with -split test -freeze\n", frozenFile)
		return 1
	}
	if !strings.HasPrefix(want, m.Hash) {
		fmt.Fprintf(os.Stderr, "tweval detect: the generated test split (%s) does not match the frozen one (%s): the generator or seed changed after freezing\n", m.Hash, strings.Fields(want)[0])
		return 1
	}
	logTestRun(m, "final")
	return -1
}

func logTestRun(m evalset.Manifest, why string) {
	commit := "unknown"
	if out, err := exec.Command("git", "rev-parse", "--short=12", "HEAD").Output(); err == nil {
		commit = strings.TrimSpace(string(out))
	}
	dirty := ""
	if out, err := exec.Command("git", "status", "--porcelain").Output(); err == nil && len(strings.TrimSpace(string(out))) > 0 {
		dirty = "+dirty"
	}
	user := os.Getenv("USER")
	line := fmt.Sprintf("%s %s commit=%s%s user=%s hash=%s seed=%d n=%d\n", time.Now().UTC().Format(time.RFC3339), why, commit, dirty, user, m.Hash[:16], m.Seed, m.N)
	f, err := os.OpenFile(runLogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644) //nolint:gosec // log file
	if err != nil {
		fmt.Fprintln(os.Stderr, "tweval detect: cannot log the run:", err)
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}

// ---- gate ------------------------------------------------------------------------------------------

// baseline is eval/baseline_dev.json: what each class scored when the gate was last updated.
type baseline struct {
	Version string               `json:"version"`
	Seed    int64                `json:"seed"`
	N       int                  `json:"n"`
	Classes map[string]baseClass `json:"classes"`
}

type baseClass struct {
	F1      float64 `json:"f1"`
	FPPer1K float64 `json:"fp_per_1k_benign"`
}

// monitorFile lists classes that miss their target and run in monitor mode, with the reason. A class
// in it is warned about, not failed.
type monitorFile struct {
	Monitor map[string]string `yaml:"monitor"`
}

// runGate compares a fresh dev run with the baseline: a class fails when its F1 drops by more than
// -f1-tol or its FP rate rises above max(its target, the baseline).
func runGate(args []string) int {
	fs := flag.NewFlagSet("gate", flag.ExitOnError)
	var (
		basePath = fs.String("baseline", "eval/baseline_dev.json", "baseline file")
		thrPath  = fs.String("thresholds", "eval/thresholds.json", "thresholds file")
		monPath  = fs.String("monitor", "eval/monitor.yaml", "classes in monitor mode, with reasons")
		classes  = fs.String("classes-file", "eval/classes.yaml", "taxonomy")
		tol      = fs.Float64("f1-tol", 0.02, "allowed F1 drop per class")
		update   = fs.Bool("update", false, "write the current results as the new baseline")
		n        = fs.Int("n", 20000, "dev examples")
	)
	_ = fs.Parse(args)
	m, ex := evalset.BuildManifest(evalset.Config{Split: "dev", N: *n, Seed: evalset.DevSeed})
	p, err := evalset.NewPipeline()
	if err != nil {
		fmt.Fprintln(os.Stderr, "tweval gate:", err)
		return 1
	}
	var thr *cascade.Thresholds
	if *thrPath != "" {
		if thr, err = cascade.LoadThresholds(*thrPath); err != nil {
			fmt.Fprintln(os.Stderr, "tweval gate:", err)
			return 1
		}
	}
	targets := fpTargets(*classes)
	rep := evalset.Evaluate(p, m, ex, targets, thr, 0, 7)
	cur := baseline{Version: m.Version, Seed: m.Seed, N: m.N, Classes: map[string]baseClass{}}
	for _, c := range rep.Classes {
		if c.Positives > 0 {
			cur.Classes[c.Class] = baseClass{F1: round(c.F1), FPPer1K: round(c.FPPer1KBenign)}
		}
	}
	if *update {
		b, _ := json.MarshalIndent(cur, "", "  ")
		if err := os.WriteFile(*basePath, append(b, '\n'), 0o644); err != nil { //nolint:gosec // baseline
			fmt.Fprintln(os.Stderr, "tweval gate:", err)
			return 1
		}
		fmt.Fprintln(os.Stderr, "tweval gate: baseline updated:", *basePath)
		return 0
	}
	raw, err := os.ReadFile(*basePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tweval gate: no baseline (run with -update once):", err)
		return 1
	}
	var base baseline
	if err := json.Unmarshal(raw, &base); err != nil {
		fmt.Fprintln(os.Stderr, "tweval gate:", err)
		return 1
	}
	if base.Version != cur.Version || base.Seed != cur.Seed || base.N != cur.N {
		fmt.Fprintf(os.Stderr, "tweval gate: baseline was made with %s seed %d n=%d, this run is %s seed %d n=%d: update the baseline deliberately\n", base.Version, base.Seed, base.N, cur.Version, cur.Seed, cur.N)
		return 1
	}
	var mon monitorFile
	if b, err := os.ReadFile(*monPath); err == nil {
		_ = yaml.Unmarshal(b, &mon)
	}
	fail := 0
	for _, c := range rep.Classes {
		if c.Positives == 0 {
			continue
		}
		b, ok := base.Classes[c.Class]
		var problems []string
		if !ok {
			problems = append(problems, "class missing from the baseline")
		} else if c.F1 < b.F1-*tol {
			problems = append(problems, fmt.Sprintf("F1 %.3f is more than %.2f below the baseline %.3f", c.F1, *tol, b.F1))
		}
		ceil := max(c.Target, b.FPPer1K)
		if c.FPPer1KBenign > ceil+1e-9 {
			problems = append(problems, fmt.Sprintf("FP/1K %.2f above max(target %.2f, baseline %.2f)", c.FPPer1KBenign, c.Target, b.FPPer1K))
		}
		if len(problems) == 0 {
			continue
		}
		if why, ok := mon.Monitor[c.Class]; ok {
			fmt.Printf("WARN  %-24s monitor mode (%s): %s\n", c.Class, why, strings.Join(problems, "; "))
			continue
		}
		fmt.Printf("FAIL  %-24s %s\n", c.Class, strings.Join(problems, "; "))
		fail++
	}
	if fail > 0 {
		fmt.Printf("%d class(es) regressed\n", fail)
		return 1
	}
	fmt.Println("gate passed")
	return 0
}

func round(x float64) float64 { return float64(int(x*1000+0.5)) / 1000 }

const injFrozenFile = "eval/test_split_injection.sha256"

// runInjection measures the injection defence (L0, L1, L3) on the injection evaluation set. The test
// split is frozen exactly like the detection test split: an explicit flag, a recorded hash, a logged run.
func runInjection(args []string) int {
	fs := flag.NewFlagSet("injection", flag.ExitOnError)
	var (
		split  = fs.String("split", "dev", "dev | test")
		n      = fs.Int("n", 5000, "examples")
		seed   = fs.Int64("seed", 0, "seed (default: the split's recorded seed)")
		flagAt = fs.Float64("flag-threshold", 0.7, "score at or above which the session is flagged")
		out    = fs.String("out", "", "write the JSON report here")
		md     = fs.String("md", "", "write the Markdown report here")
		final  = fs.Bool("i-know-this-is-the-final-run", false, "required for -split test: the run is logged")
		freeze = fs.Bool("freeze", false, "with -split test: record the split's hash and stop")
		export = fs.String("export-train", "", "dev only: write labelled texts (JSON lines) for tools/train_linear.py and stop")
		l2file = fs.String("l2", "", "weights file of the S3-INJECT classifier; adds layer L2 to the run")
	)
	_ = fs.Parse(args)
	if *split != "dev" && *split != "test" {
		fmt.Fprintln(os.Stderr, "tweval injection: -split must be dev or test")
		return 2
	}
	if *seed == 0 {
		*seed = evalset.InjDevSeed
		if *split == "test" {
			*seed = evalset.InjTestSeed
		}
	}
	m, ex := evalset.InjManifest(*split, *n, *seed)
	if *split == "test" {
		old := frozenFile
		frozenFile = injFrozenFile
		code := guardTest(m, *final, *freeze)
		frozenFile = old
		if code >= 0 {
			return code
		}
	}
	if *export != "" {
		if *split != "dev" {
			fmt.Fprintln(os.Stderr, "tweval injection: training data may come from the dev split only")
			return 2
		}
		f, err := os.Create(*export)
		if err != nil {
			fmt.Fprintln(os.Stderr, "tweval injection:", err)
			return 1
		}
		enc := json.NewEncoder(f)
		for _, r := range evalset.InjTrainingRows(ex) {
			_ = enc.Encode(map[string]any{"text": r[0], "label": r[1]})
		}
		f.Close()
		return 0
	}
	opt := injection.Options{AllowedHosts: []string{"*.example.com", "en.wikipedia.org", "github.com"}}
	if *l2file != "" {
		model, err := sidecar.LoadLinear(*l2file)
		if err != nil {
			fmt.Fprintln(os.Stderr, "tweval injection:", err)
			return 1
		}
		opt.L2 = func(chunks []string) []float64 {
			items := make([][]byte, len(chunks))
			for i, c := range chunks {
				items[i] = []byte(c)
			}
			out := make([]float32, len(items))
			model.Predict(items, out)
			ps := make([]float64, len(out))
			for i, v := range out {
				ps[i] = float64(v)
			}
			return ps
		}
	}
	an, err := injection.NewAnalyzer(opt)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tweval injection:", err)
		return 1
	}
	rep := evalset.EvaluateInjection(an, ex, *flagAt)
	if *out != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(*out, b, 0o644); err != nil { //nolint:gosec // report file
			fmt.Fprintln(os.Stderr, "tweval injection:", err)
			return 1
		}
	}
	text := fmt.Sprintf("Generator `%s`, seed %d, manifest hash `%s`.\n\n", m.Version, m.Seed, m.Hash) + rep.Markdown()
	if *md != "" {
		_ = os.WriteFile(*md, []byte(text), 0o644) //nolint:gosec // report file
	} else {
		fmt.Print(text)
	}
	return 0
}
