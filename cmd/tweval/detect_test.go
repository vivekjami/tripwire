package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vivekjami/tripwire/internal/evalset"
)

func inTemp(t *testing.T) {
	d := t.TempDir()
	oldF, oldL := frozenFile, runLogFile
	frozenFile, runLogFile = filepath.Join(d, "frozen"), filepath.Join(d, "runs.log")
	t.Cleanup(func() { frozenFile, runLogFile = oldF, oldL })
}

func TestTestSplitIsFrozenAndEveryRunIsLogged(t *testing.T) {
	inTemp(t)
	m, _ := evalset.BuildManifest(evalset.Config{Split: "test", N: 500, Seed: evalset.TestSeed})
	if code := guardTest(m, false, false); code != 2 {
		t.Fatalf("a test run without the explicit flag was allowed (code %d)", code)
	}
	if code := guardTest(m, true, false); code != 1 {
		t.Fatalf("a test run before freezing was allowed (code %d)", code)
	}
	if code := guardTest(m, false, true); code != 0 {
		t.Fatalf("freeze failed (%d)", code)
	}
	if code := guardTest(m, true, false); code != -1 {
		t.Fatalf("the frozen split was refused (code %d)", code)
	}
	// a different split (generator or seed changed) must be refused, and cannot be re-frozen silently
	other, _ := evalset.BuildManifest(evalset.Config{Split: "test", N: 500, Seed: evalset.TestSeed + 1})
	if code := guardTest(other, true, false); code != 1 {
		t.Fatalf("a changed test split was accepted (code %d)", code)
	}
	if code := guardTest(other, false, true); code != 1 {
		t.Fatalf("re-freezing over a different hash was allowed (code %d)", code)
	}
	log, _ := os.ReadFile(runLogFile)
	if n := strings.Count(string(log), "\n"); n != 2 { // the freeze and the one final run
		t.Fatalf("expected 2 logged runs, log:\n%s", log)
	}
}

func TestCalibrationInputRefusesTheTestSplit(t *testing.T) {
	if code := runDetect([]string{"-split", "test", "-candidates", filepath.Join(t.TempDir(), "c.jsonl")}); code != 2 {
		t.Fatalf("test-split candidates were produced (code %d)", code)
	}
}

func TestGateFailsOnARegression(t *testing.T) {
	d := t.TempDir()
	base := filepath.Join(d, "base.json")
	thr := filepath.Join(d, "thr.json")
	// thresholds that put every class above its reachable confidence: recall collapses
	if err := os.WriteFile(thr, []byte(`{"version":1,"default":{"tau_lo":100,"tau_hi":100,"on_uncertain":"allow"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// baseline made with the shipped thresholds
	if code := runGate([]string{"-baseline", base, "-thresholds", "../../eval/thresholds.json", "-classes-file", "../../eval/classes.yaml", "-monitor", "/nonexistent", "-n", "3000", "-update"}); code != 0 {
		t.Fatalf("update: %d", code)
	}
	if code := runGate([]string{"-baseline", base, "-thresholds", "../../eval/thresholds.json", "-classes-file", "../../eval/classes.yaml", "-monitor", "/nonexistent", "-n", "3000"}); code != 0 {
		t.Fatalf("an unchanged pipeline failed its own gate: %d", code)
	}
	if code := runGate([]string{"-baseline", base, "-thresholds", thr, "-classes-file", "../../eval/classes.yaml", "-monitor", "/nonexistent", "-n", "3000"}); code != 1 {
		t.Fatalf("a collapsed pipeline passed the gate: %d", code)
	}
}
