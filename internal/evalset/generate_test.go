package evalset

import (
	"strings"
	"testing"
)

func TestGenerationIsDeterministicAndSplitsAreDisjoint(t *testing.T) {
	a, ea := BuildManifest(Config{Split: "dev", N: 2000, Seed: DevSeed})
	b, _ := BuildManifest(Config{Split: "dev", N: 2000, Seed: DevSeed})
	if a.Hash != b.Hash {
		t.Fatal("generation is not deterministic")
	}
	tm, et := BuildManifest(Config{Split: "test", N: 2000, Seed: TestSeed})
	if tm.Hash == a.Hash {
		t.Fatal("dev and test are identical")
	}
	dev := map[string]bool{}
	for _, f := range a.Families {
		dev[f] = true
	}
	for _, f := range tm.Families {
		if dev[f] {
			t.Fatalf("family %s is in both splits", f)
		}
	}
	if len(a.Families) == 0 || len(tm.Families) == 0 {
		t.Fatalf("empty split: dev %d test %d families", len(a.Families), len(tm.Families))
	}
	if Templates() < 300 {
		t.Fatalf("only %d templates; the plan asks for at least 300", Templates())
	}
	for _, e := range append(ea, et...) {
		for _, s := range e.Spans {
			if s.End > len(e.Text) || s.Start >= s.End {
				t.Fatalf("%s: bad span %+v in %q", e.ID, s, e.Text)
			}
		}
	}
}

func TestEveryTaxonomyClassWithAGeneratorIsCoveredByAFrame(t *testing.T) {
	have := map[string]bool{}
	for _, f := range frames {
		have[f.class] = true
		if _, ok := gens[f.class]; !ok {
			t.Errorf("frame %s uses class %s without a generator", f.id, f.class)
		}
		if strings.Count(f.text, "%s") != 1 {
			t.Errorf("frame %s needs exactly one slot", f.id)
		}
	}
	for c := range gens {
		if !have[c] {
			t.Errorf("generator for %s is never used by a frame", c)
		}
	}
	// both splits must contain every class, otherwise per-class tables would have holes
	for _, split := range []string{"dev", "test"} {
		seen := map[string]bool{}
		for _, f := range frames {
			if SplitOf(f.id) == split {
				seen[f.class] = true
			}
		}
		for c := range gens {
			if !seen[c] {
				t.Errorf("split %s has no family for class %s: move a frame", split, c)
			}
		}
	}
}
