package evalset

import (
	"strings"
	"testing"
)

func TestPipelineOnADevSample(t *testing.T) {
	p, err := NewPipeline()
	if err != nil {
		t.Fatal(err)
	}
	m, ex := BuildManifest(Config{Split: "dev", N: 4000, Seed: DevSeed})
	rep := Evaluate(p, m, ex, nil, nil, 50, 1)
	md := rep.Markdown()
	t.Log("\n" + md)
	if !strings.Contains(md, "PCI.PAN") {
		t.Fatal("report has no PAN row")
	}
	byClass := map[string]ClassRow{}
	for _, c := range rep.Classes {
		byClass[c.Class] = c
	}
	// a sanity floor on the strict tier: these are the Phase 2 classes with checksums or prefixes
	for _, c := range []string{"PCI.PAN", "SECRET.AWS_ACCESS_KEY", "SECRET.GITHUB_TOKEN", "GOV.US_SSN", "FIN.IBAN"} {
		if byClass[c].Positives > 20 && byClass[c].OverlapRecall < 0.5 {
			t.Errorf("%s overlap recall only %.3f on %d positives", c, byClass[c].OverlapRecall, byClass[c].Positives)
		}
	}
}
