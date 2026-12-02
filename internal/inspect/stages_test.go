package inspect

import (
	"strings"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/dict"
	"github.com/vivekjami/tripwire/internal/jsonscan"
)

func testStageSet(t testing.TB, version uint32) *detect.StageSet {
	t.Helper()
	d, err := dict.Build([]dict.Term{{Text: "Project Falcon", ID: 1}, {Text: "acme-internal", ID: 2}}, dict.Options{Fold: true, WordBound: true})
	if err != nil {
		t.Fatal(err)
	}
	l, err := dict.Build([]dict.Term{{Text: "internal use only", ID: 1}}, dict.Options{Fold: true, WordBound: true})
	if err != nil {
		t.Fatal(err)
	}
	return &detect.StageSet{Version: version, Dict: d, Labels: l, T3: &detect.T3Options{StrictTailHold: true}}
}

const stageText = "Per Project Falcon, mail jane.doe@example.com or call +44 20 7946 0958. DSN postgres://svc:Sup3rS3cret@db/app, " +
	"password=Hunter2!x, marked INTERNAL USE ONLY. Prose about falcons and ordinary words stays."

var stageSecrets = []string{"Project Falcon", "jane.doe", "7946 0958", "Sup3rS3cret", "Hunter2", "INTERNAL USE ONLY"}

func TestStagesApplyOnTheRequestPath(t *testing.T) {
	doc := `{"model":"m","messages":[{"role":"user","content":` + jstr(stageText) + `}]}`
	var d Doc
	out, _ := inspectDoc(t, &d, doc, DocParams{Tenant: "t", Stages: testStageSet(t, 1)})
	for _, s := range stageSecrets {
		if strings.Contains(out, s) {
			t.Errorf("%q survived on the request path: %s", s, out)
		}
	}
	if !strings.Contains(out, "falcons and ordinary words stays") {
		t.Errorf("prose damaged: %s", out)
	}
	// without stages the same text passes (so the test is not vacuous)
	var d2 Doc
	plain, _ := inspectDoc(t, &d2, doc, DocParams{Tenant: "t"})
	if !strings.Contains(plain, "Hunter2") {
		t.Fatalf("control run redacted without stages: %s", plain)
	}
}

func TestStageVersionInvalidatesTheDetectionCache(t *testing.T) {
	doc := `{"model":"m","messages":[{"role":"user","content":` + jstr(strings.Repeat("filler text. ", 30)+"see Project Falcon now") + `}]}`
	cache := NewCache(1 << 20)
	var d Doc
	first, _ := inspectDoc(t, &d, doc, DocParams{Tenant: "t", Ver: 1, Cache: cache})
	if !strings.Contains(first, "Project Falcon") {
		t.Fatal("unexpected redaction without stages")
	}
	second, _ := inspectDoc(t, &d, doc, DocParams{Tenant: "t", Ver: 1, Cache: cache, Stages: testStageSet(t, 7)})
	if strings.Contains(second, "Project Falcon") {
		t.Fatalf("a cached clean result hid the new dictionary: %s", second)
	}
}

func TestStagesApplyToStreamedContentAtEveryCut(t *testing.T) {
	set := testStageSet(t, 1)
	mk := func() *ChatInspector {
		return New(Config{Mode: EmptyDelta, MaxHold: 250 * time.Millisecond,
			NewDecider: func(Kind) detect.Decider { return labelDecider(50) },
			NewStages: func(Kind) *detect.StageStream {
				return set.Chain(labelDecider(50), nil, nil)
			}})
	}
	view := func(cuts []int) string {
		var evs [][]byte
		prev := 0
		for _, c := range append(append([]int{}, cuts...), len(stageText)) {
			evs = append(evs, contentEvent(0, stageText[prev:c]))
			prev = c
		}
		evs = append(evs, finishEvent(0, "stop"))
		outs, v := run(t, mk(), evs)
		if v.Blocked {
			t.Fatal("blocked")
		}
		c, _, _ := clientView(t, outs)
		return c[0]
	}
	want := view(nil)
	for _, s := range stageSecrets {
		if strings.Contains(want, s) {
			t.Fatalf("%q survived streaming: %s", s, want)
		}
	}
	for c := 1; c < len(stageText); c++ {
		if got := view([]int{c}); got != want {
			t.Fatalf("cut at %d changed the output:\n got %s\nwant %s", c, got, want)
		}
	}
}

// A stage that always holds the last word must not make a healthy stream look stalled: the hold clock follows the
// held region, not the mere fact that something is held (found when the full cascade made every stream hit the
// max-hold timer).
func TestAlwaysHoldingTheLastWordIsNotAStall(t *testing.T) {
	set := testStageSet(t, 1)
	set.Decode = true
	now := time.Unix(1000, 0)
	c := New(Config{Mode: EmptyDelta, MaxHold: 60 * time.Millisecond, Now: func() time.Time { return now },
		NewDecider: func(Kind) detect.Decider { return labelDecider(50) },
		NewStages:  func(Kind) *detect.StageStream { return set.Chain(labelDecider(50), nil, nil) }})
	var sc jsonscan.Scanner
	lim := jsonscan.DefaultLimits()
	sc.Init(lim)
	synth := 0
	emit := func(k EmitKind, _ []byte) {
		if k == Synthesized {
			synth++
		}
	}
	words := strings.Fields("the quick brown fox jumps over the lazy dog and keeps running through the forest until night falls")
	for i, w := range words {
		ev := contentEvent(0, " "+w) // the last word is always still open
		if _, err := sc.Scan(ev); err != nil {
			t.Fatal(err)
		}
		c.Event(ev, sc.Locs, emit)
		now = now.Add(20 * time.Millisecond) // a healthy stream: an event every 20 ms
		c.Expire(emit)
		if synth != 0 {
			t.Fatalf("the max-hold timer fired on a healthy stream after word %d (%q)", i, w)
		}
	}
}
