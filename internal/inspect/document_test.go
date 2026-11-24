package inspect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/jsonscan"
)

var docDecider = detect.DeciderFunc(func(d detect.Detection) detect.Decision {
	if d.Conf >= 50 {
		return detect.Decision{Action: detect.Redact}
	}
	return detect.Decision{Action: detect.Pass}
})

func inspectDoc(t testing.TB, d *Doc, doc string, p DocParams) (string, DocResult) {
	t.Helper()
	var sc jsonscan.Scanner
	sc.Init(jsonscan.DefaultLimits())
	if _, err := sc.ScanAll([]byte(doc)); err != nil {
		t.Fatalf("invalid doc: %v", err)
	}
	if p.Decider == nil {
		p.Decider = docDecider
	}
	res := d.Inspect([]byte(doc), sc.Locs, p)
	if res.Verdict.Blocked {
		return "", res
	}
	out, err := jsonscan.Splice(nil, []byte(doc), res.Edits)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(out) {
		t.Fatalf("the rewritten document is not valid JSON:\n%s", out)
	}
	return string(out), res
}

func TestRequestRedactionEverywhereIncludingUnknownFields(t *testing.T) {
	doc := `{"model":"gpt-4o","messages":[` +
		`{"role":"system","content":"key AKIAIOSFODNN7EXAMPLE"},` +
		`{"role":"user","content":[{"type":"text","text":"card 4111 1111 1111 1111"},{"type":"image_url","image_url":{"url":"https://x/y.png"}}]},` +
		`{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"pay","arguments":"{\"pan\":4111111111111111,\"memo\":\"4111 1111 1111 1111\"}"}}]},` +
		`{"role":"tool","tool_call_id":"c1","content":"ssn 123-45-6789"}],` +
		`"metadata":{"note":"call 4111111111111111 later","nested":[{"deep":"AKIAIOSFODNN7EXAMPLE"}]},"some_new_provider_field":"4111111111111111","temperature":0.2}`
	var d Doc
	out, res := inspectDoc(t, &d, doc, DocParams{Tenant: "t"})
	for _, leak := range []string{"AKIAIOSFODNN7EXAMPLE", "4111 1111 1111 1111", "4111111111111111", "123-45-6789"} {
		if strings.Contains(out, leak) {
			t.Errorf("%q survived: %s", leak, out)
		}
	}
	if res.Stats.Redactions != 8 {
		t.Errorf("redactions = %d, want 8", res.Stats.Redactions)
	}
	// the tool-call arguments stay valid JSON after the bare-number redaction
	var parsed struct {
		Messages []struct {
			ToolCalls []struct {
				Function struct{ Arguments string }
			} `json:"tool_calls"`
		}
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatal(err)
	}
	if args := parsed.Messages[2].ToolCalls[0].Function.Arguments; !json.Valid([]byte(args)) || !strings.Contains(args, `"pan":"[REDACTED:PCI.PAN]"`) {
		t.Errorf("arguments: %s", args)
	}
	if !strings.Contains(out, `"temperature":0.2`) || !strings.Contains(out, `"url":"https://x/y.png"`) {
		t.Errorf("unrelated fields changed: %s", out)
	}
}

func TestRewriteMapsEscapedTextBackToRawBytes(t *testing.T) {
	// the value is surrounded by escapes the decoder must map through
	doc := `{"m":"\"é\" é\n4111 1111 1111 1111\t😀 end"}`
	var d Doc
	out, _ := inspectDoc(t, &d, doc, DocParams{})
	want := `{"m":"\"é\" é\n[REDACTED:PCI.PAN]\t😀 end"}`
	if out != want {
		t.Fatalf("\n got  %s\n want %s", out, want)
	}
}

func TestUntouchedBytesAreIdentical(t *testing.T) {
	doc := `{ "a" : "plain" ,  "b":[1, 2 ,3], "c":"x 4111111111111111 y" }`
	var d Doc
	out, _ := inspectDoc(t, &d, doc, DocParams{})
	if want := strings.Replace(doc, "4111111111111111", "[REDACTED:PCI.PAN]", 1); out != want {
		t.Fatalf("whitespace/ordering must be preserved:\n got  %s\n want %s", out, want)
	}
}

func TestBlockVerdictNeverEchoesTheValue(t *testing.T) {
	doc := `{"messages":[{"role":"user","content":"my key is AKIAIOSFODNN7EXAMPLE"}]}`
	var d Doc
	_, res := inspectDoc(t, &d, doc, DocParams{Decider: detect.DeciderFunc(func(detect.Detection) detect.Decision { return detect.Decision{Action: detect.Block} })})
	if !res.Verdict.Blocked || res.Verdict.Reason != ReasonPolicy || res.Verdict.Class != detect.SecretAWSAccessKey {
		t.Fatalf("%+v", res.Verdict)
	}
	if strings.Contains(fmt.Sprintf("%+v", res.Verdict), "AKIA") {
		t.Fatal("the verdict contains the value")
	}
}

func TestMaxMatches(t *testing.T) {
	var parts []string
	for i := 0; i < 20; i++ {
		parts = append(parts, `"4111111111111111"`)
	}
	doc := `{"x":[` + strings.Join(parts, ",") + `]}`
	var d Doc
	_, res := inspectDoc(t, &d, doc, DocParams{MaxMatches: 5})
	if !res.Verdict.Blocked || res.Verdict.Reason != ReasonTooManyMatches {
		t.Fatalf("%+v", res.Verdict)
	}
}

// counting detector wrapper is not possible, so measure with the cache's own miss counter.
func longText(i int) string {
	return fmt.Sprintf("message number %d: please look at order 12345 and also call 4111 1111 1111 1111 about it; padding %s", i, strings.Repeat("lorem ipsum ", 8))
}

func conversation(turns int) string {
	var msgs []string
	for i := 0; i < turns; i++ {
		msgs = append(msgs, fmt.Sprintf(`{"role":"user","content":%s}`, jstr(longText(i))))
		msgs = append(msgs, fmt.Sprintf(`{"role":"assistant","content":%s}`, jstr("sure, noted: "+longText(i+1000))))
	}
	return `{"model":"m","messages":[` + strings.Join(msgs, ",") + `]}`
}

// History growth: each turn resends everything. With the cache, the NUMBER of
// strings scanned per turn is constant (the new ones), not proportional to history.
func TestHistoryGrowthCostIsFlat(t *testing.T) {
	cache := NewCache(8 << 20)
	var d Doc
	p := DocParams{Tenant: "t", Ver: 1, Cache: cache}
	var scanned []int
	for turn := 1; turn <= 30; turn++ {
		out, res := inspectDoc(t, &d, conversation(turn), p)
		if strings.Contains(out, "4111 1111 1111 1111") {
			t.Fatal("history redaction failed on a cached turn")
		}
		scanned = append(scanned, res.ScannedBytes)
	}
	// Every later turn scans the NEW exchange plus a few bytes of per-message structure (the short
	// role strings, which are cheaper to rescan than to look up). That is a slope of a handful of
	// bytes per history message: not the ~400 bytes per message an uncached scan costs.
	for i := 2; i < len(scanned); i++ {
		if grow := scanned[i] - scanned[i-1]; grow > 16 {
			t.Fatalf("turn %d scanned %d more bytes than turn %d: cost is tracking the history: %v", i+1, grow, i, scanned)
		}
	}
	if last, second := scanned[len(scanned)-1], scanned[1]; last > 2*second {
		t.Fatalf("turn 30 scanned %d bytes vs %d at turn 2: not flat: %v", last, second, scanned)
	}
	// control: without a cache the cost IS proportional to the history
	_, r1 := inspectDoc(t, &d, conversation(2), DocParams{Tenant: "t", Ver: 1})
	_, r2 := inspectDoc(t, &d, conversation(30), DocParams{Tenant: "t", Ver: 1})
	if r2.ScannedBytes < 10*r1.ScannedBytes {
		t.Fatalf("control failed: uncached scans %d bytes vs %d", r1.ScannedBytes, r2.ScannedBytes)
	}
}

// Cached and uncached inspection must produce identical edits on a corpus.
func TestCachedDecisionsEqualUncachedDecisions(t *testing.T) {
	cache := NewCache(8 << 20)
	var d1, d2 Doc
	docs := []string{conversation(3), conversation(5), `{"m":"` + strings.Repeat("x", 70) + ` AKIAIOSFODNN7EXAMPLE ` + strings.Repeat("y", 70) + `"}`,
		`{"m":[` + `"` + strings.Repeat("4111 1111 1111 1111 ", 6) + `"` + `]}`}
	for round := 0; round < 3; round++ { // later rounds are served from the cache
		for _, doc := range docs {
			cached, _ := inspectDoc(t, &d1, doc, DocParams{Tenant: "t", Ver: 1, Cache: cache})
			plain, _ := inspectDoc(t, &d2, doc, DocParams{Tenant: "t", Ver: 1})
			if cached != plain {
				t.Fatalf("round %d: cached and uncached results differ\n cached %.200s\n plain  %.200s", round, cached, plain)
			}
		}
	}
	if h, _, _ := cache.Stats(); h == 0 {
		t.Fatal("the cache was never hit; the test proves nothing")
	}
}

func TestCacheIsolatesTenantsAndBundleVersions(t *testing.T) {
	cache := NewCache(1 << 20)
	text := []byte(strings.Repeat("x", 80))
	k := func(tenant string, ver uint32) Key { return cache.KeyFor(tenant, ver, DocText, text) }
	cache.Put(k("a", 1), []detect.Detection{{Class: detect.PCIPAN, Start: 1, End: 2, Conf: 90}})
	if _, ok := cache.Get(k("a", 1)); !ok {
		t.Fatal("miss on identical key")
	}
	if _, ok := cache.Get(k("b", 1)); ok {
		t.Fatal("tenant b read tenant a's entry")
	}
	if _, ok := cache.Get(k("a", 2)); ok {
		t.Fatal("a different detector bundle version must not hit")
	}
	if _, ok := cache.Get(cache.KeyFor("a", 1, DocArgs, text)); ok {
		t.Fatal("a different kind must not hit")
	}
}

func TestCacheEvictsWithinItsBudget(t *testing.T) {
	cache := NewCache(1 << 20)
	for i := 0; i < 200_000; i++ {
		txt := []byte(fmt.Sprintf("%0100d", i))
		cache.Put(cache.KeyFor("t", 1, DocText, txt), []detect.Detection{{Class: detect.PCIPAN}})
	}
	if _, _, b := cache.Stats(); b > 2<<20 {
		t.Fatalf("cache holds %d bytes against a 1 MiB budget", b)
	}
}

func TestPrimeMakesNextTurnAHit(t *testing.T) {
	cache := NewCache(1 << 20)
	reply := strings.Repeat("a perfectly ordinary assistant reply. ", 5)
	Prime(cache, "t", 1, DocText, []byte(reply))
	var d Doc
	doc := `{"messages":[{"role":"assistant","content":` + jstr(reply) + `}]}`
	_, res := inspectDoc(t, &d, doc, DocParams{Tenant: "t", Ver: 1, Cache: cache})
	if res.Hits == 0 {
		t.Fatalf("primed text was not a cache hit: %+v", res)
	}
}

func TestCleanFlagOnlyWhenNothingWasDetected(t *testing.T) {
	var d Doc
	_, r1 := inspectDoc(t, &d, `{"a":"hello world"}`, DocParams{})
	_, r2 := inspectDoc(t, &d, `{"a":"hello 4111111111111111"}`, DocParams{})
	if !r1.Clean || r2.Clean {
		t.Fatalf("clean flags: %v %v", r1.Clean, r2.Clean)
	}
}

func TestDocInspectorConcurrentUseWithSharedCache(t *testing.T) {
	cache := NewCache(4 << 20)
	var bad atomic.Int64
	done := make(chan struct{})
	for g := 0; g < 8; g++ {
		go func(g int) {
			defer func() { done <- struct{}{} }()
			var d Doc
			for i := 0; i < 300; i++ {
				out, _ := inspectDoc(t, &d, conversation(2+g%3), DocParams{Tenant: fmt.Sprint(g % 2), Ver: 1, Cache: cache})
				if bytes.Contains([]byte(out), []byte("4111 1111 1111 1111")) {
					bad.Add(1)
				}
			}
		}(g)
	}
	for g := 0; g < 8; g++ {
		<-done
	}
	if bad.Load() != 0 {
		t.Fatalf("%d documents leaked a card number under concurrency", bad.Load())
	}
}
