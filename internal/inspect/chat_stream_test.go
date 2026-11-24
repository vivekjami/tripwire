package inspect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/jsonscan"
)

func labelDecider(minConf uint8) detect.Decider {
	return detect.DeciderFunc(func(d detect.Detection) detect.Decision {
		if d.Conf >= minConf {
			return detect.Decision{Action: detect.Redact}
		}
		return detect.Decision{Action: detect.Pass}
	})
}

func newInsp(mode Mode, tools func(string) bool) *ChatInspector {
	return New(Config{Mode: mode, MaxHold: 250 * time.Millisecond, ToolAllowed: tools,
		NewDecider: func(Kind) detect.Decider { return labelDecider(50) }})
}

// event builders --------------------------------------------------------------------------------------

func jstr(s string) string { b, _ := json.Marshal(s); return string(b) }

func contentEvent(choice int, text string) []byte {
	return []byte(fmt.Sprintf(`{"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":%d,"delta":{"content":%s},"finish_reason":null}]}`, choice, jstr(text)))
}

func finishEvent(choice int, reason string) []byte {
	return []byte(fmt.Sprintf(`{"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":%d,"delta":{},"finish_reason":%q}]}`, choice, reason))
}

func toolEvent(choice, tool int, name, args string, withID bool) []byte {
	fn := fmt.Sprintf(`"arguments":%s`, jstr(args))
	if name != "" {
		fn = fmt.Sprintf(`"name":%s,`, jstr(name)) + fn
	}
	id := ""
	if withID {
		id = `"id":"call_1","type":"function",`
	}
	return []byte(fmt.Sprintf(`{"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":%d,"delta":{"tool_calls":[{%s"index":%d,"function":{%s}}]},"finish_reason":null}]}`, choice, id, tool, fn))
}

// harness -----------------------------------------------------------------------------------------------

type out struct {
	kind EmitKind
	data []byte
}

func run(t testing.TB, c *ChatInspector, events [][]byte) (outs []out, v Verdict) {
	t.Helper()
	var sc jsonscan.Scanner
	lim := jsonscan.DefaultLimits()
	lim.AllowLoneSurrogates = true
	sc.Init(lim)
	emit := func(k EmitKind, d []byte) {
		o := out{kind: k}
		if k != Verbatim {
			o.data = append([]byte(nil), d...)
		}
		outs = append(outs, o)
	}
	for i, ev := range events {
		if _, err := sc.Scan(ev); err != nil {
			t.Fatalf("event %d is not valid JSON: %v\n%s", i, err, ev)
		}
		n := len(outs)
		v = c.Event(ev, sc.Locs, emit)
		for k := n; k < len(outs); k++ { // resolve Verbatim to the original bytes
			if outs[k].kind == Verbatim {
				outs[k].data = append([]byte(nil), ev...)
			}
		}
		if v.Blocked {
			return
		}
	}
	v = c.Finish(emit)
	return
}

type chunk struct {
	Choices []struct {
		Index int `json:"index"`
		Delta struct {
			Content   *string `json:"content"`
			Refusal   *string `json:"refusal"`
			ToolCalls []struct {
				Index    int `json:"index"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
}

// clientView reconstructs what an SDK would: per-choice content, plus the order of finish events.
func clientView(t testing.TB, outs []out) (content map[int]string, args map[[2]int]string, order []string) {
	t.Helper()
	content, args = map[int]string{}, map[[2]int]string{}
	for i, o := range outs {
		var c chunk
		if err := json.Unmarshal(o.data, &c); err != nil {
			t.Fatalf("emitted event %d is not valid JSON: %v\n%s", i, err, o.data)
		}
		for _, ch := range c.Choices {
			if ch.Delta.Content != nil {
				content[ch.Index] += *ch.Delta.Content
			}
			for _, tc := range ch.Delta.ToolCalls {
				args[[2]int{ch.Index, tc.Index}] += tc.Function.Arguments
			}
			if ch.FinishReason != nil {
				order = append(order, fmt.Sprintf("finish:%d@%d", ch.Index, i))
			}
		}
	}
	return
}

// oracle: whole-text detection and redaction with the same decider as the inspector.
func oracle(text string) string {
	var d detect.Detector
	dets := d.Detect([]byte(text))
	var sb strings.Builder
	cur := 0
	for _, x := range dets {
		sb.WriteString(text[cur:x.Start])
		if x.Conf >= 50 {
			sb.WriteString("[REDACTED:" + x.Class.String() + "]")
		} else {
			sb.WriteString(text[x.Start:x.End])
		}
		cur = x.End
	}
	sb.WriteString(text[cur:])
	return sb.String()
}

// tests ---------------------------------------------------------------------------------------------------

func TestUnchangedStreamIsForwardedVerbatim(t *testing.T) {
	events := [][]byte{contentEvent(0, "Hello"), contentEvent(0, ", wörld "), contentEvent(0, `quote " and \ and`+"\n"), finishEvent(0, "stop")}
	outs, v := run(t, newInsp(EmptyDelta, nil), events)
	if v.Blocked || len(outs) != len(events) {
		t.Fatalf("%+v %d outputs", v, len(outs))
	}
	for i, o := range outs {
		if o.kind != Verbatim || !bytes.Equal(o.data, events[i]) {
			t.Errorf("event %d was altered: kind=%v\n got  %s\n want %s", i, o.kind, o.data, events[i])
		}
	}
}

func TestSplitPANIsRedactedAndEventCountPreserved(t *testing.T) {
	events := [][]byte{
		contentEvent(0, "Your card is 4111 11"), contentEvent(0, "11 1111 1111"), contentEvent(0, " thanks."), finishEvent(0, "stop"),
	}
	outs, v := run(t, newInsp(EmptyDelta, nil), events)
	if v.Blocked {
		t.Fatal(v)
	}
	content, _, _ := clientView(t, outs)
	if want := "Your card is [REDACTED:PCI.PAN] thanks."; content[0] != want {
		t.Fatalf("client sees %q, want %q", content[0], want)
	}
	if len(outs) != len(events) { // empty-delta: one event out per event in; nothing needed synthesizing
		t.Fatalf("%d events out for %d in", len(outs), len(events))
	}
	// the held event is forwarded with an EMPTY delta, not dropped
	var c chunk
	_ = json.Unmarshal(outs[1].data, &c)
	if outs[1].kind != Rewritten || c.Choices[0].Delta.Content == nil || *c.Choices[0].Delta.Content != "" {
		t.Fatalf("held event: kind=%v %s", outs[1].kind, outs[1].data)
	}
	for _, o := range outs {
		if bytes.Contains(o.data, []byte("4111")) || bytes.Contains(o.data, []byte("1111")) {
			t.Fatalf("a digit of the card number reached the client: %s", o.data)
		}
	}
}

func TestRewrittenEventsKeepEverythingElse(t *testing.T) {
	ev := []byte(`{"id":"x","object":"chat.completion.chunk","created":1,"model":"m","system_fingerprint":"fp","extra":{"keep":[1,2,3]},"choices":[{"index":0,"delta":{"role":"assistant","content":"card AKIAIOSFODNN7EXAMPLE end"},"logprobs":null,"finish_reason":null}],"usage":null}`)
	outs, _ := run(t, newInsp(EmptyDelta, nil), [][]byte{ev})
	got := string(outs[0].data)
	want := strings.Replace(string(ev), "AKIAIOSFODNN7EXAMPLE", "[REDACTED:SECRET.AWS_ACCESS_KEY]", 1)
	if got != want {
		t.Fatalf("splice changed more than the text:\n got  %s\n want %s", got, want)
	}
}

// For EVERY split of a text into two/three events, the client's reconstruction equals the oracle.
func TestEventLevelChunkInvariance(t *testing.T) {
	texts := []string{
		"card 4111 1111 1111 1111 thanks",
		"key AKIAIOSFODNN7EXAMPLE then 4111-1111-1111-1111.",
		"Quote: \"4111111111111111\"\nline2 \\ back é€😀 4111111111111111",
		"iban GB82 WEST 1234 5698 7654 32 and ssn 123-45-6789 ok",
		"-----BEGIN PRIVATE KEY-----\nMIIE\nabc\n-----END PRIVATE KEY----- tail",
		"nothing sensitive here, 12 apples and 345 pears",
		"ends mid-candidate 4111 1111 11",
	}
	for _, text := range texts {
		want := oracle(text)
		b := []byte(text)
		n := 0
		for c1 := 0; c1 <= len(b); c1++ {
			for c2 := c1; c2 <= len(b); c2 += 1 + len(b)/12 {
				parts := [][]byte{b[:c1], b[c1:c2], b[c2:]}
				var events [][]byte
				for _, p := range parts {
					if len(p) > 0 && utf8Boundary(p) {
						events = append(events, contentEvent(0, string(p)))
					}
				}
				if len(events) != countNonEmpty(parts) {
					continue // a cut inside a multi-byte character cannot be expressed as valid JSON text
				}
				events = append(events, finishEvent(0, "stop"))
				outs, v := run(t, newInsp(EmptyDelta, nil), events)
				if v.Blocked {
					t.Fatalf("blocked: %+v", v)
				}
				content, _, order := clientView(t, outs)
				if content[0] != want {
					t.Fatalf("text %q split at %d,%d:\n client %q\n oracle %q", text, c1, c2, content[0], want)
				}
				if len(order) != 1 || !strings.HasPrefix(order[0], "finish:0@") || !strings.HasSuffix(order[0], fmt.Sprintf("@%d", len(outs)-1)) {
					t.Fatalf("the finish event must be last: %v of %d", order, len(outs))
				}
				n++
			}
		}
		if n == 0 {
			t.Fatalf("no splits tested for %q", text)
		}
	}
}

func utf8Boundary(p []byte) bool { return strings.ToValidUTF8(string(p), "\x00") == string(p) }
func countNonEmpty(parts [][]byte) (n int) {
	for _, p := range parts {
		if len(p) > 0 {
			n++
		}
	}
	return
}

func TestFinishFlushesHeldTextBeforeTheTerminalEvent(t *testing.T) {
	events := [][]byte{contentEvent(0, "total 4111 1111 1111"), finishEvent(0, "stop")}
	outs, _ := run(t, newInsp(EmptyDelta, nil), events)
	// the held "4111 1111 1111" is evaluated on flush (not a valid PAN) and released in a
	// synthesized event BEFORE the finish event
	if len(outs) != 3 || outs[1].kind != Synthesized || outs[2].kind != Verbatim {
		t.Fatalf("%d outputs: %+v", len(outs), outs)
	}
	content, _, _ := clientView(t, outs)
	if content[0] != "total 4111 1111 1111" {
		t.Fatalf("%q", content[0])
	}
}

func TestTrailingHeldTextIsFlushedAtDone(t *testing.T) {
	outs, _ := run(t, newInsp(EmptyDelta, nil), [][]byte{contentEvent(0, "id 4111 1111 1111 1111")}) // no finish_reason: [DONE] only
	content, _, _ := clientView(t, outs)
	if content[0] != "id [REDACTED:PCI.PAN]" {
		t.Fatalf("%q", content[0])
	}
}

func TestMultipleChoicesAreIndependentAndUseTheirIndexField(t *testing.T) {
	events := [][]byte{
		contentEvent(0, "A 4111 1111 "), contentEvent(1, "B 5555 5555 "), contentEvent(0, "1111 1111 x"), contentEvent(1, "5555 4444 y"),
		finishEvent(1, "stop"), finishEvent(0, "stop"),
	}
	outs, v := run(t, newInsp(EmptyDelta, nil), events)
	if v.Blocked {
		t.Fatal(v)
	}
	content, _, _ := clientView(t, outs)
	if content[0] != "A [REDACTED:PCI.PAN] x" || content[1] != "B [REDACTED:PCI.PAN] y" {
		t.Fatalf("%q / %q", content[0], content[1])
	}
}

func TestPolicyBlockStopsTheStream(t *testing.T) {
	c := New(Config{NewDecider: func(Kind) detect.Decider {
		return detect.DeciderFunc(func(d detect.Detection) detect.Decision { return detect.Decision{Action: detect.Block} })
	}})
	events := [][]byte{contentEvent(0, "ok so far "), contentEvent(0, "key AKIAIOSFODNN7EXAMPLE and"), contentEvent(0, " never sent")}
	outs, v := run(t, c, events)
	if !v.Blocked || v.Reason != ReasonPolicy || v.Class != detect.SecretAWSAccessKey {
		t.Fatalf("%+v", v)
	}
	for _, o := range outs {
		if bytes.Contains(o.data, []byte("AKIA")) || bytes.Contains(o.data, []byte("never sent")) {
			t.Fatalf("output after/at the block: %s", o.data)
		}
	}
	if len(outs) != 1 { // only the first event went out
		t.Fatalf("%d outputs", len(outs))
	}
}

func TestElideDropsOnlyPureHeldTextEvents(t *testing.T) {
	events := [][]byte{contentEvent(0, "4111 11"), contentEvent(0, "11 1111 1111 now"), finishEvent(0, "stop")}
	outs, _ := run(t, newInsp(Elide, nil), events)
	content, _, _ := clientView(t, outs)
	if content[0] != "[REDACTED:PCI.PAN] now" {
		t.Fatalf("%q", content[0])
	}
	if len(outs) != 2 { // the first (entirely held) event is dropped; the second carries the released text
		t.Fatalf("%d events out: %+v", len(outs), outs)
	}
	// an event with extra information is NOT elided even when its text is held
	ev := []byte(`{"id":"x","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"pay 4111 11"},"finish_reason":null}]}`)
	outs, _ = run(t, newInsp(Elide, nil), [][]byte{ev, contentEvent(0, "11 1111 1111 now"), finishEvent(0, "stop")})
	if len(outs) != 3 {
		t.Fatalf("an event carrying role information must survive elision: %d outputs", len(outs))
	}
}

func TestMaxHoldResolvesAStalledSecretAndNeverReleasesAStalledNumber(t *testing.T) {
	for _, c := range []struct {
		name, text, held string
		releases         bool
		wantAfter        string
	}{
		{"secret", "key AKIAIOSFO", "key ", true, "[REDACTED:SECRET.AWS_ACCESS_KEY]"},
		{"number", "pay 4111 1111 11", "pay ", false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			now := time.Unix(1000, 0)
			insp := New(Config{MaxHold: 250 * time.Millisecond, Now: func() time.Time { return now },
				NewDecider: func(Kind) detect.Decider { return labelDecider(50) }})
			outs, _ := runNoFinish(t, insp, [][]byte{contentEvent(0, c.text)})
			content, _, _ := clientView(t, outs)
			if content[0] != c.held {
				t.Fatalf("the candidate must be held: %q", content[0])
			}
			var got []out
			emit := func(k EmitKind, d []byte) { got = append(got, out{k, append([]byte(nil), d...)}) }
			now = now.Add(100 * time.Millisecond)
			insp.Expire(emit)
			if len(got) != 0 {
				t.Fatal("released before max_hold")
			}
			if _, ok := insp.HeldSince(); !ok {
				t.Fatal("HeldSince must report the held candidate")
			}
			now = now.Add(200 * time.Millisecond)
			insp.Expire(emit)
			if !c.releases {
				if len(got) != 0 {
					t.Fatalf("the timer released a live number: %+v", got)
				}
				if _, ok := insp.HeldSince(); !ok {
					t.Fatal("a live number must stay held")
				}
				return
			}
			if len(got) != 1 || got[0].kind != Synthesized {
				t.Fatalf("%+v", got)
			}
			content2, _, _ := clientView(t, got)
			if content2[0] != c.wantAfter {
				t.Fatalf("%q", content2[0])
			}
			if _, ok := insp.HeldSince(); ok {
				t.Fatal("nothing should be held after expiry")
			}
		})
	}
}

func runNoFinish(t testing.TB, c *ChatInspector, events [][]byte) ([]out, Verdict) {
	var sc jsonscan.Scanner
	lim := jsonscan.DefaultLimits()
	lim.AllowLoneSurrogates = true
	sc.Init(lim)
	var outs []out
	var v Verdict
	for _, ev := range events {
		if _, err := sc.Scan(ev); err != nil {
			t.Fatal(err)
		}
		v = c.Event(ev, sc.Locs, func(k EmitKind, d []byte) {
			if k == Verbatim {
				d = ev
			}
			outs = append(outs, out{k, append([]byte(nil), d...)})
		})
	}
	return outs, v
}

// A surrogate pair split across two events is delivered whole in the second one. The
// alternative (forwarding the first event verbatim) leaves the client with a lone high
// surrogate whenever the second event is rewritten, which a strict eval found (AMD-027).
func TestSplitSurrogatePairAcrossEventsIsDeliveredWhole(t *testing.T) {
	e1 := []byte(`{"id":"x","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"a\ud83d"},"finish_reason":null}]}`)
	e2 := []byte(`{"id":"x","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"\ude00b 4111 1111 1111 1111"},"finish_reason":null}]}`)
	for name, second := range map[string][]byte{"rewritten": e2, "unchanged": bytes.Replace(e2, []byte(" 4111 1111 1111 1111"), nil, 1)} {
		outs, v := run(t, newInsp(EmptyDelta, nil), [][]byte{e1, second, finishEvent(0, "stop")})
		if v.Blocked || len(outs) < 3 {
			t.Fatalf("%s: %+v %d", name, v, len(outs))
		}
		content, _, _ := clientView(t, outs)
		want := "a\U0001F600b"
		if name == "rewritten" {
			want += " [REDACTED:PCI.PAN]"
		}
		if content[0] != want {
			t.Fatalf("%s: client text %q, want %q", name, content[0], want)
		}
		if strings.ContainsRune(content[0], '\uFFFD') {
			t.Fatalf("%s: a replacement character reached the client", name)
		}
	}
}

func TestInspectorZeroAllocsOnProseEvents(t *testing.T) {
	c := newInsp(EmptyDelta, nil)
	var sc jsonscan.Scanner
	lim := jsonscan.DefaultLimits()
	lim.AllowLoneSurrogates = true
	sc.Init(lim)
	ev := contentEvent(0, " the quick brown fox jumps")
	emit := func(EmitKind, []byte) {}
	for i := 0; i < 20; i++ {
		_, _ = sc.Scan(ev)
		c.Event(ev, sc.Locs, emit)
	}
	n := testing.AllocsPerRun(500, func() {
		_, _ = sc.Scan(ev)
		c.Event(ev, sc.Locs, emit)
	})
	if n != 0 {
		t.Fatalf("a prose event allocates %.1f times in the inspector", n)
	}
}

// Randomized: arbitrary text split into arbitrary events.
func TestRandomEventSplitsMatchTheOracle(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	pieces := []string{"card ", "4111 1111 1111 1111", " ", "AKIAIOSFODNN7EXAMPLE", "\n", "hello \"w\" ", "é", "😀", "ssn 123-45-6789", "GB82WEST12345698765432", "x", "-", "4111", " 1111"}
	for n := 0; n < 3000; n++ {
		var sb strings.Builder
		for k := 0; k < 2+r.IntN(8); k++ {
			sb.WriteString(pieces[r.IntN(len(pieces))])
		}
		text := sb.String()
		b := []byte(text)
		var events [][]byte
		prev := 0
		for prev < len(b) {
			step := 1 + r.IntN(12)
			end := min(prev+step, len(b))
			for end < len(b) && !utf8Boundary(b[prev:end]) {
				end++
			}
			events = append(events, contentEvent(0, string(b[prev:end])))
			prev = end
		}
		events = append(events, finishEvent(0, "stop"))
		outs, v := run(t, newInsp(EmptyDelta, nil), events)
		if v.Blocked {
			t.Fatal(v)
		}
		content, _, _ := clientView(t, outs)
		if want := oracle(text); content[0] != want {
			t.Fatalf("text %q\n client %q\n oracle %q", text, content[0], want)
		}
	}
}

// FuzzChatInspector: any text, split into events at fuzzer-chosen offsets, must
// reach the client exactly as the whole-text oracle redacts it, with the finish
// event last and every emitted event valid JSON.
func FuzzChatInspector(f *testing.F) {
	for _, s := range []string{"card 4111 1111 1111 1111 ok", "key AKIAIOSFODNN7EXAMPLE", "q \" \\ \n é 😀", "4111111111111111", "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----"} {
		f.Add(s, uint8(3), uint8(9))
	}
	f.Fuzz(func(t *testing.T, text string, a, b uint8) {
		if !strings.Contains(strings.ToValidUTF8(text, "\x00"), "\x00") && len(text) > 0 && strings.ToValidUTF8(text, "") == text {
			c1, c2 := int(a)%(len(text)+1), int(b)%(len(text)+1)
			if c1 > c2 {
				c1, c2 = c2, c1
			}
			var events [][]byte
			for _, p := range [][]byte{[]byte(text[:c1]), []byte(text[c1:c2]), []byte(text[c2:])} {
				if len(p) == 0 {
					continue
				}
				if !utf8Boundary(p) {
					return
				}
				events = append(events, contentEvent(0, string(p)))
			}
			events = append(events, finishEvent(0, "stop"))
			outs, v := run(t, newInsp(EmptyDelta, nil), events)
			if v.Blocked {
				t.Fatal(v)
			}
			content, _, order := clientView(t, outs)
			if want := oracle(text); content[0] != want {
				t.Fatalf("text %q cuts %d,%d\n client %q\n oracle %q", text, c1, c2, content[0], want)
			}
			if len(order) != 1 {
				t.Fatalf("finish events: %v", order)
			}
		}
	})
}
