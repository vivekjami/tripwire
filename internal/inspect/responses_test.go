package inspect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/detect"
)

const panText = "4111 1111 1111 1111"

func newResp(mode Mode, tools func(string) bool) *ResponsesInspector {
	return NewResponses(Config{Mode: mode, MaxHold: 250 * time.Millisecond, ToolAllowed: tools,
		NewDecider: func(Kind) detect.Decider { return labelDecider(50) }}, labelDecider(50), "t", 1)
}

func rDelta(typ, item string, out, idx int, text string, seq int) []byte {
	return []byte(fmt.Sprintf(`{"type":%q,"item_id":%q,"output_index":%d,"content_index":%d,"delta":%s,"sequence_number":%d,"obfuscation":"abc123"}`, typ, item, out, idx, jstr(text), seq))
}

func rDone(typ, item string, text string, seq int) []byte {
	return []byte(fmt.Sprintf(`{"type":%q,"item_id":%q,"output_index":0,"content_index":0,"text":%s,"sequence_number":%d}`, typ, item, jstr(text), seq))
}

func rCompleted(text string, seq int) []byte {
	return []byte(fmt.Sprintf(`{"type":"response.completed","sequence_number":%d,"response":{"id":"resp_1","object":"response","status":"completed","output":[{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"output_text","text":%s}]}]}}`, seq, jstr(text)))
}

func runResp(t testing.TB, r *ResponsesInspector, events [][]byte) (outs []out, v Verdict) {
	t.Helper()
	emit := func(k EmitKind, d []byte) {
		o := out{kind: k}
		if k != Verbatim {
			o.data = append([]byte(nil), d...)
		}
		outs = append(outs, o)
	}
	for _, ev := range events {
		n := len(outs)
		v = r.Event(ev, nil, emit)
		for k := n; k < len(outs); k++ {
			if outs[k].kind == Verbatim {
				outs[k].data = append([]byte(nil), ev...)
			}
		}
		if v.Blocked || r.Done() {
			return
		}
	}
	v = r.Finish(emit)
	return
}

func respText(t testing.TB, outs []out) (deltas, done, completed string) {
	for _, o := range outs {
		var e struct {
			Type     string
			Delta    *string
			Text     *string
			Response struct {
				Output []struct{ Content []struct{ Text string } }
			}
		}
		if err := json.Unmarshal(o.data, &e); err != nil {
			t.Fatalf("event is not JSON: %v\n%s", err, o.data)
		}
		if e.Type == "response.output_text.delta" && e.Delta != nil {
			deltas += *e.Delta
		}
		if e.Type == "response.output_text.done" && e.Text != nil {
			done = *e.Text
		}
		for _, it := range e.Response.Output {
			for _, c := range it.Content {
				completed += c.Text
			}
		}
	}
	return
}

func TestResponsesUnchangedStreamIsVerbatim(t *testing.T) {
	events := [][]byte{
		[]byte(`{"type":"response.created","sequence_number":0,"response":{"id":"resp_1","status":"in_progress"}}`),
		rDelta("response.output_text.delta", "msg_1", 0, 0, "Hello, ", 1), rDelta("response.output_text.delta", "msg_1", 0, 0, "world.", 2),
		rDone("response.output_text.done", "msg_1", "Hello, world.", 3), rCompleted("Hello, world.", 4),
	}
	outs, v := runResp(t, newResp(EmptyDelta, nil), events)
	if v.Blocked || len(outs) != len(events) {
		t.Fatalf("%+v %d", v, len(outs))
	}
	for i, o := range outs {
		if o.kind != Verbatim || !bytes.Equal(o.data, events[i]) {
			t.Errorf("event %d altered (kind %v): %s", i, o.kind, o.data)
		}
	}
}

// The central leak scenario: deltas are redacted, but the .done and completed
// events carry the full original text. They must be redacted too.
func TestResponsesDoneAndCompletedEventsAreRedactedToo(t *testing.T) {
	full := "Your card is " + panText + " and key AKIAIOSFODNN7EXAMPLE."
	events := [][]byte{
		rDelta("response.output_text.delta", "msg_1", 0, 0, "Your card is 4111 11", 1),
		rDelta("response.output_text.delta", "msg_1", 0, 0, "11 1111 1111 and key AKIAIOSF", 2),
		rDelta("response.output_text.delta", "msg_1", 0, 0, "ODNN7EXAMPLE.", 3),
		rDone("response.output_text.done", "msg_1", full, 4),
		rCompleted(full, 5),
	}
	outs, v := runResp(t, newResp(EmptyDelta, nil), events)
	if v.Blocked {
		t.Fatal(v)
	}
	want := "Your card is [REDACTED:PCI.PAN] and key [REDACTED:SECRET.AWS_ACCESS_KEY]."
	d, dn, c := respText(t, outs)
	if d != want || dn != want || c != want {
		t.Fatalf("deltas=%q\n done=%q\n completed=%q\n want=%q", d, dn, c, want)
	}
	for i, o := range outs {
		if bytes.Contains(o.data, []byte("4111")) || bytes.Contains(o.data, []byte("AKIA")) {
			t.Fatalf("event %d leaks: %s", i, o.data)
		}
	}
	if !bytes.Contains(outs[0].data, []byte(`"obfuscation":"abc123"`)) {
		t.Fatalf("obfuscation padding must be preserved: %s", outs[0].data)
	}
}

func TestResponsesHeldTailIsReleasedBeforeTheDoneEvent(t *testing.T) {
	events := [][]byte{
		rDelta("response.output_text.delta", "msg_1", 0, 0, "total 4111 1111 11", 1),
		rDone("response.output_text.done", "msg_1", "total 4111 1111 11", 2),
	}
	outs, _ := runResp(t, newResp(EmptyDelta, nil), events)
	if len(outs) != 3 || outs[1].kind != Synthesized || outs[2].kind != Verbatim {
		t.Fatalf("%d events: %+v", len(outs), outs)
	}
	d, _, _ := respText(t, outs)
	if d != "total 4111 1111 11" {
		t.Fatalf("the held tail never reached a delta: %q", d)
	}
	if !bytes.Contains(outs[1].data, []byte(`"item_id":"msg_1"`)) || !bytes.Contains(outs[1].data, []byte(`"type":"response.output_text.delta"`)) {
		t.Fatalf("synthesized event must be a copy of the delta event: %s", outs[1].data)
	}
}

func TestResponsesEventLevelChunkInvariance(t *testing.T) {
	text := "id 4111-1111-1111-1111 ok, key AKIAIOSFODNN7EXAMPLE and \"quoted\" é"
	want := oracle(text)
	b := []byte(text)
	for c1 := 0; c1 <= len(b); c1++ {
		for c2 := c1; c2 <= len(b); c2 += 3 {
			var events [][]byte
			seq := 0
			for _, p := range [][]byte{b[:c1], b[c1:c2], b[c2:]} {
				if len(p) == 0 {
					continue
				}
				if !utf8Boundary(p) {
					events = nil
					break
				}
				seq++
				events = append(events, rDelta("response.output_text.delta", "m", 0, 0, string(p), seq))
			}
			if events == nil {
				continue
			}
			events = append(events, rDone("response.output_text.done", "m", text, seq+1), rCompleted(text, seq+2))
			outs, v := runResp(t, newResp(EmptyDelta, nil), events)
			if v.Blocked {
				t.Fatal(v)
			}
			d, dn, c := respText(t, outs)
			if d != want || dn != want || c != want {
				t.Fatalf("cuts %d,%d:\n deltas %q\n done   %q\n compl  %q\n want   %q", c1, c2, d, dn, c, want)
			}
		}
	}
}

func TestResponsesFunctionCallArgumentsKeepValidJSON(t *testing.T) {
	args := `{"card":4111111111111111,"n":1}`
	for cut := 0; cut <= len(args); cut++ {
		events := [][]byte{
			[]byte(`{"type":"response.output_item.added","sequence_number":1,"output_index":0,"item":{"id":"fc_1","type":"function_call","name":"pay","arguments":""}}`),
			rDelta("response.function_call_arguments.delta", "fc_1", 0, 0, args[:cut], 2),
			rDelta("response.function_call_arguments.delta", "fc_1", 0, 0, args[cut:], 3),
			[]byte(fmt.Sprintf(`{"type":"response.function_call_arguments.done","sequence_number":4,"item_id":"fc_1","output_index":0,"arguments":%s}`, jstr(args))),
		}
		outs, v := runResp(t, newResp(EmptyDelta, func(string) bool { return true }), events)
		if v.Blocked {
			t.Fatal(v)
		}
		var got strings.Builder
		var doneArgs string
		for _, o := range outs {
			var e struct {
				Type      string
				Delta     string
				Arguments string
			}
			_ = json.Unmarshal(o.data, &e)
			if e.Type == "response.function_call_arguments.delta" {
				got.WriteString(e.Delta)
			}
			if e.Type == "response.function_call_arguments.done" {
				doneArgs = e.Arguments
			}
		}
		const want = `{"card":"[REDACTED:PCI.PAN]","n":1}`
		if got.String() != want || doneArgs != want || !json.Valid([]byte(got.String())) {
			t.Fatalf("cut %d: deltas %q done %q", cut, got.String(), doneArgs)
		}
	}
}

func TestResponsesToolScopeAtItemAdded(t *testing.T) {
	ev := []byte(`{"type":"response.output_item.added","sequence_number":1,"output_index":0,"item":{"id":"fc_1","type":"function_call","name":"rm_rf","arguments":""}}`)
	_, v := runResp(t, newResp(EmptyDelta, func(n string) bool { return n == "get_weather" }), [][]byte{ev})
	if !v.Blocked || v.Reason != ReasonToolNotAllowed || v.Tool != "rm_rf" {
		t.Fatalf("%+v", v)
	}
}

func TestResponsesUnknownEventTypesAreScannedGenerically(t *testing.T) {
	ev := []byte(`{"type":"response.some_future_event","sequence_number":9,"payload":{"note":"card 4111 1111 1111 1111","nested":["AKIAIOSFODNN7EXAMPLE"]}}`)
	outs, v := runResp(t, newResp(EmptyDelta, nil), [][]byte{ev})
	if v.Blocked || len(outs) < 1 || bytes.Contains(outs[0].data, []byte("4111")) || bytes.Contains(outs[0].data, []byte("AKIA")) {
		t.Fatalf("%+v %+v", v, outs)
	}
	if !json.Valid(outs[0].data) {
		t.Fatalf("invalid JSON: %s", outs[0].data)
	}
}

func TestResponsesBlockAndAbortEvent(t *testing.T) {
	r := NewResponses(Config{NewDecider: func(Kind) detect.Decider {
		return detect.DeciderFunc(func(detect.Detection) detect.Decision { return detect.Decision{Action: detect.Block} })
	}}, detect.DeciderFunc(func(detect.Detection) detect.Decision { return detect.Decision{Action: detect.Block} }), "t", 1)
	events := [][]byte{
		[]byte(`{"type":"response.created","sequence_number":0,"response":{"id":"resp_9"}}`),
		rDelta("response.output_text.delta", "m", 0, 0, "key AKIAIOSFODNN7EXAMPLE then", 1),
	}
	_, v := runResp(t, r, events)
	if !v.Blocked || v.Reason != ReasonPolicy {
		t.Fatalf("%+v", v)
	}
	var got []byte
	r.AbortEvents(func(_ EmitKind, d []byte) { got = append([]byte(nil), d...) })
	var e struct {
		Type     string
		Seq      int `json:"sequence_number"`
		Response struct {
			ID    string
			Error struct{ Code string }
		}
	}
	if err := json.Unmarshal(got, &e); err != nil || e.Type != "response.failed" || e.Response.ID != "resp_9" || e.Response.Error.Code != "tripwire_blocked" || e.Seq != 2 {
		t.Fatalf("%v %s", err, got)
	}
}

func TestResponsesEventsAreNotAlteredWhenNothingIsDetected(t *testing.T) {
	ev := rDelta("response.refusal.delta", "m", 0, 0, "I can't help with that.", 3)
	outs, _ := runResp(t, newResp(EmptyDelta, nil), [][]byte{ev})
	if outs[0].kind != Verbatim {
		t.Fatalf("%+v", outs[0])
	}
}

func TestResponsesSplitSurrogateBeforeRedactionIsDeliveredWhole(t *testing.T) {
	d := "response.output_text.delta"
	events := [][]byte{
		rDelta(d, "msg_1", 0, 0, "join ", 1),
		[]byte(`{"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":"\ud83d","sequence_number":2,"obfuscation":"abc"}`),
		[]byte(`{"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":"\ude00","sequence_number":3,"obfuscation":"abc"}`),
		rDelta(d, "msg_1", 0, 0, "5214407509947527", 4), rDelta(d, "msg_1", 0, 0, " be", 5),
		rDone("response.output_text.done", "msg_1", "join \U0001F6005214407509947527 be", 6), rCompleted("join \U0001F6005214407509947527 be", 7),
	}
	outs, v := runResp(t, newResp(EmptyDelta, nil), events)
	if v.Blocked {
		t.Fatal(v)
	}
	deltas, done, completed := respText(t, outs)
	want := "join \U0001F600[REDACTED:PCI.PAN] be"
	if deltas != want || done != want || completed != want {
		t.Fatalf("\ndeltas    %q\ndone      %q\ncompleted %q\nwant      %q", deltas, done, completed, want)
	}
	for _, o := range outs {
		if bytes.Contains(o.data, []byte(`"delta":"\ud83d"`)) {
			t.Fatalf("a lone high surrogate was forwarded: %s", o.data)
		}
	}
}

// A delta whose string carries a lone surrogate escape (half of a pair split across events)
// must still go through the hold-back stream: a card number straddling such events was
// once skipped because the field walker rejected the lone surrogate and the event fell
// back to whole-document inspection with no carried state.
func TestResponsesDeltaWithLoneSurrogateStillFeedsTheHoldBackStream(t *testing.T) {
	d := "response.output_text.delta"
	mk := func(seq int, s string) []byte {
		return []byte(fmt.Sprintf(`{"type":%q,"item_id":"msg_1","output_index":0,"content_index":0,"delta":"%s","sequence_number":%d}`, d, s, seq))
	}
	events := [][]byte{mk(1, `card 4111 11`), mk(2, `11 1111 1111\ud83d`), mk(3, `\ude00 ok`)}
	outs, v := runResp(t, newResp(EmptyDelta, nil), events)
	if v.Blocked {
		t.Fatal(v)
	}
	var sb strings.Builder
	for _, o := range outs {
		sb.Write(o.data)
	}
	got := sb.String()
	if strings.Contains(got, "4111") || strings.Contains(got, "1111 1") {
		t.Fatalf("card digits leaked past a surrogate-carrying event: %s", got)
	}
	deltas, _, _ := respText(t, outs)
	if deltas != "card [REDACTED:PCI.PAN]\U0001F600 ok" {
		t.Fatalf("client text %q", deltas)
	}
}
