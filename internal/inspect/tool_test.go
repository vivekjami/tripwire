package inspect

import (
	"encoding/json"
	"strings"
	"testing"
)

func argsOf(t testing.TB, outs []out, choice, tool int) string {
	_, args, _ := clientView(t, outs)
	return args[[2]int{choice, tool}]
}

// The arguments string is a JSON document inside a JSON string. Split it at
// every byte: the reassembled arguments must be valid JSON, contain no card
// number, and equal the expected redaction.
func TestToolArgumentsSplitAtEveryPosition(t *testing.T) {
	cases := []struct {
		args string
		want string
	}{
		{`{"card":"4111 1111 1111 1111","note":"hi"}`, `{"card":"[REDACTED:PCI.PAN]","note":"hi"}`},
		{`{"card":4111111111111111,"n":1}`, `{"card":"[REDACTED:PCI.PAN]","n":1}`}, // bare number: the placeholder must be quoted to keep the JSON valid
		{`{"k":"AKIAIOSFODNN7EXAMPLE","q":"say \"4111111111111111\" please"}`, `{"k":"[REDACTED:SECRET.AWS_ACCESS_KEY]","q":"say \"[REDACTED:PCI.PAN]\" please"}`},
		{`{"a":[4111111111111111,"4111 1111 1111 1111"]}`, `{"a":["[REDACTED:PCI.PAN]","[REDACTED:PCI.PAN]"]}`},
		{`{"plain":"nothing here","n":42}`, `{"plain":"nothing here","n":42}`},
	}
	for _, c := range cases {
		if !json.Valid([]byte(c.args)) || !json.Valid([]byte(c.want)) {
			t.Fatalf("fixture invalid: %s / %s", c.args, c.want)
		}
		for cut := 0; cut <= len(c.args); cut++ {
			events := [][]byte{toolEvent(0, 0, "get_data", c.args[:cut], true)}
			if cut < len(c.args) {
				events = append(events, toolEvent(0, 0, "", c.args[cut:], false))
			}
			events = append(events, finishEvent(0, "tool_calls"))
			outs, v := run(t, newInsp(EmptyDelta, nil), events)
			if v.Blocked {
				t.Fatalf("%s cut %d: %+v", c.args, cut, v)
			}
			got := argsOf(t, outs, 0, 0)
			if got != c.want {
				t.Fatalf("args %s split at %d:\n got  %s\n want %s", c.args, cut, got, c.want)
			}
			if !json.Valid([]byte(got)) {
				t.Fatalf("redaction broke the arguments' JSON: %s", got)
			}
		}
	}
}

func TestToolNameSplitAcrossEventsAndScope(t *testing.T) {
	allowed := func(n string) bool { return n == "get_weather" || n == "send_email" }
	// name arrives in two fragments, then the arguments
	events := [][]byte{
		toolEvent(0, 0, "get_", ``, true), toolEvent(0, 0, "weather", `{"city":`, false), toolEvent(0, 0, "", `"Paris"}`, false), finishEvent(0, "tool_calls"),
	}
	// (the second event repeats "name" as a continuation fragment, as split-name providers do)
	outs, v := run(t, newInsp(EmptyDelta, allowed), events)
	if v.Blocked {
		t.Fatalf("a name split across events must be accumulated before the scope check: %+v", v)
	}
	if got := argsOf(t, outs, 0, 0); got != `{"city":"Paris"}` {
		t.Fatalf("%q", got)
	}
}

func TestHallucinatedToolNameStopsBeforeAnyArguments(t *testing.T) {
	allowed := func(n string) bool { return n == "get_weather" }
	events := [][]byte{toolEvent(0, 0, "delete_everything", `{"confirm":`, true), toolEvent(0, 0, "", `true}`, false), finishEvent(0, "tool_calls")}
	outs, v := run(t, newInsp(EmptyDelta, allowed), events)
	if !v.Blocked || v.Reason != ReasonToolNotAllowed || v.Tool != "delete_everything" {
		t.Fatalf("%+v", v)
	}
	for _, o := range outs {
		if strings.Contains(string(o.data), "confirm") {
			t.Fatalf("arguments of a disallowed tool reached the client: %s", o.data)
		}
	}
	if len(outs) != 0 {
		t.Fatalf("nothing for the disallowed call may be emitted, got %d events", len(outs))
	}
}

func TestToolCallsOfTwoIndicesAreIndependent(t *testing.T) {
	events := [][]byte{
		toolEvent(0, 0, "get_weather", `{"c":"4111 11`, true), toolEvent(0, 1, "send_email", `{"to":"x@example.com","b":"AKIAIOSFO`, true),
		toolEvent(0, 0, "", `11 1111 1111"}`, false), toolEvent(0, 1, "", `DNN7EXAMPLE"}`, false), finishEvent(0, "tool_calls"),
	}
	outs, v := run(t, newInsp(EmptyDelta, nil), events)
	if v.Blocked {
		t.Fatal(v)
	}
	if got := argsOf(t, outs, 0, 0); got != `{"c":"[REDACTED:PCI.PAN]"}` {
		t.Fatalf("tool 0: %q", got)
	}
	if got := argsOf(t, outs, 0, 1); got != `{"to":"x@example.com","b":"[REDACTED:SECRET.AWS_ACCESS_KEY]"}` {
		t.Fatalf("tool 1: %q", got)
	}
}

func TestArgumentsEscapesSplitMidEscape(t *testing.T) {
	// the card number sits right after an escaped quote, and the split lands inside \" and inside \u escapes
	args := `{"s":"\"4111111111111111\" é \u00e9 \n"}`
	for cut := 0; cut <= len(args); cut++ {
		events := [][]byte{toolEvent(0, 0, "f", args[:cut], true)}
		if cut < len(args) {
			events = append(events, toolEvent(0, 0, "", args[cut:], false))
		}
		events = append(events, finishEvent(0, "tool_calls"))
		outs, v := run(t, newInsp(EmptyDelta, nil), events)
		if v.Blocked {
			t.Fatal(v)
		}
		if got := argsOf(t, outs, 0, 0); !strings.Contains(got, "REDACTED:PCI.PAN") || strings.Contains(got, "4111") || !json.Valid([]byte(got)) {
			t.Fatalf("cut %d: %q", cut, got)
		}
	}
}
