package inspect

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/vivekjami/tripwire/internal/groundtruth"
)

// escapedUnits renders UTF-16 code units as the body of a JSON string using \uXXXX for
// everything non-ASCII, so a surrogate pair can be cut between its halves.
func escapedUnits(u []uint16) string {
	var sb strings.Builder
	for _, c := range u {
		switch {
		case c == '"' || c == '\\':
			sb.WriteByte('\\')
			sb.WriteByte(byte(c))
		case c == '\n':
			sb.WriteString(`\n`)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&sb, `\u%04x`, c)
		default:
			sb.WriteByte(byte(c))
		}
	}
	return sb.String()
}

func splitUnits(text string, a, b uint8) [][]uint16 {
	u := utf16.Encode([]rune(text))
	c1, c2 := int(a)%(len(u)+1), int(b)%(len(u)+1)
	if c1 > c2 {
		c1, c2 = c2, c1
	}
	var parts [][]uint16
	for _, p := range [][]uint16{u[:c1], u[c1:c2], u[c2:]} {
		if len(p) > 0 {
			parts = append(parts, p)
		}
	}
	return parts
}

// clientUnits concatenates what the client receives in the given event field of each emitted
// event, decoding string literals the way a real client would (surrogate halves preserved).
func clientUnits(t testing.TB, outs []out, field string) string {
	var all []uint16
	for _, o := range outs {
		s := string(o.data)
		i := strings.Index(s, `"`+field+`":"`)
		if i < 0 || !strings.Contains(s, "output_text.delta") && field == "delta" {
			continue
		}
		rest := s[i+len(field)+4:]
		j := 0
		for j < len(rest) && rest[j] != '"' {
			if rest[j] == '\\' {
				j++
			}
			j++
		}
		u, err := groundtruth.DecodeJSONString([]byte(`"` + rest[:j] + `"`))
		if err != nil {
			t.Fatalf("emitted string does not decode: %v\n%s", err, o.data)
		}
		all = append(all, u...)
	}
	return groundtruth.UnitsToString(all)
}

// FuzzResponsesInspector: text cut anywhere in UTF-16 (including between the halves of a
// surrogate pair) must reach the client exactly as the whole-text oracle redacts it.
func FuzzResponsesInspector(f *testing.F) {
	for _, s := range []string{"card 4111 1111 1111 1111 ok", "x \U0001F600 4111111111111111 \U0001F642 y", "key AKIAIOSFODNN7EXAMPLE é", "\U0001F600\U0001F600"} {
		f.Add(s, uint8(3), uint8(9))
	}
	f.Fuzz(func(t *testing.T, text string, a, b uint8) {
		if text == "" || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
			return
		}
		var events [][]byte
		for i, p := range splitUnits(text, a, b) {
			events = append(events, []byte(fmt.Sprintf(`{"type":"response.output_text.delta","item_id":"m","output_index":0,"content_index":0,"delta":"%s","sequence_number":%d}`, escapedUnits(p), i+1)))
		}
		outs, v := runResp(t, newResp(EmptyDelta, nil), events)
		if v.Blocked {
			t.Fatal(v)
		}
		if got, want := clientUnits(t, outs, "delta"), oracle(text); got != want {
			t.Fatalf("text %q cuts %d,%d\n client %q\n oracle %q", text, a, b, got, want)
		}
	})
}

// FuzzChatSurrogateSplits is the same property for chat deltas.
func FuzzChatSurrogateSplits(f *testing.F) {
	for _, s := range []string{"card 4111 1111 1111 1111 ok", "x \U0001F600 4111111111111111 \U0001F642 y", "\U0001F600\U0001F600"} {
		f.Add(s, uint8(3), uint8(9))
	}
	f.Fuzz(func(t *testing.T, text string, a, b uint8) {
		if text == "" || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
			return
		}
		var events [][]byte
		for _, p := range splitUnits(text, a, b) {
			events = append(events, []byte(fmt.Sprintf(`{"id":"x","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"%s"},"finish_reason":null}]}`, escapedUnits(p))))
		}
		events = append(events, finishEvent(0, "stop"))
		outs, v := run(t, newInsp(EmptyDelta, nil), events)
		if v.Blocked {
			t.Fatal(v)
		}
		if got, want := clientUnits(t, outs, "content"), oracle(text); got != want {
			t.Fatalf("text %q cuts %d,%d\n client %q\n oracle %q", text, a, b, got, want)
		}
	})
}
