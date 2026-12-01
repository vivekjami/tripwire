package inspect

import (
	"bytes"
	"unicode"
	"unicode/utf8"

	"github.com/vivekjami/tripwire/internal/jsonscan"
)

// Application data (MCP tool arguments, a tool's structured result) differs from protocol text
// in two ways: a value means what its member name says ({"ssn": "123456789"}), and sensitive
// values are often JSON numbers ({"card": 4111111111111111}). Leaves lists every member of such
// a subtree so that Doc.Inspect can scan each value with its name as keyword context, scan
// integers, and scan the names themselves.

// Leaf is one value (or member name) of an application-data subtree.
type Leaf struct {
	Start, End int    // raw span in the document; strings and names include their quotes
	Context    []byte // the member name that gives the value its meaning (nil at the top level and for names)
	Number     bool   // an integer literal
	IsName     bool   // the span is a member name
}

// maxLeafDepth matches the scanner's nesting limit.
const maxLeafDepth = 64

// AppendLeaves appends the leaves of v, a span of an already validated document, in document order.
func AppendLeaves(dst []Leaf, doc []byte, v jsonscan.Span) []Leaf {
	return appendLeaves(dst, doc, v, nil, 0)
}

func appendLeaves(dst []Leaf, doc []byte, v jsonscan.Span, context []byte, depth int) []Leaf {
	if depth > maxLeafDepth {
		return dst
	}
	switch v.Kind {
	case jsonscan.String:
		return append(dst, Leaf{Start: v.Start, End: v.End, Context: context})
	case jsonscan.Number:
		for _, c := range doc[v.Start:v.End] {
			if c == '.' || c == 'e' || c == 'E' {
				return dst // not an integer: no class is written that way
			}
		}
		return append(dst, Leaf{Start: v.Start, End: v.End, Context: context, Number: true})
	case jsonscan.Object:
		jsonscan.Fields(doc, v, func(f jsonscan.Field) bool {
			at := cap(doc) - cap(f.Key) // f.Key aliases doc: its offset
			name := jsonscan.Span{Start: at - 1, End: at + len(f.Key) + 1, Kind: jsonscan.String}
			dst = append(dst, Leaf{Start: name.Start, End: name.End, IsName: true})
			decoded, _ := jsonscan.StringValue(doc, name)
			dst = appendLeaves(dst, doc, f.Value, nameWords(decoded), depth+1)
			return true
		})
	case jsonscan.Array:
		jsonscan.Elems(doc, v, func(_ int, e jsonscan.Span) bool {
			dst = appendLeaves(dst, doc, e, context, depth+1) // elements keep the array's name
			return true
		})
	}
	return dst
}

// nameWords turns a member name into the words keyword matching looks for: "cardNumber" and
// "card_number" both contain the word "card".
func nameWords(name string) []byte {
	if len(name) > 64 {
		name = name[len(name)-64:]
		for len(name) > 0 && !utf8.RuneStart(name[0]) {
			name = name[1:]
		}
	}
	var b bytes.Buffer
	lower := false
	for _, r := range name {
		if lower && unicode.IsUpper(r) {
			b.WriteByte(' ')
		}
		lower = unicode.IsLower(r)
		b.WriteRune(r)
	}
	return b.Bytes()
}
