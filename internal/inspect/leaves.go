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

// leafFrame is one open object or array while walking.
type leafFrame struct {
	object  bool
	wantKey bool   // object: the next string is a member name
	context []byte // object: the current member's name; array: the name the array stands under
}

// AppendLeaves appends the leaves of v, a span of an already validated document, in document
// order. It is a single pass over the bytes: the cost does not depend on how deeply v nests.
func AppendLeaves(dst []Leaf, doc []byte, v jsonscan.Span) []Leaf {
	var stack []leafFrame
	current := func() []byte {
		if len(stack) == 0 {
			return nil
		}
		return stack[len(stack)-1].context
	}
	for i := v.Start; i < v.End; i++ {
		switch c := doc[i]; c {
		case '{':
			stack = append(stack, leafFrame{object: true, wantKey: true})
		case '[':
			stack = append(stack, leafFrame{context: current()}) // elements keep the array's name
		case '}', ']':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case ',':
			if n := len(stack); n > 0 && stack[n-1].object {
				stack[n-1].wantKey = true
			}
		case '"':
			end := i + 1
			for end < v.End && doc[end] != '"' {
				if doc[end] == '\\' {
					end++
				}
				end++
			}
			end++
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].wantKey {
				dst = append(dst, Leaf{Start: i, End: end, IsName: true})
				decoded, _ := jsonscan.StringValue(doc, jsonscan.Span{Start: i, End: end, Kind: jsonscan.String})
				stack[n-1].context, stack[n-1].wantKey = nameWords(decoded), false
			} else {
				dst = append(dst, Leaf{Start: i, End: end, Context: current()})
			}
			i = end - 1
		case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			end, integer := i+1, true
			for end < v.End {
				d := doc[end]
				if d == '.' || d == 'e' || d == 'E' || d == '+' || d == '-' {
					integer = false
				} else if d < '0' || d > '9' {
					break
				}
				end++
			}
			if integer { // no class is written with a fraction or an exponent
				dst = append(dst, Leaf{Start: i, End: end, Context: current(), Number: true})
			}
			i = end - 1
		}
	}
	return dst
}

// nameWords turns a member name into the words keyword matching looks for: "cardNumber" and
// "card_number" both contain the word "card". Only letters, '_' and spaces survive, so a name
// can add keyword evidence but can never itself open a candidate that swallows the value that
// follows it (a member called "-----BEGIN PRIVATE KEY-----", say).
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
		if r != '_' && !unicode.IsLetter(r) {
			r = ' '
		}
		b.WriteRune(r)
	}
	return b.Bytes()
}
