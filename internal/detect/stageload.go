package detect

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"strings"

	"github.com/vivekjami/tripwire/internal/dict"
)

//go:embed data/labels.txt
var defaultLabels string

// DefaultLabels returns the built-in classification-marking phrase table.
func DefaultLabels() string { return defaultLabels }

// ReadTerms parses a term file: one term per line, blank lines and '#' comments ignored, each term
// at most dict.MaxTermLen bytes. ids start at firstID.
func ReadTerms(r io.Reader, firstID uint32) ([]dict.Term, error) {
	var out []dict.Term
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > dict.MaxTermLen {
			return nil, fmt.Errorf("line %d: term longer than %d bytes", n, dict.MaxTermLen)
		}
		out = append(out, dict.Term{Text: line, ID: firstID + uint32(len(out))})
	}
	return out, sc.Err()
}

// BuildPhraseTable compiles a phrase file into a case-insensitive, word-bounded automaton.
func BuildPhraseTable(r io.Reader) (*dict.Automaton, error) {
	ts, err := ReadTerms(r, 1)
	if err != nil {
		return nil, err
	}
	if len(ts) == 0 {
		return nil, nil
	}
	return dict.Build(ts, dict.Options{Fold: true, WordBound: true})
}
