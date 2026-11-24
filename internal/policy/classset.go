package policy

import (
	"strings"

	"github.com/vivekjami/tripwire/eval"
	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/gen"
)

// ClassSet is a bitset over the taxonomy (at most 64 classes).
type ClassSet uint64

// Has reports membership by taxonomy index.
func (s ClassSet) Has(i int) bool { return s&(1<<uint(i)) != 0 }

// Taxonomy is the class registry the policy compiles against.
type Taxonomy struct {
	names []string
	byDet [256]int8 // detect.Class -> taxonomy index (-1 if absent)
}

// DefaultTaxonomy parses the embedded eval/classes.yaml.
func DefaultTaxonomy() (*Taxonomy, error) {
	t, err := gen.ParseTaxonomy(eval.ClassesYAML)
	if err != nil {
		return nil, err
	}
	return NewTaxonomy(t), nil
}

// NewTaxonomy indexes a parsed registry.
func NewTaxonomy(t *gen.Taxonomy) *Taxonomy {
	tx := &Taxonomy{}
	for i := range tx.byDet {
		tx.byDet[i] = -1
	}
	for _, c := range t.Classes {
		tx.names = append(tx.names, c.Name)
	}
	if len(tx.names) > 64 {
		panic("policy: taxonomy has more than 64 classes (ClassSet is a uint64)")
	}
	for _, c := range detect.AllClasses() {
		if i := tx.Index(c.String()); i >= 0 {
			tx.byDet[c] = int8(i)
		}
	}
	return tx
}

// Len is the number of classes.
func (t *Taxonomy) Len() int { return len(t.names) }

// Name returns the class name at index i.
func (t *Taxonomy) Name(i int) string { return t.names[i] }

// Index returns the taxonomy index of a class name (-1 if unknown).
func (t *Taxonomy) Index(name string) int {
	for i, n := range t.names {
		if n == name {
			return i
		}
	}
	return -1
}

// IndexOf maps a detector class to its taxonomy index (-1 if the detector emits
// a class the registry does not list: a build error caught by the tests).
func (t *Taxonomy) IndexOf(c detect.Class) int { return int(t.byDet[c]) }

// Expand resolves a class pattern to a set. A pattern is an exact class name, a
// glob ending in ".*" (a subtree, e.g. SECRET.*), or "*" (everything). The
// second result is false when the pattern matches no class.
func (t *Taxonomy) Expand(pat string) (ClassSet, bool) {
	var s ClassSet
	for i, n := range t.names {
		switch {
		case pat == "*", pat == n:
			s |= 1 << uint(i)
		case strings.HasSuffix(pat, ".*") && strings.HasPrefix(n, strings.TrimSuffix(pat, "*")):
			s |= 1 << uint(i)
		}
	}
	return s, s != 0
}

// ClearanceSet builds a ClassSet from clearance patterns (unknown patterns are ignored).
func (t *Taxonomy) ClearanceSet(patterns []string) ClassSet {
	var s ClassSet
	for _, p := range patterns {
		if e, ok := t.Expand(p); ok {
			s |= e
		}
	}
	return s
}
