package policy

import _ "embed"

// defaultYAML is the built-in policy (default.yaml).
//
//go:embed default.yaml
var defaultYAML []byte

// DefaultSnapshot compiles the built-in policy.
func DefaultSnapshot(tax *Taxonomy) (*Snapshot, Problems) { return Parse(defaultYAML, tax) }
