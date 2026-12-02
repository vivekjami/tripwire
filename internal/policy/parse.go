package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

// File is the YAML schema of a policy.
type File struct {
	Version       int     `yaml:"version"`
	DefaultAction string  `yaml:"default_action"` // allow (default) | redact | block
	DefaultStyle  string  `yaml:"default_style"`  // label (default) | mask | mask_last4
	Rules         []RuleY `yaml:"rules"`
	// Tests are golden decisions the policy must produce. They run when the policy is loaded: a policy
	// that fails one is rejected, and the gateway keeps the last good one.
	Tests []GoldenY `yaml:"tests"`
}

// GoldenY is one golden decision test.
type GoldenY struct {
	Name       string `yaml:"name"`
	Class      string `yaml:"class"`
	Confidence int    `yaml:"confidence"` // default 100
	Direction  string `yaml:"direction"`  // default from_model
	Tier       string `yaml:"tier"`       // destination tier, default unknown
	Kind       string `yaml:"kind"`
	Dest       string `yaml:"dest"`
	Agent      string `yaml:"agent"`
	Tenant     string `yaml:"tenant"`
	Approved   bool   `yaml:"approved"`
	// Expect is the action the decision must have; Rule, when set, the rule id behind it.
	Expect string `yaml:"expect"`
	Rule   string `yaml:"rule"`
}

// RuleY is one rule as written.
type RuleY struct {
	ID       string `yaml:"id"`
	Mode     string `yaml:"mode"` // enforce (default) | monitor | shadow
	Match    MatchY `yaml:"match"`
	Action   string `yaml:"action"` // allow | redact | block
	Style    string `yaml:"style"`
	Priority int    `yaml:"priority"`
	Override bool   `yaml:"override"`
	// DetokenizeFor (tokenize rules only): tool globs that receive the real value at MCP egress.
	DetokenizeFor []string `yaml:"detokenize_for"`
}

// MatchY is the match section. Every list is "any of"; dimensions are ANDed.
type MatchY struct {
	Class         StrList       `yaml:"class"`
	Direction     StrList       `yaml:"direction"`
	MinConfidence int           `yaml:"min_confidence"`
	Agent         AgentMatchY   `yaml:"agent"`
	Destination   DestMatchY    `yaml:"destination"`
	Session       SessionMatchY `yaml:"session"`
}

// SessionMatchY constrains the session the span belongs to (ARCHITECTURE 9.5): the "trifecta" rule is
// a span flowing to an external tool in a session that has both seen an injection and handled sensitive data.
type SessionMatchY struct {
	// InjectionFlag: true requires the session to be flagged, false requires it not to be.
	InjectionFlag *bool `yaml:"injection_flag"`
	// HasTagClass: the session must have handled data of one of these classes (globs allowed).
	HasTagClass StrList `yaml:"has_tag_class"`
	// MinDistinctDestinations: the session must have sent data to at least this many destinations.
	MinDistinctDestinations int `yaml:"min_distinct_destinations"`
}

// AgentMatchY constrains the caller.
type AgentMatchY struct {
	ID             StrList `yaml:"id"`
	Tenant         StrList `yaml:"tenant"`
	Group          StrList `yaml:"group"`
	LacksClearance bool    `yaml:"lacks_clearance"` // the agent is NOT cleared for the span's class
	HasClearance   bool    `yaml:"has_clearance"`   // the agent IS cleared for the span's class
}

// DestMatchY constrains where the data goes.
type DestMatchY struct {
	Tier StrList `yaml:"tier"`
	Kind StrList `yaml:"kind"`
	Name StrList `yaml:"name"`
}

// StrList accepts a scalar or a list in YAML.
type StrList []string

// UnmarshalYAML implements yaml.Unmarshaler.
func (s *StrList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*s = StrList{n.Value}
	case yaml.SequenceNode:
		var out []string
		if err := n.Decode(&out); err != nil {
			return err
		}
		*s = out
	default:
		return fmt.Errorf("line %d: expected a string or a list of strings", n.Line)
	}
	return nil
}

// Problem is one lint finding.
type Problem struct {
	Line    int
	Path    string
	Msg     string
	Warning bool // warnings do not stop compilation
}

func (p Problem) String() string {
	k := "error"
	if p.Warning {
		k = "warning"
	}
	if p.Line > 0 {
		return fmt.Sprintf("line %d: %s: %s: %s", p.Line, k, p.Path, p.Msg)
	}
	return fmt.Sprintf("%s: %s: %s", k, p.Path, p.Msg)
}

// Problems is a list of findings; it is an error if any is not a warning.
type Problems []Problem

func (ps Problems) Error() string {
	var b strings.Builder
	for i, p := range ps {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(p.String())
	}
	return b.String()
}

// Errors returns the non-warning findings.
func (ps Problems) Errors() Problems {
	var out Problems
	for _, p := range ps {
		if !p.Warning {
			out = append(out, p)
		}
	}
	return out
}

func decodeFile(raw []byte) (*File, *yaml.Node, Problems) {
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		var te *yaml.TypeError
		if errors.As(err, &te) {
			var ps Problems
			for _, m := range te.Errors {
				ps = append(ps, Problem{Path: "yaml", Msg: m})
			}
			return nil, nil, ps
		}
		return nil, nil, Problems{{Path: "yaml", Msg: err.Error()}}
	}
	var root yaml.Node
	_ = yaml.Unmarshal(raw, &root)
	return &f, &root, nil
}

func lineOf(root *yaml.Node, path ...any) int {
	n := root
	if n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		n = n.Content[0]
	}
	last := n.Line
	for _, p := range path {
		switch k := p.(type) {
		case string:
			if n.Kind != yaml.MappingNode {
				return last
			}
			found := false
			for i := 0; i+1 < len(n.Content); i += 2 {
				if n.Content[i].Value == k {
					last, n, found = n.Content[i].Line, n.Content[i+1], true
					break
				}
			}
			if !found {
				return last
			}
		case int:
			if n.Kind != yaml.SequenceNode || k >= len(n.Content) {
				return last
			}
			n = n.Content[k]
			last = n.Line
		}
	}
	return last
}
