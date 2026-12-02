// Package policy is the policy engine v0 (IMPLEMENTATION_PLAN WP2.6,
// ARCHITECTURE §7): YAML rules compiled to an indexed decision table,
// evaluated in tens of nanoseconds per detection, with enforce/monitor/shadow
// modes, a linter, and atomic hot-reload with an optional signature check.
//
// Rules decide what happens to a DETECTED SPAN (class, confidence) given where
// it is flowing (direction, destination tier) and who the agent is. Actions in
// allow, redact, tokenize (reversible token from the vault), require_approval (a deny that a
// human grant can lift) and block.
package policy

import "github.com/vivekjami/tripwire/internal/detect"

// Direction is where a span is flowing (derived from protocol position).
type Direction uint8

// Directions (ARCHITECTURE §7.1).
const (
	ToModel Direction = iota
	FromModel
	ToTool
	FromTool
	ToUser
	ToToolHeader
	numDirections
)

var directionNames = [numDirections]string{"to_model", "from_model", "to_tool", "from_tool", "to_user", "to_tool_header"}

func (d Direction) String() string {
	if d < numDirections {
		return directionNames[d]
	}
	return "unknown"
}

// Tier is the trust tier of the destination.
type Tier uint8

// Destination tiers. TierUnknown is what an unconfigured destination is: it is
// treated as the LEAST trusted for rules that name tiers explicitly.
const (
	TierUnknown Tier = iota
	TierInternal
	TierExternal
	TierThirdParty
	numTiers
)

var tierNames = [numTiers]string{"unknown", "internal", "external", "third_party"}

func (t Tier) String() string {
	if t < numTiers {
		return tierNames[t]
	}
	return "unknown"
}

// Action is what is done to a span.
type Action uint8

// Actions, ordered by precedence (higher wins): block > require_approval > tokenize > redact > allow.
const (
	Allow Action = iota
	Redact
	Tokenize
	RequireApproval
	Block
)

func (a Action) String() string {
	return [...]string{"allow", "redact", "tokenize", "require_approval", "block"}[a]
}

// Mode is how a rule is applied.
type Mode uint8

// Modes (ARCHITECTURE §7.2).
const (
	Enforce Mode = iota
	Monitor
	Shadow
)

func (m Mode) String() string { return [...]string{"enforce", "monitor", "shadow"}[m] }

// Style is how a redaction is rendered.
type Style uint8

// Redaction styles. Placeholders never contain newlines or SSE/JSON control
// characters, and the label style contains no digits (so it cannot be re-detected).
const (
	StyleLabel     Style = iota // [REDACTED:PCI.PAN]
	StyleMask                   // ****************
	StyleMaskLast4              // ************1111
)

// AgentInfo is what the policy needs to know about the caller.
type AgentInfo struct {
	ID         string
	Tenant     string
	Groups     []string
	Clearances ClassSet // classes this agent is cleared to handle
}

// Destination describes where the data is going.
type Destination struct {
	Kind string // model | tool | user
	Name string
	Tier Tier
}

// Input is everything Decide needs for one detected span.
type Input struct {
	Class     detect.Class
	Conf      uint8
	Direction Direction
	Agent     *AgentInfo
	Dest      Destination
	// Approved says a valid one-time grant covers this call: require_approval rules are skipped.
	Approved bool
	// Session is the state of the session the span belongs to (nil: nothing is known).
	Session SessionView
}

// SessionView is what session predicates read. Phase 3 supplies an in-memory implementation; the
// session manager and lineage store (Phase 4) replace it without changing the rules.
type SessionView interface {
	InjectionFlag() bool
	HasTagClass(class string) bool
	DistinctDestinations() int
}

// Decision is the outcome for one span.
type Decision struct {
	Action    Action // what is APPLIED
	Style     Style
	RuleID    string // the rule that produced Action ("" = the default)
	WouldHave Action // what a monitor/shadow rule would do; equals Action when none differs
	WouldRule string // the monitor/shadow rule behind WouldHave ("" when none)
	WouldMode Mode
	PolicyVer uint32
	// DetokenizeFor lists the tool globs that may receive the real value of a token issued by the
	// winning tokenize rule.
	DetokenizeFor []string
}

// Differs reports whether a monitor/shadow rule would have acted differently.
func (d Decision) Differs() bool { return d.WouldRule != "" }
