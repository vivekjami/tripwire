// Package config is the gateway's strict YAML configuration (schema v0.9).
//
// Rules (IMPLEMENTATION_PLAN WP1.1, ARCHITECTURE §14.2): unknown fields are
// rejected; defaults are explicit; every validation error carries the YAML line
// it refers to; every limit has a default and is enforced.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// SchemaVersion is the config schema this build understands.
const SchemaVersion = "0.9"

// Config is the whole gateway configuration.
type Config struct {
	Version   string              `yaml:"version"`
	Listen    Listen              `yaml:"listen"`
	Limits    Limits              `yaml:"limits"`
	Runtime   Runtime             `yaml:"runtime"`
	Upstreams map[string]Upstream `yaml:"upstreams"`
	Routes    []Route             `yaml:"routes"`
	MCP       MCP                 `yaml:"mcp"`
	Lineage   Lineage             `yaml:"lineage"`
	Policy    Policy              `yaml:"policy"`
	Inspect   Inspect             `yaml:"inspect"`
	NodeID    int                 `yaml:"node_id"` // 0-1023: the node bits of event ids
	Auth      Auth                `yaml:"auth"`
	Agents    []Agent             `yaml:"agents"`
}

// Listen configures the data and admin listeners.
type Listen struct {
	Data  string `yaml:"data"`  // data plane address
	Admin string `yaml:"admin"` // admin plane address (/metrics, pprof, health); loopback by default
	H2C   bool   `yaml:"h2c"`   // accept cleartext HTTP/2 (prior knowledge) on the data listener
	TLS   TLS    `yaml:"tls"`
}

// TLS configures server certificates (hot-reloaded) for a listener.
type TLS struct {
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	ClientCAFile string `yaml:"client_ca_file"` // enables optional mTLS: a presented certificate must chain to this CA
}

// Limits are the edge limits (ARCHITECTURE §14.2). Zero is never "unlimited"
// except where stated.
type Limits struct {
	HeaderBytes       int           `yaml:"header_bytes"`
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
	BodyBytes         int64         `yaml:"body_bytes"`
	ResponseBytes     int64         `yaml:"response_bytes"`   // non-stream upstream response cap
	DecompressRatio   int           `yaml:"decompress_ratio"` // max decompressed/compressed request size
	EventBytes        int           `yaml:"event_bytes"`      // max size of one SSE event
	StreamBytes       int64         `yaml:"stream_bytes"`     // max bytes of one streamed response
	StreamDuration    time.Duration `yaml:"stream_duration"`  // max wall time of one stream
	StreamIdle        time.Duration `yaml:"stream_idle"`      // max gap between upstream bytes
	WriteDeadline     time.Duration `yaml:"write_deadline"`
	DrainTimeout      time.Duration `yaml:"drain_timeout"`
	MaxConnections    int           `yaml:"max_connections"` // 0 = no connection cap
	GlobalInflight    int64         `yaml:"global_inflight"` // requests; excess is shed with 429
}

// Runtime tunes the Go runtime.
type Runtime struct {
	GOMAXPROCS int    `yaml:"gomaxprocs"` // 0 = leave to the runtime
	MemLimit   string `yaml:"mem_limit"`  // e.g. "6GiB"; "" = leave GOMEMLIMIT alone
}

// Upstream is a provider the gateway forwards to.
type Upstream struct {
	URL            string        `yaml:"url"`
	CredentialFile string        `yaml:"credential_file"` // file holding the upstream bearer token; never the agent's
	Timeout        time.Duration `yaml:"timeout"`         // non-stream request deadline (default 60s)
	H2C            bool          `yaml:"h2c"`             // speak cleartext HTTP/2 to an http:// upstream
	Tier           string        `yaml:"tier"`            // trust tier of this destination: internal | external (default) | third_party
	OAuth          *OAuth        `yaml:"oauth"`           // OAuth 2.0 client-credentials instead of a static credential_file (MCP servers)
	Retries        int           `yaml:"retries"`         // retries (0-3) of requests that provably never reached the upstream; 0 = none
}

// OAuth configures the client-credentials grant the gateway uses to obtain its own access token
// for an upstream. The token is bound to the server with the RFC 8707 resource indicator.
type OAuth struct {
	TokenURL         string `yaml:"token_url"`
	ClientID         string `yaml:"client_id"`
	ClientSecretFile string `yaml:"client_secret_file"`
	Scope            string `yaml:"scope"`
	Resource         string `yaml:"resource"` // RFC 8707 audience (the MCP server's canonical URI)
}

// MCP configures the MCP gateway surface (POST /mcp/{server}).
type MCP struct {
	// Servers are the MCP servers agents may reach, by name. Each is called with the
	// gateway's own credential, never the agent's token.
	Servers map[string]Upstream `yaml:"servers"`
	// AllowedOrigins are the Origin header values accepted on /mcp requests (exact match).
	// A request without an Origin header is accepted (non-browser clients); one with an
	// unlisted Origin is refused with 403 (DNS-rebinding defence, required by both revisions).
	AllowedOrigins []string `yaml:"allowed_origins"`
	// PinFile persists tool-definition pins (JSON object "server/tool" -> sha256). Without it,
	// pins live in memory and a restart re-trusts whatever the server then advertises.
	PinFile string `yaml:"pin_file"`
	// PinMode says what a changed tool definition does: block (default: the tool is withheld from
	// tools/list and calls to it are refused) or alert (it is reported and stays usable).
	PinMode string `yaml:"pin_mode"`
	// SessionTTL is the idle lifetime of a gateway-tracked Mcp-Session-Id (2025-11-25); MaxSessions caps the table.
	SessionTTL  time.Duration `yaml:"session_ttl"`
	MaxSessions int           `yaml:"max_sessions"`
}

// Policy locates the policy file. An empty file means the built-in default
// policy (redact strict-tier classes at confidence >= 85).
type Policy struct {
	File          string `yaml:"file"`
	PublicKeyFile string `yaml:"public_key_file"` // ed25519 public key (raw 32 bytes or hex); when set, <file>.sig must verify
}

// Inspect configures inspection of request and response text.
type Inspect struct {
	Enabled    *bool         `yaml:"enabled"`     // default true; false forwards without inspection (Phase 1 behaviour)
	EventMode  string        `yaml:"event_mode"`  // empty-delta (default) | elide | coalesce
	MaxHold    time.Duration `yaml:"max_hold"`    // a held candidate older than this is resolved as-is (default 250ms)
	MaxMatches int           `yaml:"max_matches"` // detections per request before it is refused (default 4096)
	CacheBytes int64         `yaml:"cache_bytes"` // message-detection cache budget (default 64MiB; 0 disables)
	// HostedMCP says what to do with a Responses request whose tools[] contain type "mcp": the provider
	// would call that MCP server directly, bypassing the gateway's MCP inspection. block (default) | allow.
	HostedMCP string `yaml:"hosted_mcp"`
	// Stages configures the Phase-3 stages: tenant dictionaries, the classification-label phrase
	// table and the best-effort (T3) detectors. Everything is off unless configured.
	Stages Stages `yaml:"stages"`
	// Stage3 consults the classifier sidecar for uncertain spans on the request path.
	Stage3 Stage3 `yaml:"stage3"`
	// Vault enables the tokenization vault behind the tokenize policy action.
	Vault Vault `yaml:"vault"`
	// Injection configures prompt-injection defence (L0 hidden text, L1 signatures, L3 exfiltration URLs).
	Injection Injection `yaml:"injection"`
	// Approvals enables the require_approval action (retry_with_grant). Without it the action denies.
	Approvals Approvals `yaml:"approvals"`
}

// Injection configures prompt-injection defence. It records findings and sets the session's injection
// flag; what a flagged session may do is up to policy rules (match.session.injection_flag).
type Injection struct {
	Enabled        bool   `yaml:"enabled"`
	SignaturesFile string `yaml:"signatures_file"` // replaces the built-in table
	// AllowedHosts are globs of hosts whose URLs in model output are not suspicious.
	AllowedHosts []string `yaml:"allowed_hosts"`
	// FlagThreshold is the combined score at or above which the session is flagged (default 0.7);
	// ReportThreshold the score at or above which a finding is recorded (default 0.5).
	FlagThreshold   float64 `yaml:"flag_threshold"`
	ReportThreshold float64 `yaml:"report_threshold"`
	// FingerprintKeyFile keys the content fingerprint in findings (default: unkeyed hash).
	FingerprintKeyFile string `yaml:"fingerprint_key_file"`
}

// Approvals configures the approvals service and its admin API.
type Approvals struct {
	Enabled    bool          `yaml:"enabled"`
	PendingTTL time.Duration `yaml:"pending_ttl"` // how long a request waits for a human (default 15m)
	GrantTTL   time.Duration `yaml:"grant_ttl"`   // how long an approval stays usable (default 5m)
	// Webhook, when set, receives a JSON event for every request and decision (POST, 2 s timeout).
	Webhook string `yaml:"webhook"`
	// Approvers may use the approvals API on the admin plane. A bearer token is accepted when its
	// SHA-256 (hex) equals token_sha256.
	Approvers []Approver `yaml:"approvers"`
}

// Approver is a person who may approve or deny requests.
type Approver struct {
	Name        string `yaml:"name"`
	TokenSHA256 string `yaml:"token_sha256"`
}

// Vault configures the in-process tokenization vault. Without it a tokenize rule redacts.
type Vault struct {
	Enabled bool `yaml:"enabled"`
	// MasterKeyFile holds at least 32 random bytes (raw, or 64+ hex characters). Per-tenant and
	// per-session keys are derived from it; losing it makes every token unredeemable.
	MasterKeyFile string        `yaml:"master_key_file"`
	TTL           time.Duration `yaml:"ttl"`             // entry lifetime (default 1h)
	MaxPerSession int           `yaml:"max_per_session"` // default 4096
}

// Stage3 configures the classifier sidecar link and the uncertain-band thresholds.
type Stage3 struct {
	Enabled bool   `yaml:"enabled"`
	Socket  string `yaml:"socket"` // twclf's Unix socket
	// ThresholdsFile is the calibration output (tools/calibrate.py). Only classes it lists are put
	// through the uncertain band; every other class keeps its Phase 2 behaviour.
	ThresholdsFile string `yaml:"thresholds_file"`
	// Budget is the most time the request path spends on stage 3 (default 6ms).
	Budget          time.Duration `yaml:"budget"`
	BreakerFailures int           `yaml:"breaker_failures"` // consecutive failures that open the breaker (default 5)
	BreakerCooldown time.Duration `yaml:"breaker_cooldown"` // how long it stays open (default 2s)
}

// Stages configures dictionaries, labels and T3 detectors.
type Stages struct {
	// Dictionaries are term lists (class CUSTOM.DICT). A dictionary with a tenant applies to that
	// tenant only; one without applies to every tenant.
	Dictionaries []Dictionary `yaml:"dictionaries"`
	// Labels turns the classification-marking phrase table on (LABEL.CONFIDENTIAL). LabelsFile
	// replaces the built-in table; one phrase per line.
	Labels     bool   `yaml:"labels"`
	LabelsFile string `yaml:"labels_file"`
	// FormatsFile lists vendor secret formats (CLASS prefix charset min max [conf] per line).
	FormatsFile string `yaml:"formats_file"`
	T3          T3     `yaml:"t3"`
	// PII finds names (after a title) and street addresses from context cues; GazetteerFile adds a
	// list of known given names and surnames (one per line; none ships with Tripwire).
	PII PII `yaml:"pii"`
}

// PII configures the name and address heuristics.
type PII struct {
	Names         bool   `yaml:"names"`
	Addresses     bool   `yaml:"addresses"`
	GazetteerFile string `yaml:"gazetteer_file"`
}

// Dictionary is one term list.
type Dictionary struct {
	Name   string   `yaml:"name"`
	Tenant string   `yaml:"tenant"`
	File   string   `yaml:"file"`  // one term per line; '#' comments
	Terms  []string `yaml:"terms"` // inline terms
	// Fold and WordBound default to true.
	Fold      *bool `yaml:"fold"`
	WordBound *bool `yaml:"word_bound"`
}

// T3 selects the best-effort detectors.
type T3 struct {
	Enabled bool `yaml:"enabled"`
	// StrictTailHold holds an e-mail-shaped trailing token so the address is redacted whole even when
	// its '@' arrives in a later event; it costs up to one word of added latency. Without it the part
	// already emitted is a recorded stream leak.
	StrictTailHold bool `yaml:"strict_tail_hold"`
	// Decode also finds values hidden in base64 or percent-encoded tokens (depth 2, 4 KiB). An open
	// token is held until it ends, so enable it where one word of added latency is acceptable.
	Decode bool `yaml:"decode"`
	// Disable switches single detectors off: email, phone, url_cred, generic_secret, in_pan.
	Disable []string `yaml:"disable"`
}

// On reports whether inspection is enabled.
func (i Inspect) On() bool { return i.Enabled == nil || *i.Enabled }

// Lineage configures the request-event pipeline (ARCHITECTURE §10.7).
type Lineage struct {
	Sink          string        `yaml:"sink"` // null (default) | clickhouse
	RingSize      int           `yaml:"ring_size"`
	BatchRows     int           `yaml:"batch_rows"`
	FlushInterval time.Duration `yaml:"flush_interval"`
	Writers       int           `yaml:"writers"`
	// WALDir enables the write-ahead log: audit-critical events are made durable before the call returns, and
	// batches the sink would not take (or events that find the ring full) are spilled there and replayed.
	WALDir          string     `yaml:"wal_dir"`
	WALSegmentBytes int64      `yaml:"wal_segment_bytes"` // default 64 MiB
	ClickHouse      ClickHouse `yaml:"clickhouse"`
	// Tagging fingerprints sensitive values at sources and sinks and emits tag and flow events.
	Tagging Tagging `yaml:"tagging"`
}

// Tagging configures lineage tagging.
type Tagging struct {
	Enabled bool `yaml:"enabled"`
	// MasterKeyFile holds at least 32 random bytes (raw, or 64+ hex characters); the fingerprint keys derive from it.
	MasterKeyFile string `yaml:"master_key_file"`
	// KeyringFile stores the per-tenant key epochs (salts). Retiring an epoch is cryptographic erasure.
	KeyringFile string `yaml:"keyring_file"`
	// Linkability is tenant (the same value gets the same tag in every session, the default) or session.
	Linkability string `yaml:"linkability"`
	// SessionLiterals lists classes whose values are remembered in memory, for the session's life, and matched in
	// later text of the same session (tier T2). The values are never stored anywhere else; the default is none.
	SessionLiterals []string `yaml:"session_literals"`
}

// ClickHouse is the native-protocol endpoint of the lineage store.
type ClickHouse struct {
	Addr         string `yaml:"addr"`
	User         string `yaml:"user"`
	PasswordFile string `yaml:"password_file"`
	Compression  string `yaml:"compression"` // none | lz4
}

// Route sends requests for models matching a glob to a named upstream. The first
// matching route wins; a model with no route does not exist, as far as any
// agent can tell.
type Route struct {
	Model    string `yaml:"model"`
	Upstream string `yaml:"upstream"`
}

// Auth configures authentication sources.
type Auth struct {
	PepperFile string        `yaml:"pepper_file"` // file with the API-key hashing pepper (>= 16 bytes)
	APIKeys    []APIKey      `yaml:"api_keys"`
	JWT        JWT           `yaml:"jwt"`
	MTLS       []MTLSMapping `yaml:"mtls"`
}

// JWT enables bearer-JWT authentication (ARCHITECTURE §8.1). The token proves
// identity only; scopes come from the agent registry.
type JWT struct {
	Issuer      string        `yaml:"issuer"`
	Audience    string        `yaml:"audience"`
	Algorithms  []string      `yaml:"algorithms"`   // allow-list: EdDSA, ES256, RS256 (never none, never HS*)
	JWKSURL     string        `yaml:"jwks_url"`     // fetched and cached
	JWKSFile    string        `yaml:"jwks_file"`    // alternative: a local JWKS document
	Refresh     time.Duration `yaml:"refresh"`      // JWKS refresh interval (default 5m)
	StaleMax    time.Duration `yaml:"stale_max"`    // keep using a cached JWKS this long when refresh fails (default 1h)
	MinRefresh  time.Duration `yaml:"min_refresh"`  // minimum gap between refreshes forced by an unknown kid (default 10s)
	AgentClaim  string        `yaml:"agent_claim"`  // claim holding the agent id (default sub)
	Leeway      time.Duration `yaml:"leeway"`       // clock skew allowance for exp/nbf (default 30s)
	MaxLifetime time.Duration `yaml:"max_lifetime"` // reject tokens whose exp is further away than this (0 = no limit)
}

// MTLSMapping maps a client-certificate URI SAN (e.g. a SPIFFE id) to an agent.
type MTLSMapping struct {
	URISAN string `yaml:"uri_san"`
	Agent  string `yaml:"agent"`
}

// APIKey is one stored API key: only a peppered SHA-256 is configured.
type APIKey struct {
	Agent     string    `yaml:"agent"`
	SHA256    string    `yaml:"sha256"`     // hex of SHA-256(pepper || key)
	NotAfter  time.Time `yaml:"not_after"`  // rotation overlap: old key stops working at this time (zero = never)
	NotBefore time.Time `yaml:"not_before"` // new key starts working at this time (zero = immediately)
}

// Agent scopes one agent.
type Agent struct {
	ID     string   `yaml:"id"`
	Tenant string   `yaml:"tenant"`
	Models []string `yaml:"models"` // glob list; empty = no models allowed
	Admin  bool     `yaml:"admin"`  // may read Server-Timing stage timings
	Groups []string `yaml:"groups"` // policy predicate: agent.group
	// Clearances lists class patterns (e.g. "PCI.*") this agent is cleared to handle;
	// policy rules can match agents that lack clearance for a span's class.
	Clearances []string `yaml:"clearances"`
	// Tools restricts which function/tool names the model may call for this agent
	// (glob list). Empty = no restriction beyond the tools declared in the request.
	Tools []string `yaml:"tools"`
	// MCPTools is the agent's MCP scope: globs over "server/tool". Unlike Tools, an empty
	// list means NO MCP tool is reachable (default deny).
	MCPTools []string `yaml:"mcp_tools"`
	// HostedMCP overrides inspect.hosted_mcp for this agent: block or allow ("" = inherit).
	HostedMCP string      `yaml:"hosted_mcp"`
	Limits    AgentLimits `yaml:"limits"`
}

// AgentLimits are per-agent rate and concurrency limits.
type AgentLimits struct {
	RPS               float64 `yaml:"rps"`
	Burst             int     `yaml:"burst"`
	ConcurrentStreams int     `yaml:"concurrent_streams"`
	MaxBody           int64   `yaml:"max_body"`
}

// Defaults returns the default configuration (ARCHITECTURE §14.2).
func Defaults() Config {
	return Config{
		Version: SchemaVersion,
		Listen:  Listen{Data: "127.0.0.1:8080", Admin: "127.0.0.1:9090"},
		Limits: Limits{
			HeaderBytes: 32 << 10, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 120 * time.Second,
			BodyBytes: 8 << 20, ResponseBytes: 16 << 20, DecompressRatio: 20, EventBytes: 1 << 20, StreamBytes: 64 << 20, StreamDuration: 10 * time.Minute, StreamIdle: 120 * time.Second, WriteDeadline: 10 * time.Second, DrainTimeout: 30 * time.Second,
			GlobalInflight: 60000,
		},
		MCP:     MCP{PinMode: "block", SessionTTL: time.Hour, MaxSessions: 100_000},
		Inspect: Inspect{HostedMCP: "block", EventMode: "empty-delta", MaxHold: 250 * time.Millisecond, MaxMatches: 4096, CacheBytes: 64 << 20},
		Lineage: Lineage{Sink: "null", RingSize: 1 << 16, BatchRows: 50000, FlushInterval: 750 * time.Millisecond, Writers: 2},
	}
}

// Error is one problem with a config file.
type Error struct {
	Line int    // 1-based; 0 if unknown
	Path string // dotted path, e.g. agents[1].limits.rps
	Msg  string
}

func (e Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s: %s", e.Line, e.Path, e.Msg)
	}
	return fmt.Sprintf("%s: %s", e.Path, e.Msg)
}

// Errors is a list of problems; Load returns all of them at once.
type Errors []Error

func (es Errors) Error() string {
	var b strings.Builder
	for i, e := range es {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(e.Error())
	}
	return b.String()
}

// LoadFile reads, strictly decodes, defaults and validates a config file.
func LoadFile(path string) (*Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return Parse(b)
}

// Parse strictly decodes, defaults and validates config bytes.
func Parse(b []byte) (*Config, error) {
	cfg := Defaults()
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true) // unknown fields are errors
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, wrapYAML(err)
	}
	var root yaml.Node
	_ = yaml.Unmarshal(b, &root) // cannot fail after a successful strict decode
	if errs := cfg.validate(&root); len(errs) > 0 {
		return nil, errs
	}
	return &cfg, nil
}

// wrapYAML turns yaml.v3 errors (which already say "line N:") into Errors.
func wrapYAML(err error) error {
	var te *yaml.TypeError
	if errors.As(err, &te) {
		out := make(Errors, 0, len(te.Errors))
		for _, m := range te.Errors {
			e := Error{Path: "yaml", Msg: m}
			if rest, ok := strings.CutPrefix(m, "line "); ok {
				var n int
				if _, serr := fmt.Sscanf(rest, "%d:", &n); serr == nil {
					e.Line = n
					if _, after, ok := strings.Cut(rest, ": "); ok {
						e.Msg = after
					}
				}
			}
			out = append(out, e)
		}
		return out
	}
	return Errors{{Path: "yaml", Msg: err.Error()}}
}

// lineOf finds the line of a dotted/indexed path in the YAML tree (0 if absent).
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

func (c *Config) validate(root *yaml.Node) Errors {
	var errs Errors
	add := func(path string, msg string, loc ...any) {
		errs = append(errs, Error{Line: lineOf(root, loc...), Path: path, Msg: msg})
	}
	if c.Version != SchemaVersion {
		add("version", fmt.Sprintf("unsupported schema version %q (this build understands %q)", c.Version, SchemaVersion), "version")
	}
	if c.Listen.Data == "" {
		add("listen.data", "must be set", "listen", "data")
	}
	if c.Listen.Admin == "" {
		add("listen.admin", "must be set (the admin plane is never served on the data listener)", "listen", "admin")
	}
	if c.Listen.Data != "" && c.Listen.Data == c.Listen.Admin {
		add("listen.admin", "must differ from listen.data", "listen", "admin")
	}
	if (c.Listen.TLS.CertFile == "") != (c.Listen.TLS.KeyFile == "") {
		add("listen.tls", "cert_file and key_file must be set together", "listen", "tls")
	}
	if c.Listen.H2C && c.Listen.TLS.CertFile != "" {
		add("listen.h2c", "h2c is the cleartext listener; with TLS, HTTP/2 is negotiated via ALPN", "listen", "h2c")
	}
	l := &c.Limits
	pos := func(name string, ok bool) {
		if !ok {
			add("limits."+name, "must be > 0", "limits", name)
		}
	}
	pos("header_bytes", l.HeaderBytes > 0)
	pos("read_header_timeout", l.ReadHeaderTimeout > 0)
	pos("idle_timeout", l.IdleTimeout > 0)
	pos("body_bytes", l.BodyBytes > 0)
	pos("response_bytes", l.ResponseBytes > 0)
	pos("decompress_ratio", l.DecompressRatio > 0)
	pos("event_bytes", l.EventBytes > 0)
	pos("stream_bytes", l.StreamBytes > 0)
	pos("stream_duration", l.StreamDuration > 0)
	pos("stream_idle", l.StreamIdle > 0)
	pos("write_deadline", l.WriteDeadline > 0)
	pos("drain_timeout", l.DrainTimeout > 0)
	pos("global_inflight", l.GlobalInflight > 0)
	if l.MaxConnections < 0 {
		add("limits.max_connections", "must be >= 0", "limits", "max_connections")
	}
	switch c.Lineage.Sink {
	case "null":
	case "clickhouse":
		if c.Lineage.ClickHouse.Addr == "" {
			add("lineage.clickhouse.addr", "must be set for the clickhouse sink", "lineage", "clickhouse", "addr")
		}
		if c := c.Lineage.ClickHouse.Compression; c != "" && c != "none" && c != "lz4" {
			add("lineage.clickhouse.compression", "must be none or lz4", "lineage", "clickhouse", "compression")
		}
	default:
		add("lineage.sink", "must be null or clickhouse", "lineage", "sink")
	}
	if c.Lineage.RingSize < 2 || c.Lineage.BatchRows < 1 || c.Lineage.FlushInterval <= 0 || c.Lineage.Writers < 1 {
		add("lineage", "ring_size >= 2, batch_rows >= 1, flush_interval > 0, writers >= 1", "lineage")
	}
	switch c.Inspect.EventMode {
	case "empty-delta", "elide", "coalesce":
	default:
		add("inspect.event_mode", "must be empty-delta, elide or coalesce", "inspect", "event_mode")
	}
	if c.Inspect.HostedMCP != "block" && c.Inspect.HostedMCP != "allow" {
		add("inspect.hosted_mcp", "must be block or allow", "inspect", "hosted_mcp")
	}
	if c.Inspect.MaxHold <= 0 || c.Inspect.MaxMatches <= 0 || c.Inspect.CacheBytes < 0 {
		add("inspect", "max_hold and max_matches must be > 0, cache_bytes >= 0", "inspect")
	}
	if c.NodeID < 0 || c.NodeID > 1023 {
		add("node_id", "must be 0-1023", "node_id")
	}
	if c.Runtime.GOMAXPROCS < 0 {
		add("runtime.gomaxprocs", "must be >= 0", "runtime", "gomaxprocs")
	}
	if c.Runtime.MemLimit != "" {
		if _, err := ParseBytes(c.Runtime.MemLimit); err != nil {
			add("runtime.mem_limit", err.Error(), "runtime", "mem_limit")
		}
	}
	names := make([]string, 0, len(c.Upstreams))
	for n := range c.Upstreams {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		u := c.Upstreams[n]
		if !strings.HasPrefix(u.URL, "http://") && !strings.HasPrefix(u.URL, "https://") {
			add("upstreams."+n+".url", "must be an http:// or https:// base URL", "upstreams", n, "url")
		}
		if u.Timeout < 0 {
			add("upstreams."+n+".timeout", "must be >= 0", "upstreams", n, "timeout")
		}
		if u.Tier != "" && u.Tier != "internal" && u.Tier != "external" && u.Tier != "third_party" {
			add("upstreams."+n+".tier", "must be internal, external or third_party", "upstreams", n, "tier")
		}
		if u.Retries < 0 || u.Retries > 3 {
			add("upstreams."+n+".retries", "must be 0-3", "upstreams", n, "retries")
		}
		if u.H2C && !strings.HasPrefix(u.URL, "http://") {
			add("upstreams."+n+".h2c", "h2c requires an http:// URL (https negotiates h2 via ALPN)", "upstreams", n, "h2c")
		}
	}
	if c.MCP.PinMode != "block" && c.MCP.PinMode != "alert" {
		add("mcp.pin_mode", "must be block or alert", "mcp", "pin_mode")
	}
	if c.MCP.SessionTTL <= 0 {
		add("mcp.session_ttl", "must be > 0", "mcp", "session_ttl")
	}
	if c.MCP.MaxSessions <= 0 {
		add("mcp.max_sessions", "must be > 0", "mcp", "max_sessions")
	}
	mnames := make([]string, 0, len(c.MCP.Servers))
	for n := range c.MCP.Servers {
		mnames = append(mnames, n)
	}
	sort.Strings(mnames)
	for _, n := range mnames {
		u := c.MCP.Servers[n]
		if !validID(n) {
			add("mcp.servers."+n, "server name must be 1-64 chars of [a-z0-9-]", "mcp", "servers", n)
		}
		if !strings.HasPrefix(u.URL, "http://") && !strings.HasPrefix(u.URL, "https://") {
			add("mcp.servers."+n+".url", "must be an http:// or https:// URL", "mcp", "servers", n, "url")
		}
		if u.Timeout < 0 {
			add("mcp.servers."+n+".timeout", "must be >= 0", "mcp", "servers", n, "timeout")
		}
		if o := u.OAuth; o != nil {
			if o.TokenURL == "" || o.ClientID == "" || o.ClientSecretFile == "" {
				add("mcp.servers."+n+".oauth", "token_url, client_id and client_secret_file are required", "mcp", "servers", n, "oauth")
			}
			if u.CredentialFile != "" {
				add("mcp.servers."+n+".oauth", "set either credential_file or oauth, not both", "mcp", "servers", n, "oauth")
			}
		}
		if u.Tier != "" && u.Tier != "internal" && u.Tier != "external" && u.Tier != "third_party" {
			add("mcp.servers."+n+".tier", "must be internal, external or third_party", "mcp", "servers", n, "tier")
		}
	}
	for i, r := range c.Routes {
		if r.Model == "" {
			add(fmt.Sprintf("routes[%d].model", i), "must be set", "routes", i, "model")
		}
		if _, ok := c.Upstreams[r.Upstream]; !ok {
			add(fmt.Sprintf("routes[%d].upstream", i), fmt.Sprintf("unknown upstream %q", r.Upstream), "routes", i, "upstream")
		}
	}
	seen := map[string]bool{}
	for i, a := range c.Agents {
		p := fmt.Sprintf("agents[%d]", i)
		if !validID(a.ID) {
			add(p+".id", "must be 1-64 chars of [a-z0-9-] (no underscore: it delimits API keys)", "agents", i, "id")
		} else if seen[a.ID] {
			add(p+".id", fmt.Sprintf("duplicate agent id %q", a.ID), "agents", i, "id")
		}
		seen[a.ID] = true
		if a.HostedMCP != "" && a.HostedMCP != "block" && a.HostedMCP != "allow" {
			add(p+".hosted_mcp", "must be block, allow or empty (inherit inspect.hosted_mcp)", "agents", i, "hosted_mcp")
		}
		if a.Tenant == "" {
			add(p+".tenant", "must be set", "agents", i, "tenant")
		}
		if a.Limits.RPS < 0 || a.Limits.Burst < 0 || a.Limits.ConcurrentStreams < 0 || a.Limits.MaxBody < 0 {
			add(p+".limits", "values must be >= 0 (0 = inherit the global default)", "agents", i, "limits")
		}
		if a.Limits.RPS > 0 && a.Limits.Burst == 0 {
			add(p+".limits.burst", "must be > 0 when rps is set", "agents", i, "limits", "burst")
		}
	}
	for i, k := range c.Auth.APIKeys {
		p := fmt.Sprintf("auth.api_keys[%d]", i)
		if !seen[k.Agent] {
			add(p+".agent", fmt.Sprintf("unknown agent %q", k.Agent), "auth", "api_keys", i, "agent")
		}
		if len(k.SHA256) != 64 || !isHex(k.SHA256) {
			add(p+".sha256", "must be 64 hex characters", "auth", "api_keys", i, "sha256")
		}
		if !k.NotAfter.IsZero() && !k.NotBefore.IsZero() && !k.NotAfter.After(k.NotBefore) {
			add(p+".not_after", "must be after not_before", "auth", "api_keys", i, "not_after")
		}
	}
	if j := c.Auth.JWT; j.Issuer != "" || j.Audience != "" || j.JWKSURL != "" || j.JWKSFile != "" || len(j.Algorithms) > 0 {
		if j.Issuer == "" {
			add("auth.jwt.issuer", "must be set", "auth", "jwt", "issuer")
		}
		if j.Audience == "" {
			add("auth.jwt.audience", "must be set", "auth", "jwt", "audience")
		}
		if (j.JWKSURL == "") == (j.JWKSFile == "") {
			add("auth.jwt", "exactly one of jwks_url and jwks_file must be set", "auth", "jwt")
		}
		if len(j.Algorithms) == 0 {
			add("auth.jwt.algorithms", "must list at least one of EdDSA, ES256, RS256", "auth", "jwt", "algorithms")
		}
		for _, a := range j.Algorithms {
			if a != "EdDSA" && a != "ES256" && a != "RS256" {
				add("auth.jwt.algorithms", fmt.Sprintf("algorithm %q is not allowed (only EdDSA, ES256, RS256)", a), "auth", "jwt", "algorithms")
			}
		}
		if j.Refresh < 0 || j.StaleMax < 0 || j.MinRefresh < 0 || j.Leeway < 0 || j.MaxLifetime < 0 {
			add("auth.jwt", "durations must be >= 0", "auth", "jwt")
		}
	}
	for i, m := range c.Auth.MTLS {
		if !strings.HasPrefix(m.URISAN, "spiffe://") && !strings.HasPrefix(m.URISAN, "https://") {
			add(fmt.Sprintf("auth.mtls[%d].uri_san", i), "must be a spiffe:// or https:// URI", "auth", "mtls", i, "uri_san")
		}
		if !seen[m.Agent] {
			add(fmt.Sprintf("auth.mtls[%d].agent", i), fmt.Sprintf("unknown agent %q", m.Agent), "auth", "mtls", i, "agent")
		}
	}
	if len(c.Auth.MTLS) > 0 && c.Listen.TLS.ClientCAFile == "" {
		add("auth.mtls", "requires listen.tls.client_ca_file", "auth", "mtls")
	}
	if c.Listen.TLS.ClientCAFile != "" && c.Listen.TLS.CertFile == "" {
		add("listen.tls.client_ca_file", "requires cert_file and key_file", "listen", "tls", "client_ca_file")
	}
	if len(c.Auth.APIKeys) > 0 && c.Auth.PepperFile == "" {
		add("auth.pepper_file", "required when api_keys are configured", "auth", "pepper_file")
	}
	return errs
}

func validID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func isHex(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// ParseBytes parses sizes like "512MiB", "6GiB", "1048576".
func ParseBytes(s string) (int64, error) {
	s = strings.TrimSpace(s)
	units := []struct {
		suf string
		mul int64
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"B", 1}}
	mul := int64(1)
	for _, u := range units {
		if rest, ok := strings.CutSuffix(s, u.suf); ok {
			s, mul = strings.TrimSpace(rest), u.mul
			break
		}
	}
	var n int64
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n <= 0 || fmt.Sprint(n) != s {
		return 0, fmt.Errorf("invalid size %q (use e.g. 512MiB, 6GiB)", s)
	}
	return n * mul, nil
}
