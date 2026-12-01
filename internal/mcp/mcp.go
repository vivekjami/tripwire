// Package mcp is the pure (no I/O) part of the MCP gateway adapter: JSON-RPC
// message parsing, Streamable-HTTP header/body verification for both supported
// protocol revisions, tool-schema pinning and tools/list filtering. Facts about
// the two revisions are recorded in docs/mcp-notes.md (verified 2026-11-24).
package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Protocol revisions the gateway speaks.
const (
	RevStateless = "2026-07-28"
	RevLegacy    = "2025-11-25"
)

// JSON-RPC and MCP error codes used by the gateway.
const (
	CodeParse          = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeHeaderMismatch = -32020 // 2026-07-28 HeaderMismatch (HTTP 400)
	CodeBlocked        = -32003 // gateway policy refusal (tripwire-specific, in the implementation-defined range)
)

// ProtoError is a protocol-level refusal: an HTTP status plus a JSON-RPC error.
type ProtoError struct {
	HTTP int
	Code int
	Msg  string
	ID   json.RawMessage // echoed when it could be parsed
}

func (e *ProtoError) Error() string { return e.Msg }

// Kind classifies a JSON-RPC message.
type Kind uint8

// Message kinds.
const (
	KindRequest Kind = iota
	KindNotification
	KindResponse // a client's reply to a server-initiated request (legacy sampling/elicitation)
)

// Message is one parsed JSON-RPC 2.0 message.
type Message struct {
	Kind   Kind
	ID     json.RawMessage // raw JSON number or string; nil for notifications
	Method string
	Params json.RawMessage // nil when absent
	Meta   map[string]json.RawMessage
}

// topLevel decodes an object with EXACT-case keys and rejects duplicates, so the
// gateway and the server it protects cannot disagree about which "method" counts.
func topLevel(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not an object")
	}
	m := map[string]json.RawMessage{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, ok := kt.(string)
		if !ok {
			return nil, errors.New("bad key")
		}
		if _, dup := m[k]; dup {
			return nil, errors.New("duplicate key " + strconv.Quote(k))
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	if _, err := dec.Token(); err != nil { // closing brace
		return nil, err
	}
	if _, err := dec.Token(); err == nil { // trailing data
		return nil, errors.New("trailing data")
	}
	return m, nil
}

func bad(code int, msg string, id json.RawMessage) *ProtoError {
	return &ProtoError{HTTP: 400, Code: code, Msg: msg, ID: id}
}

// ParseMessage parses a POST body: exactly one JSON-RPC request, notification or
// response (batching is not part of either supported revision).
func ParseMessage(body []byte) (*Message, *ProtoError) {
	b := bytes.TrimSpace(body)
	if len(b) == 0 {
		return nil, bad(CodeParse, "empty body", nil)
	}
	if b[0] == '[' {
		return nil, bad(CodeInvalidRequest, "JSON-RPC batching is not supported", nil)
	}
	top, err := topLevel(b)
	if err != nil {
		return nil, bad(CodeParse, "parse error: "+err.Error(), nil)
	}
	var id json.RawMessage
	if v, ok := top["id"]; ok {
		if !validID(v) {
			return nil, bad(CodeInvalidRequest, "id must be a string or an integer", nil)
		}
		id = v
	}
	var ver string
	if json.Unmarshal(top["jsonrpc"], &ver) != nil || ver != "2.0" {
		return nil, bad(CodeInvalidRequest, `"jsonrpc" must be "2.0"`, id)
	}
	m := &Message{ID: id}
	_, hasRes := top["result"]
	_, hasErr := top["error"]
	if mraw, ok := top["method"]; ok {
		if json.Unmarshal(mraw, &m.Method) != nil || m.Method == "" || hasRes || hasErr {
			return nil, bad(CodeInvalidRequest, "invalid method", id)
		}
		if id == nil {
			m.Kind = KindNotification
		}
		if p, ok := top["params"]; ok {
			t := bytes.TrimSpace(p)
			if len(t) == 0 || (t[0] != '{' && t[0] != '[') {
				return nil, bad(CodeInvalidRequest, "params must be a structured value", id)
			}
			m.Params = p
			if t[0] == '{' {
				pm, err := topLevel(t)
				if err != nil {
					return nil, bad(CodeInvalidRequest, "invalid params: "+err.Error(), id)
				}
				if raw, ok := pm["_meta"]; ok {
					if m.Meta, err = topLevel(bytes.TrimSpace(raw)); err != nil {
						return nil, bad(CodeInvalidRequest, "invalid _meta: "+err.Error(), id)
					}
				}
			}
		}
		return m, nil
	}
	if (hasRes != hasErr) && id != nil { // exactly one of result|error, with an id
		m.Kind = KindResponse
		return m, nil
	}
	return nil, bad(CodeInvalidRequest, "not a JSON-RPC request, notification or response", id)
}

func validID(v json.RawMessage) bool {
	v = bytes.TrimSpace(v)
	if len(v) == 0 {
		return false
	}
	switch {
	case v[0] == '"':
		return true
	case v[0] == '-' || (v[0] >= '0' && v[0] <= '9'):
		f, err := strconv.ParseFloat(string(v), 64)
		return err == nil && f == math.Trunc(f) // integers only (MCP: ids are never null or fractional)
	}
	return false
}

// Param returns a string field of params (e.g. "name", "uri") with exact-case lookup.
func (m *Message) Param(key string) (string, bool) {
	if len(m.Params) == 0 || bytes.TrimSpace(m.Params)[0] != '{' {
		return "", false
	}
	pm, err := topLevel(bytes.TrimSpace(m.Params))
	if err != nil {
		return "", false
	}
	var s string
	if v, ok := pm[key]; !ok || json.Unmarshal(v, &s) != nil {
		return "", false
	}
	return s, true
}

// Arguments returns params.arguments as an object map (nil when absent).
func (m *Message) Arguments() map[string]json.RawMessage {
	pm, err := topLevel(bytes.TrimSpace(m.Params))
	if err != nil {
		return nil
	}
	a, ok := pm["arguments"]
	if !ok {
		return nil
	}
	am, err := topLevel(bytes.TrimSpace(a))
	if err != nil {
		return nil
	}
	return am
}

// NameOf is the routing name a request is addressed to: params.name for
// tools/call and prompts/get, params.uri for resources/read.
func (m *Message) NameOf() (string, bool) {
	switch m.Method {
	case "tools/call", "prompts/get":
		return m.Param("name")
	case "resources/read":
		return m.Param("uri")
	}
	return "", false
}

// MetaVersionKey is the params._meta key carrying the protocol version (2026-07-28).
const MetaVersionKey = "io.modelcontextprotocol/protocolVersion"

// Revision resolves the protocol revision from the MCP-Protocol-Version header.
// An absent header means the legacy revision (the 2026-07-28 spec lets servers that
// support older clients assume an older version; policy-enforcing intermediaries
// SHOULD reject, which the stateless verification below does for the new revision).
func Revision(h http.Header) (string, *ProtoError) {
	vs := h.Values("MCP-Protocol-Version")
	switch len(vs) {
	case 0:
		return RevLegacy, nil
	case 1:
		switch vs[0] {
		case RevStateless, RevLegacy:
			return vs[0], nil
		}
	}
	return "", bad(CodeInvalidRequest, "unsupported protocol version; supported: "+RevStateless+", "+RevLegacy, nil)
}

// methods each revision may carry from client to server. Everything else is refused
// with MethodNotFound (an unscoped capability is worse than a missing one).
var common = []string{"tools/list", "tools/call", "resources/list", "resources/templates/list", "resources/read", "prompts/list", "prompts/get", "completion/complete"}

var methodSets = map[string]map[string]bool{
	RevStateless: set(append([]string{"server/discover"}, common...)),
	RevLegacy:    set(append([]string{"initialize", "ping", "logging/setLevel"}, common...)),
}

func set(l []string) map[string]bool {
	m := make(map[string]bool, len(l))
	for _, s := range l {
		m[s] = true
	}
	return m
}

// MethodAllowed reports whether a client may send this message in this revision.
func MethodAllowed(rev string, m *Message) bool {
	if m.Kind == KindResponse {
		return true
	}
	if m.Kind == KindNotification && strings.HasPrefix(m.Method, "notifications/") {
		return true
	}
	return methodSets[rev][m.Method]
}

// DecodeHeaderValue decodes the =?base64?...?= form used for non-ASCII values.
func DecodeHeaderValue(v string) (string, bool) {
	const pre, suf = "=?base64?", "?="
	if strings.HasPrefix(v, pre) && strings.HasSuffix(v, suf) && len(v) >= len(pre)+len(suf) {
		b, err := base64.StdEncoding.DecodeString(v[len(pre) : len(v)-len(suf)])
		if err != nil {
			return "", false
		}
		return string(b), true
	}
	return v, true
}

func hmismatch(msg string, id json.RawMessage) *ProtoError {
	return &ProtoError{HTTP: 400, Code: CodeHeaderMismatch, Msg: "HeaderMismatch: " + msg, ID: id}
}

// single returns the one value of a header; zero or several values are refused
// (a duplicated header is a classic request-smuggling shape).
func single(h http.Header, name string) (string, bool) {
	vs := h.Values(name)
	if len(vs) != 1 {
		return "", false
	}
	return vs[0], true
}

// VerifyStateless checks the 2026-07-28 header/body contract: MCP-Protocol-Version
// equals params._meta[protocolVersion]; Mcp-Method equals the body method; Mcp-Name
// equals params.name/uri for the named methods. The gateway acts on the BODY only;
// this check refuses requests whose headers (which proxies and WAFs route on) lie.
func VerifyStateless(h http.Header, m *Message) *ProtoError {
	ver, ok := single(h, "MCP-Protocol-Version")
	if !ok || ver != RevStateless {
		return hmismatch("MCP-Protocol-Version", m.ID)
	}
	if m.Kind == KindNotification {
		// The spec states no header or _meta requirement for notifications: the version
		// header is required (above); Mcp-Method is verified when present.
		if vs := h.Values("Mcp-Method"); len(vs) > 1 || (len(vs) == 1 && vs[0] != m.Method) {
			return hmismatch("Mcp-Method", m.ID)
		}
		return nil
	}
	var metaVer string
	if raw, ok := m.Meta[MetaVersionKey]; !ok || json.Unmarshal(raw, &metaVer) != nil || metaVer != ver {
		return hmismatch("params._meta protocolVersion does not match MCP-Protocol-Version", m.ID)
	}
	mh, ok := single(h, "Mcp-Method")
	if !ok || mh != m.Method {
		return hmismatch("Mcp-Method", m.ID)
	}
	if want, named := m.NameOf(); named || isNamedMethod(m.Method) {
		raw, ok := single(h, "Mcp-Name")
		if !ok || !named {
			return hmismatch("Mcp-Name", m.ID)
		}
		got, ok := DecodeHeaderValue(raw)
		if !ok || got != want {
			return hmismatch("Mcp-Name", m.ID)
		}
	}
	return nil
}

func isNamedMethod(method string) bool {
	return method == "tools/call" || method == "prompts/get" || method == "resources/read"
}

// ParamHeaders extracts the x-mcp-header declarations of a tool's inputSchema:
// argument name -> header name suffix.
func ParamHeaders(tool json.RawMessage) map[string]string {
	var t struct {
		InputSchema struct {
			Properties map[string]struct {
				H string `json:"x-mcp-header"`
			} `json:"properties"`
		} `json:"inputSchema"`
	}
	if json.Unmarshal(tool, &t) != nil {
		return nil
	}
	var out map[string]string
	for arg, p := range t.InputSchema.Properties {
		if p.H != "" {
			if out == nil {
				out = map[string]string{}
			}
			out[arg] = p.H
		}
	}
	return out
}

// HasOutputSchema reports whether a tool definition declares an outputSchema.
func HasOutputSchema(tool json.RawMessage) bool {
	var t struct {
		OutputSchema json.RawMessage `json:"outputSchema"`
	}
	return json.Unmarshal(tool, &t) == nil && len(t.OutputSchema) > 0 && string(t.OutputSchema) != "null"
}

// VerifyParams checks Mcp-Param-* headers of a tools/call against the declared
// schema (decl: argument -> header suffix) and the arguments in the body. Headers
// not declared, or whose value differs from the argument, are refused. A declared
// header whose argument is present but whose header is missing is refused too.
func VerifyParams(h http.Header, decl map[string]string, args map[string]json.RawMessage, id json.RawMessage) *ProtoError {
	byHeader := map[string]string{} // canonical header name -> argument
	for arg, suffix := range decl {
		byHeader[http.CanonicalHeaderKey("Mcp-Param-"+suffix)] = arg
	}
	for name, vals := range h {
		if !strings.HasPrefix(name, "Mcp-Param-") {
			continue
		}
		arg, declared := byHeader[name]
		if !declared || len(vals) != 1 {
			return hmismatch(name+" is not declared by the tool", id)
		}
		raw, present := args[arg]
		if !present {
			return hmismatch(name+" present but the argument is absent", id)
		}
		hv, ok := DecodeHeaderValue(vals[0])
		if !ok || !paramEqual(hv, raw) {
			return hmismatch(name, id)
		}
	}
	for name, arg := range byHeader {
		if raw, present := args[arg]; present && string(bytes.TrimSpace(raw)) != "null" {
			if _, ok := h[name]; !ok {
				return hmismatch(name+" is missing", id)
			}
		}
	}
	return nil
}

func paramEqual(hv string, raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return false
	}
	switch {
	case raw[0] == '"':
		var s string
		return json.Unmarshal(raw, &s) == nil && s == hv
	case string(raw) == "true" || string(raw) == "false":
		return string(raw) == hv
	case raw[0] == '-' || (raw[0] >= '0' && raw[0] <= '9'):
		a, e1 := strconv.ParseFloat(string(raw), 64)
		b, e2 := strconv.ParseFloat(hv, 64)
		return e1 == nil && e2 == nil && a == b
	}
	return false
}

// ValidSessionID reports whether v is a legal Mcp-Session-Id (visible ASCII, bounded).
func ValidSessionID(v string) bool {
	if v == "" || len(v) > 256 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// ErrorBody renders a JSON-RPC error response. id is the request's raw id (nil -> null).
func ErrorBody(id json.RawMessage, code int, msg string) []byte {
	if len(bytes.TrimSpace(id)) == 0 || !validID(id) {
		id = json.RawMessage("null")
	}
	m, _ := json.Marshal(msg)
	b := append([]byte(`{"jsonrpc":"2.0","id":`), id...)
	b = append(b, `,"error":{"code":`...)
	b = strconv.AppendInt(b, int64(code), 10)
	b = append(b, `,"message":`...)
	b = append(b, m...)
	return append(b, "}}"...)
}

// ---- tools/list: filtering and pinning ----

// ToolsResult is a parsed tools/list result.
type ToolsResult struct {
	top   map[string]json.RawMessage // result object
	Tools []json.RawMessage
}

// ParseToolsResult extracts the tools of a tools/list JSON-RPC response body.
func ParseToolsResult(body []byte) (*ToolsResult, map[string]json.RawMessage, error) {
	env, err := topLevel(bytes.TrimSpace(body))
	if err != nil {
		return nil, nil, err
	}
	raw, ok := env["result"]
	if !ok {
		return nil, env, errors.New("no result")
	}
	top, err := topLevel(bytes.TrimSpace(raw))
	if err != nil {
		return nil, env, err
	}
	var tools []json.RawMessage
	if t, ok := top["tools"]; ok {
		if err := json.Unmarshal(t, &tools); err != nil {
			return nil, env, err
		}
	}
	return &ToolsResult{top: top, Tools: tools}, env, nil
}

// ToolName is a tool object's name ("" if absent).
func ToolName(tool json.RawMessage) string {
	var t struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(tool, &t)
	return t.Name
}

// Rebuild renders the response with tools replaced by keep, preserving every other
// field of the envelope and the result (nextCursor, _meta, ...).
func (r *ToolsResult) Rebuild(env map[string]json.RawMessage, keep []json.RawMessage) ([]byte, error) {
	tools, err := json.Marshal(keep)
	if err != nil {
		return nil, err
	}
	if keep == nil {
		tools = []byte("[]")
	}
	res := cloneMap(r.top)
	res["tools"] = tools
	rb, err := marshalSorted(res)
	if err != nil {
		return nil, err
	}
	out := cloneMap(env)
	out["result"] = rb
	return marshalSorted(out)
}

func cloneMap(m map[string]json.RawMessage) map[string]json.RawMessage {
	c := make(map[string]json.RawMessage, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

func marshalSorted(m map[string]json.RawMessage) ([]byte, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		b.Write(m[k])
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// Canonical re-serialises a JSON value with sorted keys and no insignificant
// whitespace, so a pin does not move when a server changes formatting only.
func Canonical(raw []byte) ([]byte, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v) // map keys are emitted sorted
}

// Pins is the tool-definition pin store (T8, rug-pull detection). The first
// definition seen for a tool is trusted; a later different definition marks the
// tool Changed until the original definition is seen again or an operator edits
// the pin file. Pins are per server, not per agent: they describe the server.
type Pins struct {
	mu      sync.Mutex
	pins    map[string]string // "server/tool" -> hex sha256 of the canonical definition
	changed map[string]bool
	// fields holds, for pins first seen by this process, a hash per top-level member of the
	// definition, so an alert can say WHAT changed. Pins loaded from a file have none.
	fields map[string]map[string]string
	diff   map[string][]string
	dirty  bool
}

// NewPins returns an empty store, or one seeded from saved.
func NewPins(saved map[string]string) *Pins {
	p := &Pins{pins: map[string]string{}, changed: map[string]bool{}, fields: map[string]map[string]string{}, diff: map[string][]string{}}
	for k, v := range saved {
		p.pins[k] = v
	}
	return p
}

// pinnedDefinition returns the canonical form of everything in a tool definition that a model
// or a client acts on: name, title, description, schemas, annotations and any other member
// EXCEPT _meta, which servers may fill with per-response data. It also returns a hash per member.
func pinnedDefinition(tool json.RawMessage) (sum string, fields map[string]string, err error) {
	top, err := topLevel(bytes.TrimSpace(tool))
	if err != nil {
		return "", nil, err
	}
	delete(top, "_meta")
	fields = make(map[string]string, len(top))
	for k, v := range top {
		c, err := Canonical(v)
		if err != nil {
			return "", nil, err
		}
		top[k] = c
		h := sha256.Sum256(c)
		fields[k] = hex.EncodeToString(h[:8])
	}
	canon, err := marshalSorted(top)
	if err != nil {
		return "", nil, err
	}
	h := sha256.Sum256(canon)
	return hex.EncodeToString(h[:]), fields, nil
}

// Observe records a tool definition and reports (changed, firstSeen).
func (p *Pins) Observe(server string, tool json.RawMessage) (changed, first bool) {
	name := ToolName(tool)
	h, fields, err := pinnedDefinition(tool)
	if name == "" || err != nil {
		return true, false // a tool we cannot even name or canonicalise is not trusted
	}
	key := server + "/" + name
	p.mu.Lock()
	defer p.mu.Unlock()
	old, ok := p.pins[key]
	switch {
	case !ok:
		p.pins[key] = h
		p.fields[key] = fields
		p.dirty = true
		return false, true
	case old == h:
		if p.fields[key] == nil {
			p.fields[key] = fields // a pin loaded from a file, seen unchanged: now diffable
		}
		delete(p.changed, key)
		delete(p.diff, key)
		return false, false
	}
	p.changed[key] = true
	p.diff[key] = differing(p.fields[key], fields)
	return true, false
}

// differing names the members added, removed or modified between two definitions.
func differing(was, is map[string]string) []string {
	if was == nil {
		return nil // the pinned definition is not in memory: only its hash is known
	}
	var out []string
	for k, v := range is {
		if was[k] != v {
			out = append(out, k)
		}
	}
	for k := range was {
		if _, ok := is[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Diff names the members of a changed tool definition that differ from the pin (nil when the
// tool is unchanged or the pinned definition is only known by its hash).
func (p *Pins) Diff(server, tool string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.diff[server+"/"+tool]
}

// Changed reports whether the tool's current definition differs from its pin.
func (p *Pins) Changed(server, tool string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.changed[server+"/"+tool]
}

// Snapshot returns a copy of the pins when they changed since the last Snapshot.
func (p *Pins) Snapshot() (map[string]string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.dirty {
		return nil, false
	}
	p.dirty = false
	c := make(map[string]string, len(p.pins))
	for k, v := range p.pins {
		c[k] = v
	}
	return c, true
}
