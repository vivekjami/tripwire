package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vivekjami/tripwire/internal/inspect"
	"github.com/vivekjami/tripwire/internal/jsonscan"
)

// ---- Mcp-Session-Id ownership (2025-11-25) ----------------------------------------------
//
// Sessions belong to the upstream server; the gateway cannot read them, but it can stop one
// agent from using a session id another agent was given (session fixation / confusion across
// agents behind the same gateway): an id is only accepted from the agent it was issued to, for
// the server that issued it. The table is bounded (cap, idle TTL).

type sessKey struct{ server, id string }

type sessEntry struct {
	agent string
	last  time.Time
}

type mcpSessions struct {
	mu  sync.Mutex
	m   map[sessKey]sessEntry
	max int
	ttl time.Duration
	now func() time.Time
}

func newMCPSessions(max int, ttl time.Duration) *mcpSessions {
	return &mcpSessions{m: map[sessKey]sessEntry{}, max: max, ttl: ttl, now: time.Now}
}

// Add records a session issued by server to agent.
func (s *mcpSessions) Add(server, id, agent string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if len(s.m) >= s.max {
		s.evictLocked(now)
	}
	s.m[sessKey{server, id}] = sessEntry{agent, now}
}

// Owned reports whether the session exists, is unexpired and belongs to agent; it refreshes
// the idle timer on success.
func (s *mcpSessions) Owned(server, id, agent string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := sessKey{server, id}
	e, ok := s.m[k]
	if !ok {
		return false
	}
	now := s.now()
	if now.Sub(e.last) > s.ttl {
		delete(s.m, k)
		return false
	}
	if e.agent != agent {
		return false
	}
	e.last = now
	s.m[k] = e
	return true
}

// Remove forgets a session the server has said no longer exists.
func (s *mcpSessions) Remove(server, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, sessKey{server, id})
}

func (s *mcpSessions) Len() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.m) }

// evictLocked drops expired sessions, then the least recently used ones, until there is room.
func (s *mcpSessions) evictLocked(now time.Time) {
	for k, e := range s.m {
		if now.Sub(e.last) > s.ttl {
			delete(s.m, k)
		}
	}
	for len(s.m) >= s.max {
		var oldest sessKey
		var t time.Time
		first := true
		for k, e := range s.m {
			if first || e.last.Before(t) {
				oldest, t, first = k, e.last, false
			}
		}
		delete(s.m, oldest)
	}
}

// ---- header values ----------------------------------------------------------------------

// encodeHeaderValue renders an argument's text as an Mcp-Name / Mcp-Param-* value: plain when it
// is visible ASCII without edge whitespace and does not look like the sentinel, otherwise
// =?base64?<base64 of UTF-8>?= (2026-07-28 streamable-http).
func encodeHeaderValue(s string) string {
	plain := s != "" && s[0] != ' ' && s[0] != '\t' && s[len(s)-1] != ' ' && s[len(s)-1] != '\t'
	for i := 0; plain && i < len(s); i++ {
		if (s[i] < 0x20 && s[i] != '\t') || s[i] > 0x7e {
			plain = false
		}
	}
	if plain && !(strings.HasPrefix(s, "=?base64?") && strings.HasSuffix(s, "?=")) {
		return s
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
}

// argText is the header form of a scalar argument (strings as is, integers as decimal, booleans
// as true/false); ok=false for null, objects and arrays.
func argText(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "", false
	}
	switch {
	case raw[0] == '"':
		var s string
		return s, json.Unmarshal(raw, &s) == nil
	case string(raw) == "true" || string(raw) == "false":
		return string(raw), true
	case raw[0] == '-' || (raw[0] >= '0' && raw[0] <= '9'):
		f, err := strconv.ParseFloat(string(raw), 64)
		if err != nil {
			return "", false
		}
		return strconv.FormatFloat(f, 'f', -1, 64), true
	}
	return "", false
}

// ---- trace context in _meta (2026-07-28) ------------------------------------------------

var traceparentRE = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)

// injectTraceparent adds params._meta.traceparent when the request has none and tp is a well-formed
// W3C traceparent. The 2026-07-28 revision carries trace context in _meta, not in headers.
// It returns the body unchanged when there is nothing to do.
func injectTraceparent(body []byte, tp string) []byte {
	if !traceparentRE.MatchString(tp) {
		return body
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return body
	}
	raw, ok := top["params"]
	if !ok {
		return body
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(raw, &params) != nil {
		return body
	}
	meta := map[string]json.RawMessage{}
	if m, ok := params["_meta"]; ok {
		if json.Unmarshal(m, &meta) != nil {
			return body
		}
	}
	if _, has := meta["traceparent"]; has {
		return body
	}
	meta["traceparent"], _ = json.Marshal(tp)
	params["_meta"] = marshalObj(meta)
	top["params"] = marshalObj(params)
	return marshalObj(top)
}

func marshalObj(m map[string]json.RawMessage) []byte {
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
	return b.Bytes()
}

// paramHeaders returns the Mcp-Param-* headers of a request (canonical name -> value).
func paramHeaders(h http.Header) map[string]string {
	var out map[string]string
	for k, vs := range h {
		if strings.HasPrefix(k, "Mcp-Param-") && len(vs) == 1 {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = vs[0]
		}
	}
	return out
}

// mcpAppData lists the leaves of the application data inside an MCP message: what an agent
// sends a tool (params.arguments, and the answers it gives a server that asked for input) and
// what a tool returns as data (result.structuredContent, an elicitation reply's result.content).
// There, a member name gives a value its meaning and sensitive values may be JSON numbers.
// Everything else in the message is protocol and is inspected as strings only.
func mcpAppData(body []byte, lim jsonscan.Limits) []inspect.Leaf {
	root, err := jsonscan.Validate(body, lim)
	if err != nil {
		return nil
	}
	var out []inspect.Leaf
	type sub struct{ parent, name string }
	var spans []jsonscan.Span
	for _, s := range []sub{{"params", "arguments"}, {"params", "inputResponses"}, {"result", "structuredContent"}, {"result", "content"}} {
		p, ok := jsonscan.Lookup(body, root, s.parent)
		if !ok {
			continue
		}
		v, ok := jsonscan.Lookup(body, p, s.name)
		if !ok || (s.name == "content" && v.Kind != jsonscan.Object) { // tool results carry content[] blocks: protocol, not data
			continue
		}
		spans = append(spans, v)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].Start < spans[j].Start })
	for _, v := range spans {
		out = inspect.AppendLeaves(out, body, v)
	}
	return out
}

// privatizeCache downgrades result.cacheScope "public" to "private". 2026-07-28 results of
// list/read/discover calls may be marked cacheable by shared caches; the gateway's results are
// per agent (tools/list is filtered to the agent's scope, text is redacted by the agent's policy),
// so a public mark would let one agent's view be served to another.
func privatizeCache(data []byte) []byte {
	if !bytes.Contains(data, []byte(`"cacheScope"`)) {
		return data
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		return data
	}
	var res map[string]json.RawMessage
	if raw, ok := top["result"]; !ok || json.Unmarshal(raw, &res) != nil {
		return data
	}
	if string(bytes.TrimSpace(res["cacheScope"])) != `"public"` {
		return data
	}
	res["cacheScope"] = json.RawMessage(`"private"`)
	top["result"] = marshalObj(res)
	return marshalObj(top)
}
