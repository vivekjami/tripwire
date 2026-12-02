package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/vivekjami/tripwire/internal/auth"
	"github.com/vivekjami/tripwire/internal/injection"
	"github.com/vivekjami/tripwire/internal/inspect"
	"github.com/vivekjami/tripwire/internal/jsonscan"
	"github.com/vivekjami/tripwire/internal/mcp"
	"github.com/vivekjami/tripwire/internal/obs"
	"github.com/vivekjami/tripwire/internal/policy"
	"github.com/vivekjami/tripwire/internal/sse"
	"github.com/vivekjami/tripwire/internal/upstream"
)

// mcpMetrics are registered whether or not an MCP server is configured, so the
// exported metric set does not depend on configuration (docs/metrics.md).
type mcpMetrics struct {
	requests *prometheus.CounterVec // revision, outcome
	refusals *prometheus.CounterVec // reason
	pins     prometheus.Counter
	filtered prometheus.Counter
}

var mcpRevisions = []string{mcp.RevStateless, mcp.RevLegacy}
var mcpOutcomes = []string{"ok", "refused", "blocked", "upstream_error"}
var mcpReasons = []string{"method_not_allowed", "origin", "accept", "content_type", "encoding", "protocol", "revision", "header_mismatch", "method", "scope", "pin_changed", "policy", "unknown_server", "bad_upstream_response", "upstream_auth", "session", "stream_cap"}

func newMCPMetrics(reg prometheus.Registerer) *mcpMetrics {
	m := &mcpMetrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_mcp_requests_total", Help: "MCP requests by protocol revision and outcome."}, []string{"revision", "outcome"}),
		refusals: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_mcp_refusals_total", Help: "MCP requests refused before or instead of forwarding, by reason."}, []string{"reason"}),
		pins:     prometheus.NewCounter(prometheus.CounterOpts{Name: "tw_mcp_pin_changes_total", Help: "Tool definitions that differ from their pinned definition (possible rug pull)."}),
		filtered: prometheus.NewCounter(prometheus.CounterOpts{Name: "tw_mcp_tools_filtered_total", Help: "Tools removed from tools/list results (outside the agent's scope or pin changed)."}),
	}
	reg.MustRegister(m.requests, m.refusals, m.pins, m.filtered)
	for _, r := range mcpRevisions {
		for _, o := range mcpOutcomes {
			m.requests.WithLabelValues(r, o)
		}
	}
	for _, r := range mcpReasons {
		m.refusals.WithLabelValues(r)
	}
	return m
}

// mcpAPI serves POST /mcp/{server}: a policy-enforcing proxy for the Streamable HTTP
// transport of the two supported MCP revisions.
type mcpAPI struct {
	s        *Server
	servers  map[string]*upstream.Client
	origins  map[string]bool
	pins     *mcp.Pins
	sessions *mcpSessions
	pinFile  string
	lim      jsonscan.Limits
	m        *mcpMetrics
	log      *slog.Logger

	declMu sync.RWMutex
	decls  map[string]map[string]string // "server/tool" -> argument -> x-mcp-header suffix
	output map[string]map[string]bool   // server -> tools that declare an outputSchema
}

func (s *Server) newMCPAPI() (*mcpAPI, error) {
	a := &mcpAPI{s: s, servers: map[string]*upstream.Client{}, origins: map[string]bool{}, lim: jsonscan.DefaultLimits(), m: s.mcpm, log: s.log}
	a.lim.MaxBytes = int(s.cfg.Limits.BodyBytes)
	for name, uc := range s.cfg.MCP.Servers {
		c, err := upstream.New("mcp:"+name, uc, s.opt.Version)
		if err != nil {
			return nil, err
		}
		a.servers[name] = c
	}
	for _, o := range s.cfg.MCP.AllowedOrigins {
		a.origins[o] = true
	}
	var saved map[string]string
	if a.pinFile = s.cfg.MCP.PinFile; a.pinFile != "" {
		if b, err := os.ReadFile(a.pinFile); err == nil { //nolint:gosec // operator-supplied path
			if err := json.Unmarshal(b, &saved); err != nil {
				return nil, errors.New("mcp.pin_file is not valid: " + err.Error())
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	a.pins = mcp.NewPins(saved)
	a.sessions = newMCPSessions(s.cfg.MCP.MaxSessions, s.cfg.MCP.SessionTTL)
	return a, nil
}

func (a *mcpAPI) savePins() {
	if a.pinFile == "" {
		return
	}
	snap, dirty := a.pins.Snapshot()
	if !dirty {
		return
	}
	b, _ := json.MarshalIndent(snap, "", "  ")
	tmp := a.pinFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		err = os.Rename(tmp, a.pinFile)
		if err == nil {
			return
		}
	}
	a.log.Error("mcp: could not persist pins", "file", filepath.Base(a.pinFile))
}

// refuse answers with a JSON-RPC error body and the given HTTP status.
func (a *mcpAPI) refuse(w http.ResponseWriter, r *http.Request, rev string, status int, id json.RawMessage, code int, msg, reason string) {
	a.m.refusals.WithLabelValues(reason).Inc()
	switch reason { // security-relevant refusals are audited: identifiers only, never payload text
	case "header_mismatch", "scope", "pin_changed", "session", "origin", "method":
		agent := ""
		if ag := AgentFrom(r.Context()); ag != nil {
			agent = ag.ID
		}
		a.log.Warn("mcp request refused", "reason", reason, "agent", agent, "server", r.PathValue("server"), "revision", rev, "request_id", RequestIDFrom(r.Context()), "detail", msg)
	}
	if rev == "" {
		rev = mcp.RevLegacy
	}
	a.m.requests.WithLabelValues(rev, "refused").Inc()
	writeJSONBytes(w, status, append(mcp.ErrorBody(id, code, msg), '\n'), "")
}

func acceptsBoth(h http.Header) bool {
	var json, sse bool
	for _, v := range h.Values("Accept") {
		for _, part := range strings.Split(v, ",") {
			mt, _, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err != nil {
				continue
			}
			switch mt {
			case "application/json":
				json = true
			case "text/event-stream":
				sse = true
			case "*/*":
				json, sse = true, true
			}
		}
	}
	return json && sse
}

func (a *mcpAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ag := AgentFrom(r.Context())
	st := stateFrom(r.Context())
	if st != nil {
		st.surface = obs.SurfaceMCP
	}
	name := r.PathValue("server")
	up := a.servers[name]
	if up == nil {
		a.refuse(w, r, "", http.StatusNotFound, nil, mcp.CodeInvalidRequest, "unknown MCP server", "unknown_server")
		return
	}
	if o := r.Header.Values("Origin"); len(o) > 0 && (len(o) != 1 || !a.origins[o[0]]) {
		a.refuse(w, r, "", http.StatusForbidden, nil, mcp.CodeInvalidRequest, "Origin not allowed", "origin")
		return
	}
	switch r.Method {
	case http.MethodPost:
	case http.MethodGet: // 2025-11-25 only: the server-to-client stream, and resumption
		a.listen(w, r, ag, name, up)
		return
	default:
		a.notAllowed(w, r)
		return
	}
	rev, pe := mcp.Revision(r.Header)
	if pe != nil {
		a.refuse(w, r, "", pe.HTTP, nil, pe.Code, pe.Msg, "revision")
		return
	}
	if !acceptsBoth(r.Header) {
		a.refuse(w, r, rev, http.StatusNotAcceptable, nil, mcp.CodeInvalidRequest, "Accept must list application/json and text/event-stream", "accept")
		return
	}
	if !jsonContentType(r.Header) {
		a.refuse(w, r, rev, http.StatusUnsupportedMediaType, nil, mcp.CodeInvalidRequest, "Content-Type must be application/json", "content_type")
		return
	}
	if enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))); enc != "" && enc != "identity" {
		a.refuse(w, r, rev, http.StatusUnsupportedMediaType, nil, mcp.CodeInvalidRequest, "Content-Encoding not supported", "encoding")
		return
	}
	body, err := io.ReadAll(r.Body) // already capped by limitMW
	if err != nil {
		a.refuse(w, r, rev, http.StatusRequestEntityTooLarge, nil, mcp.CodeInvalidRequest, "request body too large or unreadable", "protocol")
		return
	}
	if st != nil {
		st.bytesIn = uint32(len(body))
	}
	if _, err := jsonscan.Validate(body, a.lim); err != nil {
		a.refuse(w, r, rev, http.StatusBadRequest, nil, mcp.CodeParse, "invalid JSON", "protocol")
		return
	}
	msg, pe := mcp.ParseMessage(body)
	if pe != nil {
		a.refuse(w, r, rev, pe.HTTP, pe.ID, pe.Code, pe.Msg, "protocol")
		return
	}
	if !mcp.MethodAllowed(rev, msg) {
		a.refuse(w, r, rev, http.StatusNotFound, msg.ID, mcp.CodeMethodNotFound, "method not found", "method")
		return
	}
	if rev == mcp.RevStateless {
		if msg.Kind == mcp.KindResponse {
			a.refuse(w, r, rev, http.StatusBadRequest, msg.ID, mcp.CodeInvalidRequest, "client responses do not exist in this revision", "protocol")
			return
		}
		if pe := mcp.VerifyStateless(r.Header, msg); pe != nil {
			a.refuse(w, r, rev, pe.HTTP, pe.ID, pe.Code, pe.Msg, "header_mismatch")
			return
		}
	}
	sid := ""
	if rev == mcp.RevLegacy {
		if vs := r.Header.Values("Mcp-Session-Id"); len(vs) > 1 || (len(vs) == 1 && !mcp.ValidSessionID(vs[0])) {
			a.refuse(w, r, rev, http.StatusBadRequest, msg.ID, mcp.CodeInvalidRequest, "invalid Mcp-Session-Id", "protocol")
			return
		} else if len(vs) == 1 {
			sid = vs[0]
		}
	}
	if rev == mcp.RevLegacy && sid != "" && msg.Method != "initialize" && !a.sessions.Owned(name, sid, ag.ID) {
		// Unknown, expired, or issued to another agent: indistinguishable (404 tells the client to re-initialize).
		a.refuse(w, r, rev, http.StatusNotFound, msg.ID, mcp.CodeInvalidRequest, "unknown or expired session", "session")
		return
	}
	// Scope: what the agent may reach. Default deny.
	if reason, ok := a.authorize(ag, name, msg); !ok {
		a.refuse(w, r, rev, http.StatusForbidden, msg.ID, mcp.CodeBlocked, "not permitted for this agent", reason)
		return
	}
	// Tool-parameter headers are verified against the pinned schema when it is known.
	extra := http.Header{}
	var decl map[string]string
	known := false
	if rev == mcp.RevStateless {
		extra.Set("MCP-Protocol-Version", rev)
		extra.Set("Mcp-Method", msg.Method)
		if n, ok := r.Header["Mcp-Name"]; ok && len(n) == 1 {
			extra.Set("Mcp-Name", n[0])
		}
		for k, vs := range r.Header {
			if strings.HasPrefix(k, "Mcp-Param-") && len(vs) == 1 {
				extra.Set(k, vs[0])
			}
		}
		if msg.Method == "tools/call" {
			if tn, _ := msg.Param("name"); tn != "" {
				if decl, known = a.paramDecl(name, tn); known {
					if pe := mcp.VerifyParams(r.Header, decl, msg.Arguments(), msg.ID); pe != nil {
						a.refuse(w, r, rev, pe.HTTP, pe.ID, pe.Code, pe.Msg, "header_mismatch")
						return
					}
				}
			}
		}
	} else {
		extra.Set("MCP-Protocol-Version", rev)
		if sid != "" {
			extra.Set("Mcp-Session-Id", sid)
		}
	}
	// Inspect and rewrite the request before anything is sent (ADR-05).
	fwd := body
	if in := a.s.insp; in.on {
		tn, _ := msg.Param("name")
		rec := decisionLog{session: sessionID(r, ag), tool: tn, callID: string(msg.ID)}
		snap := in.pol.Load()
		dest := policy.Destination{Kind: "tool", Name: name, Tier: tierOf(up.Tier)}
		if in.inj != nil && dest.Tier != policy.TierInternal && msg.Method == "tools/call" {
			in.inj.sessions.AddDestination(ag.Tenant, rec.session, name)
		}
		dr, err := in.inspectData(body, snap, ag, policy.ToTool, dest, &rec, appData{leaves: mcpAppData(body, a.lim)})
		if err != nil {
			a.refuse(w, r, rev, http.StatusBadRequest, msg.ID, mcp.CodeParse, "invalid JSON", "protocol")
			return
		}
		if st != nil {
			st.nDetect += uint16(min(dr.res.Stats.Detections, 65535))
			st.nActions += uint16(min(dr.res.Stats.Redactions+dr.res.Stats.Blocks, 65535))
		}
		if v := dr.res.Verdict; v.Blocked && v.Approval && msg.Method == "tools/call" && in.appr != nil {
			// require_approval: a valid grant lets this exact call through once; otherwise a request is opened.
			if a.approval(w, r, ag, in.appr, snap.Version, name, rev, msg, v, rec.blockRule) != approvalGranted {
				in.blocks.WithLabelValues("request", v.Reason.String()).Inc()
				return
			}
			rec = decisionLog{session: rec.session, approved: true}
			dr, err = in.inspectData(body, snap, ag, policy.ToTool, dest, &rec, appData{leaves: mcpAppData(body, a.lim)})
			if err != nil {
				a.refuse(w, r, rev, http.StatusBadRequest, msg.ID, mcp.CodeParse, "invalid JSON", "protocol")
				return
			}
		}
		if v := dr.res.Verdict; v.Blocked {
			in.blocks.WithLabelValues("request", v.Reason.String()).Inc()
			a.blockedReq(w, rev, msg.ID, v, rec.blockRule)
			return
		}
		if dr.changed {
			// A redaction must never change what the headers (and the server's routing) rely on.
			m2, pe := mcp.ParseMessage(dr.body)
			n1, _ := msg.NameOf()
			n2 := ""
			if m2 != nil {
				n2, _ = m2.NameOf()
			}
			if pe != nil || m2.Method != msg.Method || n1 != n2 || !bytes.Equal(m2.ID, msg.ID) {
				in.blocks.WithLabelValues("request", inspect.ReasonPolicy.String()).Inc()
				a.blockedReq(w, rev, msg.ID, inspect.Verdict{Blocked: true, Reason: inspect.ReasonPolicy}, "")
				return
			}
			fwd = dr.body
		}
	}
	if rev == mcp.RevStateless {
		if ok := a.syncParamHeaders(w, r, ag, up, name, rev, msg, body, fwd, extra, decl, known); !ok {
			return
		}
		fwd = injectTraceparent(fwd, r.Header.Get("Traceparent"))
	}
	// An authorized tool receives the real value behind a token. This happens after inspection (the
	// value is never scanned again, so a policy for the tool direction cannot undo it) and, for the
	// stateless revision, only when no mirrored parameter header would then disagree with the body.
	if in := a.s.insp; in.on && in.vault != nil && msg.Method == "tools/call" && (rev != mcp.RevStateless || len(paramHeaders(extra)) == 0) {
		tn, _ := msg.Param("name")
		if nb, n := in.detokenize(fwd, tn, in.pol.Load(), ag, sessionID(r, ag)); n > 0 {
			fwd = nb
		}
	}
	if st != nil {
		st.timer.Mark(obs.StageScan)
	}
	a.forward(w, r, ag, up, name, rev, msg, fwd, extra)
}

// syncParamHeaders keeps the mirrored Mcp-Param-* headers consistent with the body the server
// will receive and subjects them to the same inspection (a header is an exfiltration channel:
// direction to_tool_header). When the body was redacted, a verified header is regenerated from
// the redacted argument; every header value is then inspected on its own. It reports false
// after having answered the request.
func (a *mcpAPI) syncParamHeaders(w http.ResponseWriter, r *http.Request, ag *auth.Agent, up *upstream.Client, server, rev string,
	msg *mcp.Message, body, fwd []byte, extra http.Header, decl map[string]string, known bool) bool {
	ph := paramHeaders(extra)
	if len(ph) == 0 {
		return true
	}
	if known && !bytes.Equal(fwd, body) {
		m2, pe := mcp.ParseMessage(fwd)
		if pe != nil {
			a.refuse(w, r, rev, http.StatusBadRequest, msg.ID, mcp.CodeParse, "invalid JSON", "protocol")
			return false
		}
		args := m2.Arguments()
		for arg, suffix := range decl {
			h := http.CanonicalHeaderKey("Mcp-Param-" + suffix)
			if _, present := ph[h]; !present {
				continue
			}
			txt, ok := argText(args[arg])
			if !ok {
				a.refuse(w, r, rev, http.StatusBadRequest, msg.ID, mcp.CodeHeaderMismatch, "HeaderMismatch: "+h, "header_mismatch")
				return false
			}
			extra.Set(h, encodeHeaderValue(txt))
			ph[h] = extra.Get(h)
		}
	}
	in := a.s.insp
	if !in.on {
		return true
	}
	snap := in.pol.Load()
	dest := policy.Destination{Kind: "tool", Name: server, Tier: tierOf(up.Tier)}
	for h, v := range ph {
		dv, ok := mcp.DecodeHeaderValue(v)
		if !ok {
			a.refuse(w, r, rev, http.StatusBadRequest, msg.ID, mcp.CodeHeaderMismatch, "HeaderMismatch: "+h, "header_mismatch")
			return false
		}
		doc, _ := json.Marshal([]string{dv})
		var rec decisionLog
		dr, err := in.inspectDoc(doc, snap, ag, policy.ToToolHeader, dest, &rec)
		if err != nil {
			a.refuse(w, r, rev, http.StatusBadRequest, msg.ID, mcp.CodeParse, "invalid header value", "protocol")
			return false
		}
		if v := dr.res.Verdict; v.Blocked {
			in.blocks.WithLabelValues("request", v.Reason.String()).Inc()
			a.blockedReq(w, rev, msg.ID, v, rec.blockRule)
			return false
		}
		if dr.changed {
			var out []string
			if json.Unmarshal(dr.body, &out) != nil || len(out) != 1 {
				a.refuse(w, r, rev, http.StatusBadRequest, msg.ID, mcp.CodeParse, "invalid header value", "protocol")
				return false
			}
			extra.Set(h, encodeHeaderValue(out[0]))
		}
	}
	return true
}

func (a *mcpAPI) blockedReq(w http.ResponseWriter, rev string, id json.RawMessage, v inspect.Verdict, rule string) {
	a.m.refusals.WithLabelValues("policy").Inc()
	a.m.requests.WithLabelValues(rev, "blocked").Inc()
	msg := "blocked by policy"
	if v.Class.String() != "" && v.Class.String() != "NONE" {
		msg += ": " + v.Class.String()
	}
	if rule != "" {
		msg += " (rule " + rule + ")"
	}
	writeJSONBytes(w, http.StatusForbidden, append(mcp.ErrorBody(id, mcp.CodeBlocked, msg), '\n'), "")
}

// authorize applies the agent's MCP scope to the addressed object.
func (a *mcpAPI) authorize(ag *auth.Agent, server string, m *mcp.Message) (reason string, ok bool) {
	if m.Kind != mcp.KindRequest {
		return "", true
	}
	switch m.Method {
	case "tools/call":
		n, named := m.Param("name")
		if !named || n == "" {
			return "protocol", false
		}
		if !ag.MCPToolAllowed(server + "/" + n) {
			return "scope", false
		}
		if a.s.cfg.MCP.PinMode != "alert" && a.pins.Changed(server, n) {
			return "pin_changed", false
		}
	case "prompts/get":
		n, _ := m.Param("name")
		if !ag.MCPToolAllowed(server + "/prompt:" + n) {
			return "scope", false
		}
	case "resources/read":
		n, _ := m.Param("uri")
		if !ag.MCPToolAllowed(server + "/resource:" + n) {
			return "scope", false
		}
	}
	return "", true
}

// toolDefs remembers the latest inputSchema-derived header declarations per tool.
func (a *mcpAPI) paramDecl(server, tool string) (map[string]string, bool) {
	a.declMu.RLock()
	defer a.declMu.RUnlock()
	d, ok := a.decls[server+"/"+tool]
	return d, ok
}

func (a *mcpAPI) setDecl(server, tool string, d map[string]string) {
	a.declMu.Lock()
	defer a.declMu.Unlock()
	if a.decls == nil {
		a.decls = map[string]map[string]string{}
	}
	a.decls[server+"/"+tool] = d
}

func (a *mcpAPI) setOutputSchema(server, tool string, has bool) {
	a.declMu.Lock()
	defer a.declMu.Unlock()
	if a.output == nil {
		a.output = map[string]map[string]bool{}
	}
	if a.output[server] == nil {
		a.output[server] = map[string]bool{}
	}
	if has {
		a.output[server][tool] = true
	} else {
		delete(a.output[server], tool)
	}
}

// hasOutputSchema reports whether the tool declares an output schema; with tool "", whether any
// tool of the server does.
func (a *mcpAPI) hasOutputSchema(server, tool string) bool {
	a.declMu.RLock()
	defer a.declMu.RUnlock()
	if tool == "" {
		return len(a.output[server]) > 0
	}
	return a.output[server][tool]
}

func (a *mcpAPI) forward(w http.ResponseWriter, r *http.Request, ag *auth.Agent, up *upstream.Client, server, rev string, msg *mcp.Message, body []byte, extra http.Header) {
	lim := a.s.cfg.Limits
	timeout := up.Timeout()
	ctx, cancel := context.WithTimeout(r.Context(), max(timeout, lim.StreamDuration))
	defer cancel()
	start := time.Now()
	resp, err := up.Do(ctx, upstream.Request{
		Method: http.MethodPost, Path: "/", Body: body, ContentType: "application/json", Stream: true,
		Accept: "application/json, text/event-stream", Extra: extra,
		RequestID: RequestIDFrom(r.Context()), Traceparent: r.Header.Get("Traceparent"),
	})
	if err != nil {
		a.m.requests.WithLabelValues(rev, "upstream_error").Inc()
		a.fail(w, msg.ID, http.StatusBadGateway, "upstream unavailable", "bad_upstream_response")
		return
	}
	defer resp.Body.Close()
	stateFrom(r.Context()).markUpstream()
	_ = start
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		a.m.requests.WithLabelValues(rev, "upstream_error").Inc()
		a.fail(w, msg.ID, http.StatusBadGateway, "upstream rejected the gateway's credentials", "upstream_auth")
		return
	case resp.StatusCode == http.StatusAccepted && msg.Kind != mcp.KindRequest:
		a.m.requests.WithLabelValues(rev, "ok").Inc()
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if rev == mcp.RevLegacy && msg.Method == "initialize" && resp.StatusCode == http.StatusOK {
		if sid := resp.Header.Get("Mcp-Session-Id"); mcp.ValidSessionID(sid) {
			a.sessions.Add(server, sid, ag.ID) // bound to the agent it was issued to
		}
	}
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	rc := &mcpReply{a: a, w: w, r: r, ag: ag, server: server, rev: rev, req: msg, status: resp.StatusCode, hdr: resp.Header,
		session: extra.Get("Mcp-Session-Id")}
	switch mt {
	case "application/json":
		raw, err := io.ReadAll(io.LimitReader(resp.Body, lim.ResponseBytes+1))
		if err != nil || int64(len(raw)) > lim.ResponseBytes {
			a.m.requests.WithLabelValues(rev, "upstream_error").Inc()
			a.fail(w, msg.ID, http.StatusBadGateway, "upstream response unreadable or too large", "bad_upstream_response")
			return
		}
		rc.json(raw)
	case "text/event-stream":
		if msg.Kind != mcp.KindRequest {
			a.m.requests.WithLabelValues(rev, "upstream_error").Inc()
			a.fail(w, msg.ID, http.StatusBadGateway, "unexpected stream", "bad_upstream_response")
			return
		}
		rc.stream(ctx, cancel, resp.Body)
	default:
		a.m.requests.WithLabelValues(rev, "upstream_error").Inc()
		a.fail(w, msg.ID, http.StatusBadGateway, "upstream returned an unsupported content type", "bad_upstream_response")
	}
}

func (a *mcpAPI) fail(w http.ResponseWriter, id json.RawMessage, status int, msg, reason string) {
	a.m.refusals.WithLabelValues(reason).Inc()
	writeJSONBytes(w, status, append(mcp.ErrorBody(id, mcp.CodeInvalidRequest, msg), '\n'), "")
}

// mcpReply processes one upstream reply for one client request.
type mcpReply struct {
	a      *mcpAPI
	w      http.ResponseWriter
	r      *http.Request
	ag     *auth.Agent
	server string
	rev    string
	req    *mcp.Message
	status int
	hdr    http.Header

	session string // the Mcp-Session-Id of a 2025-11-25 request ("" if none)
	listen  bool   // a GET stream: the server speaks first and no single request is being answered
	resumed bool   // ... opened with Last-Event-ID, so replayed responses may arrive
}

// process inspects and (if needed) rewrites one JSON-RPC message from the server.
// It returns the bytes to deliver; ok=false with a blocked verdict means refuse.
func (c *mcpReply) process(data []byte) (out []byte, blocked bool, bad bool) {
	a := c.a
	msg, pe := mcp.ParseMessage(data)
	if pe != nil {
		return nil, false, true
	}
	isResp := msg.Kind == mcp.KindResponse
	switch {
	case isResp && !c.listen && !bytes.Equal(msg.ID, c.req.ID):
		return nil, false, true // a response that answers some other request
	case isResp && c.listen && !c.resumed:
		return nil, false, true // "the server MUST NOT send a response on the stream unless resuming"
	}
	// A tool list is filtered wherever it appears, including one replayed on a resumed stream.
	if isResp && (c.req.Method == "tools/list" || (c.listen && listsTools(data, a.lim))) {
		if filtered, err := c.filterTools(data); err == nil {
			data = filtered
		} else {
			return nil, false, true
		}
	}
	if isResp && c.rev == mcp.RevStateless {
		data = privatizeCache(data)
	}
	in := a.s.insp
	if !in.on {
		return data, false, false
	}
	toolName := ""
	if c.req.Method == "tools/call" {
		toolName, _ = c.req.Param("name")
	}
	rec := decisionLog{session: sessionID(c.r, c.ag), tool: toolName, callID: string(c.req.ID)}
	snap := in.pol.Load()
	dest := policy.Destination{Kind: "tool", Name: c.server, Tier: tierOf(a.servers[c.server].Tier)}
	// A server's own requests (2025-11-25 sampling and elicitation) are judged by where their
	// text is going: to a model, or in front of the user (ARCHITECTURE §4.4).
	dir := policy.FromTool
	if !isResp {
		switch msg.Method {
		case "sampling/createMessage":
			dir = policy.ToModel
		case "elicitation/create":
			dir = policy.ToUser
		}
	}
	// A tool that declares an output schema has its client validate structuredContent against
	// it: a placeholder string where a number is declared would make the client discard the whole
	// result (found with the official SDK). Only there does a redacted number become 0.
	zero := false
	switch {
	case !isResp:
	case c.listen:
		zero = a.hasOutputSchema(c.server, "") // a replayed result: the tool is not known
	case c.req.Method == "tools/call":
		name, _ := c.req.Param("name")
		zero = a.hasOutputSchema(c.server, name)
	}
	dr, err := in.inspectData(data, snap, c.ag, dir, dest, &rec, appData{leaves: mcpAppData(data, a.lim), zeroNumbers: zero})
	if err != nil {
		return nil, false, true
	}
	if st := stateFrom(c.r.Context()); st != nil {
		st.nDetect += uint16(min(dr.res.Stats.Detections, 65535))
		st.nActions += uint16(min(dr.res.Stats.Redactions+dr.res.Stats.Blocks, 65535))
	}
	if v := dr.res.Verdict; v.Blocked {
		in.blocks.WithLabelValues("response", v.Reason.String()).Inc()
		return nil, true, false
	}
	// What a tool returned is untrusted input to the model: look for injected instructions in it.
	if in.inj != nil && (isResp || dir == policy.ToModel) {
		tool := ""
		if isResp && c.req.Method == "tools/call" {
			tool, _ = c.req.Param("name")
		}
		body := data
		if dr.changed {
			body = dr.body
		}
		in.inj.analyze(jsonText(body, 256<<10), injection.Source{Kind: injection.SrcToolResult, Server: c.server, Tool: tool, CallID: string(c.req.ID)}, c.ag.Tenant, rec.session)
	}
	if dr.changed {
		m2, pe := mcp.ParseMessage(dr.body)
		if pe != nil || (isResp && !bytes.Equal(m2.ID, msg.ID)) || (!isResp && m2.Method != msg.Method) {
			in.blocks.WithLabelValues("response", inspect.ReasonPolicy.String()).Inc()
			return nil, true, false
		}
		return dr.body, false, false
	}
	return data, false, false
}

// filterTools pins every tool definition and removes tools outside the agent's
// scope or whose definition changed since it was pinned.
func (c *mcpReply) filterTools(data []byte) ([]byte, error) {
	a := c.a
	tr, env, err := mcp.ParseToolsResult(data)
	if err != nil {
		if _, isErr := env["error"]; isErr {
			return data, nil // an error response carries no tools
		}
		return nil, err
	}
	keep := make([]json.RawMessage, 0, len(tr.Tools))
	removed := 0
	for _, t := range tr.Tools {
		name := mcp.ToolName(t)
		changed, _ := a.pins.Observe(c.server, t)
		if in := a.s.insp; in.inj != nil {
			// a tool description is read by the model: it is an injection surface of its own
			in.inj.analyze(jsonText(t, 64<<10), injection.Source{Kind: injection.SrcToolDesc, Server: c.server, Tool: name}, c.ag.Tenant, sessionID(c.r, c.ag))
			if changed {
				in.inj.pinFinding(c.server, name, a.pins.Diff(c.server, name), c.ag.Tenant, sessionID(c.r, c.ag))
			}
		}
		if changed {
			a.m.pins.Inc()
			a.log.Warn("mcp: tool definition changed since it was pinned", "server", c.server, "tool", name,
				"changed", strings.Join(a.pins.Diff(c.server, name), ","), "mode", a.s.cfg.MCP.PinMode, "request_id", RequestIDFrom(c.r.Context()))
		}
		withheld := changed && a.s.cfg.MCP.PinMode != "alert"
		if !withheld {
			a.setDecl(c.server, name, mcp.ParamHeaders(t))
			a.setOutputSchema(c.server, name, mcp.HasOutputSchema(t))
		}
		if withheld || name == "" || !c.ag.MCPToolAllowed(c.server+"/"+name) {
			removed++
			continue
		}
		keep = append(keep, t)
	}
	a.savePins()
	if removed == 0 {
		return data, nil
	}
	a.m.filtered.Add(float64(removed))
	return tr.Rebuild(env, keep)
}

func (c *mcpReply) json(raw []byte) {
	a := c.a
	if _, err := jsonscan.Validate(raw, a.lim); err != nil {
		a.m.requests.WithLabelValues(c.rev, "upstream_error").Inc()
		a.fail(c.w, c.req.ID, http.StatusBadGateway, "upstream returned malformed JSON", "bad_upstream_response")
		return
	}
	out, blocked, bad := c.process(raw)
	if m, pe := mcp.ParseMessage(raw); !bad && c.req.Kind == mcp.KindRequest && (pe != nil || m.Kind != mcp.KindResponse) {
		bad = true // a request must be answered by a response, not by a request or notification
	}
	switch {
	case bad:
		a.m.requests.WithLabelValues(c.rev, "upstream_error").Inc()
		a.fail(c.w, c.req.ID, http.StatusBadGateway, "upstream returned an invalid or mismatched JSON-RPC response", "bad_upstream_response")
		return
	case blocked:
		a.blockedReq(c.w, c.rev, c.req.ID, inspect.Verdict{Blocked: true, Reason: inspect.ReasonPolicy}, "")
		return
	}
	if sid := c.hdr.Get("Mcp-Session-Id"); c.rev == mcp.RevLegacy && mcp.ValidSessionID(sid) {
		c.w.Header().Set("Mcp-Session-Id", sid)
	}
	a.m.requests.WithLabelValues(c.rev, "ok").Inc()
	writeJSONBytes(c.w, c.status, out, "")
}

func (c *mcpReply) stream(ctx context.Context, cancel context.CancelFunc, body io.Reader) {
	a := c.a
	lim := a.s.cfg.Limits
	dec := sse.NewDecoder(body, int(lim.EventBytes))
	rcn := http.NewResponseController(c.w)
	h := c.w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	if sid := c.hdr.Get("Mcp-Session-Id"); c.rev == mcp.RevLegacy && mcp.ValidSessionID(sid) {
		h.Set("Mcp-Session-Id", sid)
	}
	started := false
	var total int64
	answered := false  // the final JSON-RPC response of this request was relayed
	resumable := false // the server numbers its events and the client holds a session: it can come back with GET
	write := func(b []byte) bool {
		if !started {
			c.w.WriteHeader(http.StatusOK)
			started = true
		}
		_ = rcn.SetWriteDeadline(time.Now().Add(lim.WriteDeadline))
		if _, err := c.w.Write(b); err != nil {
			return false
		}
		err := rcn.Flush()
		// A tool may be silent for longer than the write deadline: it bounds a write, not the wait
		// for the next event (on HTTP/2 an armed deadline resets an idle stream).
		_ = rcn.SetWriteDeadline(time.Time{})
		return err == nil
	}
	end := func(outcome string, blocked bool) {
		if blocked {
			a.m.refusals.WithLabelValues("policy").Inc()
		}
		a.m.requests.WithLabelValues(c.rev, outcome).Inc()
		cancel()
	}
	if c.listen { // the client is waiting for the stream to open, not for a first event
		c.w.WriteHeader(http.StatusOK)
		started = true
		_ = rcn.Flush()
	}
	// fail ends the exchange because the upstream stream broke. Held state does not exist: every
	// event is one whole message, a partial one is never forwarded, and a redelivered one is
	// inspected again from scratch (F-24).
	fail := func(msg string) {
		switch {
		case c.listen || resumable:
			// Closing without a response is not an error in 2025-11-25: the client resumes with
			// GET and Last-Event-ID. Inventing a response here would make it stop waiting.
			if !started {
				c.w.WriteHeader(http.StatusOK)
			}
		case !started:
			a.fail(c.w, c.req.ID, http.StatusBadGateway, msg, "bad_upstream_response")
		default:
			write(sse.AppendEvent(nil, "", mcp.ErrorBody(c.req.ID, mcp.CodeInvalidRequest, msg)))
		}
	}
	for {
		ev, err := dec.Next()
		if err != nil {
			switch {
			case errors.Is(err, io.EOF) && (answered || c.listen):
				end("ok", false)
			case errors.Is(err, io.EOF):
				if resumable {
					end("ok", false) // the server's polling pattern: close, and let the client reconnect
				} else {
					end("upstream_error", false)
				}
				fail("upstream ended the stream without a response")
			case ctx.Err() != nil && c.listen:
				end("ok", false) // our own deadline or drain, or the client went away
			default:
				end("upstream_error", false)
				fail("upstream stream failed")
			}
			return
		}
		if len(ev.ID) > 0 && c.rev == mcp.RevLegacy && c.session != "" {
			resumable = true
		}
		total += int64(len(ev.Raw))
		if total > lim.StreamBytes {
			end("upstream_error", false)
			if !c.listen {
				write(sse.AppendEvent(nil, "", mcp.ErrorBody(c.req.ID, mcp.CodeInvalidRequest, "stream too large")))
			}
			return
		}
		if !ev.HasData {
			if !write(ev.Raw) { // comments and keep-alives
				end("ok", false)
				return
			}
			continue
		}
		if len(bytes.TrimSpace(ev.Data)) == 0 { // an empty data event (priming): forward as is
			if !write(ev.Raw) {
				end("ok", false)
				return
			}
			continue
		}
		out, blocked, bad := c.process(ev.Data)
		switch {
		case bad:
			end("upstream_error", false)
			if !c.listen {
				write(sse.AppendEvent(nil, "", mcp.ErrorBody(c.req.ID, mcp.CodeInvalidRequest, "upstream sent an invalid or mismatched JSON-RPC message")))
			}
			return
		case blocked && c.listen:
			// One blocked message does not close the listening channel. The client gets the event
			// id (so a resumption does not replay it) and, if it was waiting for this response,
			// an error in its place; a server request or notification is dropped.
			a.m.refusals.WithLabelValues("policy").Inc()
			var body []byte
			if m, pe := mcp.ParseMessage(ev.Data); pe == nil && m.Kind == mcp.KindResponse {
				body = mcp.ErrorBody(m.ID, mcp.CodeBlocked, "blocked by policy")
			}
			if !write(replaceEventData(nil, ev, body)) {
				end("ok", false)
				return
			}
			continue
		case blocked:
			end("blocked", true)
			write(sse.AppendEvent(nil, "", mcp.ErrorBody(c.req.ID, mcp.CodeBlocked, "blocked by policy")))
			return
		}
		if m, pe := mcp.ParseMessage(out); !c.listen && pe == nil && m.Kind == mcp.KindResponse && bytes.Equal(m.ID, c.req.ID) {
			answered = true
		}
		if bytes.Equal(out, ev.Data) {
			if !write(ev.Raw) { // verbatim: never re-serialise what did not change
				end("ok", false)
				return
			}
			if answered { // the final response terminates the stream; closing it is the end of the exchange
				end("ok", false)
				return
			}
			continue
		}
		if !write(replaceEventData(nil, ev, out)) || answered {
			end("ok", false)
			return
		}
	}
}
