package gateway

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/vivekjami/tripwire/internal/approvals"
	"github.com/vivekjami/tripwire/internal/auth"
	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/inspect"
	"github.com/vivekjami/tripwire/internal/mcp"
)

// CodeApprovalRequired is the JSON-RPC error code of a call that waits for a human grant.
const CodeApprovalRequired = -32031

type approvalSvc struct {
	store     *approvals.Store
	approvers []config.Approver
	webhook   string
	events    *prometheus.CounterVec // event
	hc        *http.Client
	log       func(msg string, kv ...any)
}

func newApprovals(c config.Approvals, reg prometheus.Registerer, log func(string, ...any)) *approvalSvc {
	ev := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_approval_events_total", Help: "Approval requests and decisions by event: requested, approved, denied, consumed, rejected, webhook_error."}, []string{"event"})
	for _, e := range []string{"requested", "approved", "denied", "consumed", "rejected", "webhook_error"} {
		ev.WithLabelValues(e)
	}
	reg.MustRegister(ev)
	if !c.Enabled {
		return nil
	}
	s := &approvalSvc{approvers: c.Approvers, webhook: c.Webhook, events: ev, hc: &http.Client{Timeout: 2 * time.Second}, log: log}
	s.store = &approvals.Store{PendingTTL: c.PendingTTL, GrantTTL: c.GrantTTL}
	s.store.OnEvent = s.onEvent
	return s
}

// onEvent is the audit trail: a log line, a counter and (best effort) the webhook.
func (s *approvalSvc) onEvent(e approvals.Event) {
	s.events.WithLabelValues(e.Kind).Inc()
	s.log("approval", "event", e.Kind, "approval_id", e.Grant.ID, "agent", e.Grant.Agent, "tool", e.Grant.Tool, "class", e.Grant.Class,
		"approver", e.Grant.Approver, "why", e.Why)
	if s.webhook == "" {
		return
	}
	body, _ := json.Marshal(map[string]any{"event": e.Kind, "time": e.Time, "approval": e.Grant, "why": e.Why})
	go func() {
		resp, err := s.hc.Post(s.webhook, "application/json", bytes.NewReader(body)) //nolint:gosec // operator-configured URL
		if err != nil {
			s.events.WithLabelValues("webhook_error").Inc()
			return
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			s.events.WithLabelValues("webhook_error").Inc()
		}
	}()
}

// approver authenticates a bearer token against the configured approvers (constant time over all of them).
func (s *approvalSvc) approver(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(h, "Bearer ")
	if !ok || tok == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(tok))
	got := []byte(hex.EncodeToString(sum[:]))
	name, found := "", 0
	for _, a := range s.approvers {
		if subtle.ConstantTimeCompare(got, []byte(strings.ToLower(a.TokenSHA256))) == 1 {
			name, found = a.Name, 1
		}
	}
	return name, found == 1
}

// adminHandler adds the approvals API to the admin plane.
//
//	GET  /admin/approvals              pending requests
//	POST /admin/approvals/{id}/approve {"justification": "..."}
//	POST /admin/approvals/{id}/deny    {"justification": "..."}
func (s *Server) adminHandler(base http.Handler) http.Handler {
	svc := s.insp.appr
	if svc == nil {
		return base
	}
	mux := http.NewServeMux()
	mux.Handle("/", base)
	guard := func(h func(w http.ResponseWriter, r *http.Request, who string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			who, ok := svc.approver(r)
			if !ok {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "approver authentication required", http.StatusUnauthorized)
				return
			}
			h(w, r, who)
		}
	}
	mux.HandleFunc("GET /admin/approvals", guard(func(w http.ResponseWriter, _ *http.Request, _ string) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"pending": svc.store.Pending()})
	}))
	decide := func(approve bool) http.HandlerFunc {
		return guard(func(w http.ResponseWriter, r *http.Request, who string) {
			var body struct {
				Justification string `json:"justification"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&body)
			var g approvals.Grant
			var err error
			if approve {
				g, err = svc.store.Approve(r.PathValue("id"), who, body.Justification)
			} else {
				g, err = svc.store.Deny(r.PathValue("id"), who, body.Justification)
			}
			w.Header().Set("Content-Type", "application/json")
			switch err {
			case nil:
				_ = json.NewEncoder(w).Encode(g)
			case approvals.ErrUnknown:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			case approvals.ErrUnavailable:
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			default:
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			}
		})
	}
	mux.HandleFunc("POST /admin/approvals/{id}/approve", decide(true))
	mux.HandleFunc("POST /admin/approvals/{id}/deny", decide(false))
	return mux
}

type approvalOutcome int

const (
	approvalDenied  approvalOutcome = iota // the request was answered (refusal or "approval required")
	approvalGranted                        // a valid grant covers this call: re-run inspection with it
)

// approval handles a tools/call that a require_approval rule stopped. With a valid grant in
// X-Tripwire-Grant the call may proceed once; otherwise a request is opened and the caller is told how
// to retry. Any failure of the approvals service denies.
func (a *mcpAPI) approval(w http.ResponseWriter, r *http.Request, ag *auth.Agent, svc *approvalSvc, ver uint32,
	server, rev string, msg *mcp.Message, v inspect.Verdict, rule string) approvalOutcome {
	tool, _ := msg.Param("name")
	full := server + "/" + tool
	raw, _ := json.Marshal(msg.Arguments())
	hash, err := approvals.CanonicalHash(raw)
	if err != nil {
		a.blockedReq(w, rev, msg.ID, v, rule)
		return approvalDenied
	}
	if gid := r.Header.Get("X-Tripwire-Grant"); gid != "" {
		if err := svc.store.Consume(gid, ag.ID, full, hash, ver); err != nil {
			a.refuseGrant(w, rev, msg.ID, err)
			return approvalDenied
		}
		return approvalGranted
	}
	g, err := svc.store.Request(ag.ID, ag.Tenant, full, hash, v.Class.String(), rule, ver)
	if err != nil { // approval service down: deny
		a.blockedReq(w, rev, msg.ID, v, rule)
		return approvalDenied
	}
	a.m.refusals.WithLabelValues("approval").Inc()
	a.m.requests.WithLabelValues(rev, "blocked").Inc()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(idOrNull(msg.ID)), "error": map[string]any{
		"code": CodeApprovalRequired, "message": "approval required for " + full + " (" + v.Class.String() + ")",
		"data": map[string]any{"approval_id": g.ID, "expires": g.Expires, "retry": "resend the identical call with header X-Tripwire-Grant: " + g.ID + " once it is approved"},
	}})
	writeJSONBytes(w, http.StatusForbidden, append(body, '\n'), "")
	return approvalDenied
}

func idOrNull(id json.RawMessage) []byte {
	if len(bytes.TrimSpace(id)) == 0 {
		return []byte("null")
	}
	return id
}

func (a *mcpAPI) refuseGrant(w http.ResponseWriter, rev string, id json.RawMessage, err error) {
	a.m.refusals.WithLabelValues("approval").Inc()
	a.m.requests.WithLabelValues(rev, "blocked").Inc()
	writeJSONBytes(w, http.StatusForbidden, append(mcp.ErrorBody(id, mcp.CodeBlocked, "grant refused: "+err.Error()), '\n'), "")
}
