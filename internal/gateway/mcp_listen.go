package gateway

import (
	"bytes"
	"context"
	"mime"
	"net/http"
	"strings"

	"github.com/vivekjami/tripwire/internal/auth"
	"github.com/vivekjami/tripwire/internal/jsonscan"
	"github.com/vivekjami/tripwire/internal/mcp"
	"github.com/vivekjami/tripwire/internal/sse"
	"github.com/vivekjami/tripwire/internal/upstream"
)

// maxEventID bounds a Last-Event-ID header.
const maxEventID = 1024

func (a *mcpAPI) notAllowed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Allow", "GET, POST")
	a.refuse(w, r, "", http.StatusMethodNotAllowed, nil, mcp.CodeInvalidRequest, "method not allowed", "method_not_allowed")
}

func validEventID(v string) bool {
	if v == "" || len(v) > maxEventID {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f {
			return false
		}
	}
	return true
}

// listen serves the 2025-11-25 GET stream: server-initiated messages, and resumption of a
// broken stream with Last-Event-ID (AMD-025). The gateway requires a session that this server
// issued to this agent: it calls every server with one credential, so without a session the
// server could not tell agents apart and one agent could receive, or replay by event id,
// another's messages. Events are inspected exactly like those of a POST stream; nothing about
// an earlier connection is remembered, so a redelivered event is judged again under the current
// policy.
func (a *mcpAPI) listen(w http.ResponseWriter, r *http.Request, ag *auth.Agent, name string, up *upstream.Client) {
	rev, pe := mcp.Revision(r.Header)
	if pe != nil {
		a.refuse(w, r, "", pe.HTTP, nil, pe.Code, pe.Msg, "revision")
		return
	}
	if rev != mcp.RevLegacy { // 2026-07-28 removed the GET stream and resumption
		w.Header().Set("Allow", http.MethodPost)
		a.refuse(w, r, rev, http.StatusMethodNotAllowed, nil, mcp.CodeInvalidRequest, "this revision has no GET stream", "method_not_allowed")
		return
	}
	if !acceptsSSE(r.Header) {
		a.refuse(w, r, rev, http.StatusNotAcceptable, nil, mcp.CodeInvalidRequest, "Accept must list text/event-stream", "accept")
		return
	}
	sids := r.Header.Values("Mcp-Session-Id")
	if len(sids) != 1 || !mcp.ValidSessionID(sids[0]) {
		a.refuse(w, r, rev, http.StatusBadRequest, nil, mcp.CodeInvalidRequest, "a GET stream needs exactly one valid Mcp-Session-Id", "session")
		return
	}
	sid := sids[0]
	if !a.sessions.Owned(name, sid, ag.ID) {
		a.refuse(w, r, rev, http.StatusNotFound, nil, mcp.CodeInvalidRequest, "unknown or expired session", "session")
		return
	}
	extra := http.Header{}
	extra.Set("MCP-Protocol-Version", rev)
	extra.Set("Mcp-Session-Id", sid)
	resumed := false
	if ids := r.Header.Values("Last-Event-Id"); len(ids) > 0 {
		if len(ids) != 1 || !validEventID(ids[0]) {
			a.refuse(w, r, rev, http.StatusBadRequest, nil, mcp.CodeInvalidRequest, "invalid Last-Event-ID", "protocol")
			return
		}
		extra.Set("Last-Event-ID", ids[0])
		resumed = true
	}
	release, ok := a.s.AcquireStream(ag) // a listening stream occupies a stream slot like any other
	if !ok {
		a.refuse(w, r, rev, http.StatusTooManyRequests, nil, mcp.CodeInvalidRequest, "too many concurrent streams", "stream_cap")
		return
	}
	defer release()
	st := stateFrom(r.Context())
	if st != nil {
		st.stream = true
	}
	ctx, cancel := context.WithTimeout(r.Context(), a.s.cfg.Limits.StreamDuration)
	defer cancel()
	go func() { // a listening stream never finishes by itself: end it when the gateway drains
		select {
		case <-a.s.drainCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	resp, err := up.Do(ctx, upstream.Request{Method: http.MethodGet, Path: "/", Accept: "text/event-stream", Stream: true, Extra: extra,
		RequestID: RequestIDFrom(r.Context()), Traceparent: r.Header.Get("Traceparent")})
	if err != nil {
		a.m.requests.WithLabelValues(rev, "upstream_error").Inc()
		a.fail(w, nil, http.StatusBadGateway, "upstream unavailable", "bad_upstream_response")
		return
	}
	defer resp.Body.Close()
	stateFrom(r.Context()).markUpstream()
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch {
	case resp.StatusCode == http.StatusMethodNotAllowed: // "this server offers no stream here"
		w.Header().Set("Allow", http.MethodPost)
		a.refuse(w, r, rev, http.StatusMethodNotAllowed, nil, mcp.CodeInvalidRequest, "the server offers no GET stream", "method_not_allowed")
	case resp.StatusCode == http.StatusNotFound:
		a.sessions.Remove(name, sid)
		a.refuse(w, r, rev, http.StatusNotFound, nil, mcp.CodeInvalidRequest, "unknown or expired session", "session")
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		a.m.requests.WithLabelValues(rev, "upstream_error").Inc()
		a.fail(w, nil, http.StatusBadGateway, "upstream rejected the gateway's credentials", "upstream_auth")
	case resp.StatusCode != http.StatusOK || mt != "text/event-stream":
		a.m.requests.WithLabelValues(rev, "upstream_error").Inc()
		a.fail(w, nil, http.StatusBadGateway, "upstream did not open a stream", "bad_upstream_response")
	default:
		rc := &mcpReply{a: a, w: w, r: r, ag: ag, server: name, rev: rev, status: resp.StatusCode, hdr: http.Header{},
			req: &mcp.Message{Kind: mcp.KindRequest}, session: sid, listen: true, resumed: resumed}
		rc.stream(ctx, cancel, resp.Body)
	}
}

func acceptsSSE(h http.Header) bool {
	for _, v := range h.Values("Accept") {
		for _, part := range strings.Split(v, ",") {
			if mt, _, err := mime.ParseMediaType(strings.TrimSpace(part)); err == nil && (mt == "text/event-stream" || mt == "*/*") {
				return true
			}
		}
	}
	return false
}

// listsTools reports a response whose result carries a tools array (a tools/list result).
func listsTools(data []byte, lim jsonscan.Limits) bool {
	root, err := jsonscan.Validate(data, lim)
	if err != nil {
		return false
	}
	res, ok := jsonscan.Lookup(data, root, "result")
	if !ok {
		return false
	}
	t, ok := jsonscan.Lookup(data, res, "tools")
	return ok && t.Kind == jsonscan.Array
}

// replaceEventData rebuilds an event around new data, keeping every other line of the original
// (event, id, retry, comments) where it was. data nil yields an empty data field, which keeps
// the event id (the client's resumption cursor) while delivering no message.
func replaceEventData(dst []byte, ev sse.Event, data []byte) []byte {
	raw := ev.Raw
	placed := false
	for len(raw) > 0 {
		i := bytes.IndexAny(raw, "\r\n")
		line := raw
		if i < 0 {
			raw = nil
		} else {
			line = raw[:i]
			if raw[i] == '\r' && i+1 < len(raw) && raw[i+1] == '\n' {
				i++
			}
			raw = raw[i+1:]
		}
		switch {
		case len(line) == 0:
			continue
		case string(line) == "data" || bytes.HasPrefix(line, []byte("data:")):
			if !placed {
				d := sse.AppendEvent(nil, "", data)
				dst = append(dst, d[:len(d)-1]...) // without the blank line that ends an event
				placed = true
			}
		default:
			dst = append(append(dst, line...), '\n')
		}
	}
	if !placed {
		d := sse.AppendEvent(nil, "", data)
		dst = append(dst, d[:len(d)-1]...)
	}
	return append(dst, '\n')
}
