package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/vivekjami/tripwire/internal/auth"
	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/detect"
	"github.com/vivekjami/tripwire/internal/injection"
	"github.com/vivekjami/tripwire/internal/inspect"
	"github.com/vivekjami/tripwire/internal/jsonscan"
	"github.com/vivekjami/tripwire/internal/openai"
	"github.com/vivekjami/tripwire/internal/policy"
	"github.com/vivekjami/tripwire/internal/sse"
	"github.com/vivekjami/tripwire/internal/upstream"
)

// StreamWalker is the Phase 2 detector hook for streamed events. Phase 1 uses a
// no-op so that parsing cost is measured in isolation.
type StreamWalker interface {
	Event(doc []byte, locs []jsonscan.Loc) error
}

type noopStreamWalker struct{}

func (noopStreamWalker) Event([]byte, []jsonscan.Loc) error { return nil }

type streamMetrics struct {
	active  prometheus.Gauge
	total   *prometheus.CounterVec
	events  prometheus.Counter
	bytes   prometheus.Counter
	added   prometheus.Histogram
	hold    prometheus.Histogram // how long TEXT waited for a decision (only observed when text was actually held)
	ttfe    prometheus.Histogram
	decPool sync.Pool
	scPool  sync.Pool
}

func newStreamMetrics(a *chatAPI) *streamMetrics {
	m := &streamMetrics{
		active: prometheus.NewGauge(prometheus.GaugeOpts{Name: "tw_streams_active", Help: "Streaming responses in progress."}),
		total:  prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tw_streams_total", Help: "Finished streams by result."}, []string{"result"}),
		events: prometheus.NewCounter(prometheus.CounterOpts{Name: "tw_stream_events_total", Help: "SSE events relayed."}),
		bytes:  prometheus.NewCounter(prometheus.CounterOpts{Name: "tw_stream_bytes_total", Help: "SSE bytes relayed to clients."}),
		added: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "tw_stream_event_added_seconds",
			Help:                        "Time the gateway held an event: from fully received to flushed to the client.",
			NativeHistogramBucketFactor: 1.1, NativeHistogramMaxBucketNumber: 100, Buckets: prometheus.ExponentialBuckets(0.00001, 2, 18)}),
		hold: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "tw_stream_hold_seconds",
			Help:                        "Time a candidate's text was held back before release, redaction or block; observed per ended hold (prose is never held, so it adds no observations).",
			NativeHistogramBucketFactor: 1.1, NativeHistogramMaxBucketNumber: 100, Buckets: prometheus.ExponentialBuckets(0.0001, 2, 16)}),
		ttfe: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "tw_stream_first_event_seconds",
			Help:                        "Request start to first event flushed to the client.",
			NativeHistogramBucketFactor: 1.1, NativeHistogramMaxBucketNumber: 100, Buckets: prometheus.ExponentialBuckets(0.0005, 2, 16)}),
	}
	for _, v := range []string{"ok", "client_gone", "client_slow_or_gone", "upstream_error", "upstream_status", "bad_event", "event_too_large",
		"too_large", "timeout", "idle", "no_done", "blocked"} {
		m.total.WithLabelValues(v)
	}
	m.decPool.New = func() any { return sse.NewDecoder(nil, a.s.cfg.Limits.EventBytes) }
	lim := jsonscan.DefaultLimits()
	lim.AllowLoneSurrogates = true // a pair may be split across events; the Unescaper rejoins it
	lim.MaxBytes = a.s.cfg.Limits.EventBytes
	m.scPool.New = func() any { var s jsonscan.Scanner; s.Init(lim); return &s }
	a.s.opt.Metrics.MustRegister(m.active, m.total, m.events, m.bytes, m.added, m.hold, m.ttfe)
	return m
}

// guardedBody enforces the idle gap and the byte cap on an upstream stream.
type guardedBody struct {
	r      io.Reader
	idle   *time.Timer
	every  time.Duration
	budget int64
	over   bool
}

func (g *guardedBody) Read(p []byte) (int, error) {
	n, err := g.r.Read(p)
	if n > 0 {
		g.idle.Reset(g.every)
		g.budget -= int64(n)
		if g.budget < 0 {
			g.over = true
			return n, errStreamTooBig
		}
	}
	return n, err
}

var errStreamTooBig = errors.New("gateway: stream exceeds byte cap")

func (a *chatAPI) stream(w http.ResponseWriter, r *http.Request, ag *auth.Agent, up *upstream.Client, req *openai.Request, pr proto) {
	m := a.sm
	release, ok := a.s.AcquireStream(ag)
	if !ok {
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusTooManyRequests, "rate_limit_error", "too_many_streams", "too many concurrent streams for this agent")
		return
	}
	defer release()
	m.active.Inc()
	defer m.active.Dec()

	lim := a.s.cfg.Limits
	start := time.Now()
	rs := stateFrom(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), lim.StreamDuration)
	defer cancel()
	resp, err := up.Do(ctx, upstream.Request{
		Method: http.MethodPost, Path: pr.path, Body: req.Doc, ContentType: "application/json", Stream: true,
		RequestID: RequestIDFrom(r.Context()), Traceparent: r.Header.Get("Traceparent"),
	})
	if err != nil {
		a.upReqs.WithLabelValues(up.Name, "error").Inc()
		m.total.WithLabelValues("upstream_error").Inc()
		upstreamFailure(w, ctx, err)
		return
	}
	defer resp.Body.Close()
	rs.markUpstream() // upstream headers received
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		m.total.WithLabelValues("upstream_status").Inc()
		a.relayBounded(w, r, ctx, up, resp, start, pr) // an upstream error (or a non-stream answer) is relayed like a non-stream response
		return
	}
	a.upReqs.WithLabelValues(up.Name, "2xx").Inc()

	idle := time.AfterFunc(lim.StreamIdle, cancel)
	defer idle.Stop()
	body := &guardedBody{r: resp.Body, idle: idle, every: lim.StreamIdle, budget: lim.StreamBytes}
	dec := m.decPool.Get().(*sse.Decoder)
	dec.Reset(body)
	defer m.decPool.Put(dec)
	sc := m.scPool.Get().(*jsonscan.Scanner)
	defer m.scPool.Put(sc)

	p := &pump{h2: r.ProtoMajor >= 2, a: a, m: m, w: w, rc: http.NewResponseController(w), dec: dec, sc: sc, rs: rs, lim: lim, body: body,
		start: start, first: true, ctx: ctx, reqCtx: r.Context()}
	var polVer uint32
	if in := a.s.insp; in.on {
		snap := in.pol.Load()
		polVer = snap.Version
		p.rec = &decisionLog{session: sessionID(r, ag)}
		dest := policy.Destination{Kind: "user", Name: ag.ID, Tier: policy.TierInternal}
		declared := declaredTools(req.Doc)
		icfg := inspect.Config{
			OnHold: func(d time.Duration) { p.m.hold.Observe(d.Seconds()) },
			Mode:   in.mode, MaxMatches: in.maxMatches, MaxHold: in.maxHold,
			NewDecider: func(inspect.Kind) detect.Decider { return in.decider(snap, ag, policy.FromModel, dest, p.rec) },
			NewStages: func(inspect.Kind) *detect.StageStream {
				set := in.stages.get(ag.Tenant)
				lits := in.sessionLits(ag, p.rec)
				if set.Empty() && lits == nil {
					return nil
				}
				return set.Chain(nil, lits, sessionClass)
			},
			OnLeak: func(c detect.Class, _ int) { in.leaks.WithLabelValues(c.String()).Inc() },
			ToolAllowed: func(name string) bool {
				if !ag.ToolAllowed(name) {
					return false
				}
				return declared != nil && declared[name] // a name the request never declared is a hallucination
			},
		}
		if pr.name == protoResponses.name {
			p.insp = inspect.NewResponses(icfg, in.decider(snap, ag, policy.FromModel, dest, p.rec), ag.Tenant, snap.Version)
			p.responses = true
		} else {
			p.insp = inspect.New(icfg)
		}
	}
	p.run()
	if p.insp != nil {
		in := a.s.insp
		stt := p.insp.Stats()
		if rs != nil {
			rs.nDetect = uint16(min(stt.Detections, 65535))
			rs.nActions = uint16(min(stt.Redactions+stt.Blocks, 65535))
			if us := uint32(stt.HeldMax); us > rs.heldBytesMax {
				rs.heldBytesMax = us
			}
			if us := uint32(stt.HoldMax.Microseconds()); us > rs.holdMaxUS { // longest time any text waited (AMD-021 resolved)
				rs.holdMaxUS = us
			}
		}
		if ci, ok := p.insp.(*inspect.ChatInspector); ok && in.inj != nil {
			// what the model wrote: look for URLs that carry data out (the analysis is after the fact for
			// a stream; it records a finding and flags the session so the next call is judged accordingly)
			if text, ok := ci.EmittedContent(0); ok {
				in.inj.analyze(string(text), injection.Source{Kind: injection.SrcModelOutput}, ag.Tenant, p.rec.session)
			}
		}
		if ci, ok := p.insp.(*inspect.ChatInspector); ok && p.primeOK { // a clean, completed stream: the client will resend this text next turn
			if text, ok := ci.FinalContent(0); ok {
				inspect.Prime(in.cache, ag.Tenant, polVer, inspect.DocText, text)
			}
		}
	}
}

// declaredTools returns the function names the request offered the model (nil
// when it offered none).
func declaredTools(doc []byte) map[string]bool {
	root, err := jsonscan.Validate(doc, jsonscan.DefaultLimits())
	if err != nil {
		return nil
	}
	var names map[string]bool
	add := func(n string) {
		if names == nil {
			names = map[string]bool{}
		}
		names[n] = true
	}
	if tools, ok := jsonscan.Lookup(doc, root, "tools"); ok && tools.Kind == jsonscan.Array {
		jsonscan.Elems(doc, tools, func(_ int, t jsonscan.Span) bool {
			if fn, ok := jsonscan.Lookup(doc, t, "function"); ok {
				if nm, ok := jsonscan.Lookup(doc, fn, "name"); ok {
					if v, ok := jsonscan.StringValue(doc, nm); ok {
						add(v)
					}
				}
			}
			return true
		})
	}
	if fns, ok := jsonscan.Lookup(doc, root, "functions"); ok && fns.Kind == jsonscan.Array { // legacy
		jsonscan.Elems(doc, fns, func(_ int, f jsonscan.Span) bool {
			if nm, ok := jsonscan.Lookup(doc, f, "name"); ok {
				if v, ok := jsonscan.StringValue(doc, nm); ok {
					add(v)
				}
			}
			return true
		})
	}
	return names
}

// pump is the single read-inspect-write loop of one stream (ADR-18). It is a
// type of its own so the per-event path can be measured in isolation (zero
// allocations per event) without a network in the way.
type pump struct {
	a      *chatAPI
	m      *streamMetrics
	w      http.ResponseWriter
	rc     *http.ResponseController
	dec    *sse.Decoder
	sc     *jsonscan.Scanner
	rs     *reqState
	lim    config.Limits
	body   *guardedBody
	start  time.Time
	ctx    context.Context // stream deadline / upstream cancellation
	reqCtx context.Context // the client's request

	wrote    bool
	first    bool
	deadline time.Time // armed write deadline (re-armed when under half remains)

	pendEvents, pendBytes float64
	pendRecv              [64]time.Time // when each written-but-unflushed event was fully received
	nPend                 int

	// inspection (nil when disabled)
	insp      inspect.StreamInspector
	cur       sse.Event    // the event being processed (see emitter)
	emitV     inspect.Emit // the pump's single Emit callback
	h2        bool         // see commit
	responses bool         // the Responses protocol: no [DONE]; a terminal event ends the stream
	rec       *decisionLog
	mu        sync.Mutex // serializes the loop and the max-hold timer
	timer     *time.Timer
	done      bool
	broken    bool // a write failed (client gone or too slow)
	dirty     bool // bytes written but not yet flushed
	obuf      []byte
	primeOK   bool
}

func (p *pump) flushCounters() {
	p.m.events.Add(p.pendEvents)
	p.m.bytes.Add(p.pendBytes)
	p.pendEvents, p.pendBytes = 0, 0
}

// write buffers bytes for the client without a syscall; commit flushes them.
// Events already received are written together and flushed ONCE when no further
// complete event is buffered (read coalescing, ARCHITECTURE §12.4): no event
// waits for data that has not arrived, and a burst costs one syscall, not N.
func (p *pump) write(b []byte) error {
	if !p.wrote { // headers go out with the first event, i.e. on the first upstream byte
		setServerTiming(p.w, p.rs)
		h := p.w.Header()
		h.Set("Content-Type", "text/event-stream")
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Accel-Buffering", "no")
		p.w.WriteHeader(http.StatusOK)
		p.wrote = true
	}
	// The write deadline is re-armed only when less than half of it remains: a
	// stalled write is cut off between WriteDeadline/2 and WriteDeadline after it stalls.
	if now := time.Now(); p.deadline.Sub(now) < p.lim.WriteDeadline/2 {
		p.deadline = now.Add(p.lim.WriteDeadline)
		_ = p.rc.SetWriteDeadline(p.deadline) // not supported on every transport: best effort
	}
	_, err := p.w.Write(b)
	return err
}

func (p *pump) commit() error {
	p.dirty = false
	err := p.rc.Flush()
	if p.h2 {
		// On HTTP/2 an armed write deadline resets the stream when it expires even if nothing is
		// being written, so a model that pauses between two events would lose its stream. The
		// deadline has done its job once the flush returned: disarm it until the next write.
		_ = p.rc.SetWriteDeadline(time.Time{})
		p.deadline = time.Time{}
	}
	now := time.Now()
	for i := 0; i < p.nPend; i++ {
		held := now.Sub(p.pendRecv[i])
		p.m.added.Observe(held.Seconds())
		if p.rs != nil {
			p.rs.eventsOut++
			p.rs.addedStream += held.Nanoseconds()
		}
	}
	if p.nPend > 0 && p.first {
		p.first = false
		p.m.ttfe.Observe(time.Since(p.start).Seconds())
	}
	p.nPend = 0
	return err
}

func (p *pump) flush(b []byte) error { // write + commit, for terminal and error events
	if err := p.write(b); err != nil {
		return err
	}
	return p.commit()
}

func (p *pump) finish(result string) { p.m.total.WithLabelValues(result).Inc() }

func (p *pump) fail(code, msg, result string) {
	p.finish(result)
	if !p.wrote {
		writeErr(p.w, http.StatusBadGateway, "server_error", code, msg)
		return
	}
	// Mid-stream failure protocol (ADR-26): error event, terminal [DONE], close.
	e := `{"error":{"message":` + strconv.Quote(msg) + `,"type":"server_error","code":"` + code + `"}}`
	out := sse.AppendEvent(nil, "", []byte(e))
	out = sse.AppendEvent(out, "", []byte("[DONE]"))
	_ = p.flush(out)
}

func (p *pump) run() {
	defer p.flushCounters()
	defer func() {
		p.mu.Lock()
		p.done = true
		if p.timer != nil {
			p.timer.Stop()
		}
		p.mu.Unlock()
	}()
	for {
		ev, err := p.dec.Next() // blocks; no lock is held while waiting for the upstream
		recvd := time.Now()
		p.mu.Lock()
		stop := p.handle(ev, err, recvd)
		if !stop {
			p.arm()
		}
		stop = stop || p.broken
		p.mu.Unlock()
		if stop {
			return
		}
	}
}

// handle processes one decoded event (or the error that ended the stream). The
// caller holds p.mu. It reports whether the stream is over.
func (p *pump) handle(ev sse.Event, err error, recvd time.Time) bool {
	if err != nil {
		switch {
		case p.body != nil && p.body.over:
			p.fail("stream_too_large", "stream exceeded the size limit", "too_large")
		case errors.Is(err, sse.ErrEventTooLarge):
			p.fail("event_too_large", "upstream event exceeded the size limit", "event_too_large")
		case p.ctx.Err() != nil && p.reqCtx.Err() != nil:
			p.finish("client_gone")
		case errors.Is(p.ctx.Err(), context.DeadlineExceeded):
			p.release()
			p.fail("stream_timeout", "stream exceeded the time limit", "timeout")
		case p.ctx.Err() != nil:
			p.release()
			p.fail("upstream_stalled", "upstream stopped sending data", "idle")
		case errors.Is(err, io.EOF):
			p.release()
			if p.responses {
				p.fail("upstream_incomplete", "upstream ended the stream without a terminal event", "no_done")
			} else {
				p.fail("upstream_incomplete", "upstream ended the stream without [DONE]", "no_done")
			}
		default:
			p.release()
			p.fail("upstream_error", "upstream stream failed", "upstream_error")
		}
		return true
	}
	if ev.HasData {
		if bytes.Equal(ev.Data, doneMarker) {
			if p.insp != nil {
				if v := p.insp.Finish(p.emitter(ev)); v.Blocked {
					return p.blockStream(v, ev)
				}
			}
			if err := p.flush(ev.Raw); err != nil {
				p.finish("client_gone")
				return true
			}
			p.pendEvents++
			p.pendBytes += float64(len(ev.Raw))
			p.primeOK = true
			p.finish("ok")
			return true
		}
		if _, err := p.sc.Scan(ev.Data); err != nil {
			p.fail("bad_upstream_event", "upstream sent a malformed event", "bad_event")
			return true
		}
		if p.insp != nil {
			if v := p.insp.Event(ev.Data, p.sc.Locs, p.emitter(ev)); v.Blocked {
				return p.blockStream(v, ev)
			}
			if p.insp.Done() { // a Responses terminal event: it has been forwarded, the stream is over
				p.pendRecv[p.nPend] = recvd
				p.nPend++
				if err := p.commit(); err != nil {
					p.finish("client_slow_or_gone")
					return true
				}
				p.primeOK = true
				p.finish("ok")
				return true
			}
		} else {
			if err := p.a.swalker.Event(ev.Data, p.sc.Locs); err != nil {
				p.fail("blocked", "stream blocked by policy", "blocked")
				return true
			}
			if err := p.write(ev.Raw); err != nil { // inspection disabled: forward exactly what was received
				p.finish("client_slow_or_gone")
				return true
			}
			p.dirty = true
		}
	} else if err := p.write(ev.Raw); err != nil { // comments and keep-alives are forwarded as they came
		p.finish("client_slow_or_gone")
		return true
	} else {
		p.dirty = true
	}
	if p.broken {
		p.finish("client_slow_or_gone")
		return true
	}
	p.pendRecv[p.nPend] = recvd
	p.nPend++
	p.pendEvents++
	p.pendBytes += float64(len(ev.Raw))
	if p.nPend == len(p.pendRecv) || !p.dec.HasEvent() {
		if err := p.commit(); err != nil {
			p.finish("client_slow_or_gone")
			return true
		}
	}
	if p.pendEvents >= 64 {
		p.flushCounters()
	}
	return false
}

// emitter returns the Emit callback for events derived from ev. Unchanged events
// are forwarded as the exact bytes received; rewritten and synthesized events are
// framed afresh (keeping the event: and id: fields of the original).
func (p *pump) emitter(ev sse.Event) inspect.Emit {
	p.cur = ev // the callback is used immediately and never outlives this event
	if p.emitV == nil {
		p.emitV = p.emitCurrent // one method value per pump: a closure per event would allocate
	}
	return p.emitV
}

func (p *pump) emitCurrent(k inspect.EmitKind, data []byte) {
	if p.broken {
		return
	}
	ev := &p.cur
	var err error
	switch k {
	case inspect.Verbatim:
		err = p.write(ev.Raw)
	case inspect.Rewritten:
		p.obuf = frameEvent(p.obuf[:0], ev.Type, ev.ID, data)
		err = p.write(p.obuf)
	default:
		p.obuf = frameEvent(p.obuf[:0], nil, nil, data)
		err = p.write(p.obuf)
	}
	if err != nil {
		p.broken = true
		return
	}
	p.dirty = true
}

func frameEvent(dst, typ, id, data []byte) []byte {
	if len(typ) > 0 {
		dst = append(append(append(dst, "event: "...), typ...), '\n')
	}
	if len(id) > 0 {
		dst = append(append(append(dst, "id: "...), id...), '\n')
	}
	return append(append(append(dst, "data: "...), data...), "\n\n"...)
}

// release flushes whatever the inspector still holds (end of stream, upstream
// failure, timeout): held text is evaluated as final and sent, never dropped
// silently, before the failure is reported.
func (p *pump) release() {
	if p.insp == nil || p.broken {
		return
	}
	if v := p.insp.Finish(p.emitter(sse.Event{})); v.Blocked {
		p.blockStream(v, sse.Event{})
		return
	}
	_ = p.commit()
}

// blockStream is the mid-stream block protocol (ADR-26): the status is already
// 200, so stop reading the upstream (the caller returns and the deferred cancel
// ends the generation), close every open choice with finish_reason
// content_filter, send an error event and [DONE]. Held bytes are discarded.
func (p *pump) blockStream(v inspect.Verdict, _ sse.Event) bool {
	if in := p.a.s.insp; in != nil {
		in.blocks.WithLabelValues("stream", v.Reason.String()).Inc()
	}
	p.finish("blocked")
	if p.insp != nil {
		p.insp.AbortEvents(p.emitter(sse.Event{}))
	}
	if p.responses { // Responses streams have no [DONE]: the response.failed event IS the protocol
		_ = p.commit()
		return true
	}
	e := struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
			Code    string `json:"code"`
			Reason  string `json:"reason"`
			Class   string `json:"class,omitempty"`
			RuleID  string `json:"rule_id,omitempty"`
			Tool    string `json:"tool,omitempty"`
		} `json:"error"`
	}{}
	e.Error.Message, e.Error.Type, e.Error.Code, e.Error.Reason = "stream stopped by policy", "policy_violation", "tripwire_blocked", v.Reason.String()
	if v.Class != detect.ClassNone {
		e.Error.Class = v.Class.String()
	}
	if p.rec != nil {
		e.Error.RuleID = p.rec.blockRule
	}
	e.Error.Tool = v.Tool
	b, _ := json.Marshal(e)
	out := sse.AppendEvent(p.obuf[:0], "", b)
	out = sse.AppendEvent(out, "", doneMarker)
	p.obuf = out
	if p.write(out) == nil {
		_ = p.commit()
	}
	return true
}

// arm (re)sets the max-hold timer from the inspector's oldest held byte. Caller holds p.mu.
func (p *pump) arm() {
	if p.insp == nil {
		return
	}
	since, ok := p.insp.HeldSince()
	if !ok {
		if p.timer != nil {
			p.timer.Stop()
		}
		return
	}
	d := time.Until(since.Add(p.a.s.insp.maxHold))
	if d < time.Millisecond {
		d = time.Millisecond
	}
	if p.timer == nil {
		p.timer = time.AfterFunc(d, p.expire)
		return
	}
	p.timer.Reset(d)
}

// expire is the max-hold timer: a candidate held longer than max_hold is
// resolved as-is and its text released, so a stalled upstream cannot pin held
// bytes (and the client's wait) forever.
func (p *pump) expire() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done || p.broken || p.insp == nil {
		return
	}
	if v := p.insp.Expire(p.emitter(sse.Event{})); v.Blocked {
		p.blockStream(v, sse.Event{})
		return
	}
	if p.dirty {
		if err := p.commit(); err != nil {
			p.broken = true
		}
	}
	p.arm()
}

var doneMarker = []byte("[DONE]")
