package lineage

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Sink persists batches. Implementations must not retain the slice or events
// after returning.
type Sink interface {
	WriteBatch(ctx context.Context, batch []*Event) error
	Close() error
}

// Config tunes the pipeline.
type Config struct {
	RingSize   int           // slots (default 1<<16)
	BatchRows  int           // flush at this many rows (default 50_000)
	FlushEvery time.Duration // or after this long (default 750ms)
	Writers    int           // concurrent sink writers (default 2)
	Retries    int           // sink retries before a batch is dropped (default 3)
	// WALDir enables spilling: a batch the sink would not take, and events that find the ring full, are written
	// to a write-ahead log under this directory and replayed when the sink recovers. Audit-critical events
	// (EmitAudit) are also written there, synchronously, before the call returns.
	WALDir          string
	WALSegmentBytes int64         // default 64 MiB
	ReplayEvery     time.Duration // how often spilled data is retried (default 2s)
	Registry        prometheus.Registerer
}

func (c *Config) defaults() {
	if c.RingSize == 0 {
		c.RingSize = 1 << 16
	}
	if c.BatchRows == 0 {
		c.BatchRows = 50_000
	}
	if c.FlushEvery == 0 {
		c.FlushEvery = 750 * time.Millisecond
	}
	if c.Writers == 0 {
		c.Writers = 2
	}
	if c.Retries == 0 {
		c.Retries = 3
	}
}

// Stats are cumulative counters.
type Stats struct {
	Emitted   uint64 // accepted into the ring
	Dropped   uint64 // ring full
	Committed uint64 // acknowledged by the sink
	Failed    uint64 // lost after sink retries (and no WAL to spill to)
	Batches   uint64
	Spilled   uint64 // written to the WAL instead of being lost
	Replayed  uint64 // events read back from the WAL and handed to the sink
	AuditSync uint64 // audit-critical events made durable before EmitAudit returned
	// AuditDegraded counts audit-critical events whose durable write failed (a full or failing disk): the
	// enforcement already happened, the event still goes to the sink, but it was not made durable first.
	AuditDegraded uint64
}

// Pipeline is Emit -> ring -> batcher -> writers -> Sink.
type Pipeline struct {
	cfg  Config
	ring *Ring
	sink Sink

	emitted, dropped, committed, failed, batches, spilled, replayed, auditSync, auditDegraded atomic.Uint64

	wal      *WAL        // spill log (nil without WALDir)
	audit    *WAL        // audit-critical log
	spillc   chan *Event // ring-overflow events on their way to the WAL
	auditMu  sync.Mutex
	auditOut map[uint64]struct{} // audit events not yet committed by the sink
	sinkOK   atomic.Bool

	batchc chan []*Event
	stop   chan struct{}
	wg     sync.WaitGroup
	closed atomic.Bool

	mEmitted, mDropped, mCommitted, mFailed, mAuditDegraded prometheus.Counter
	mDepth                                                  prometheus.GaugeFunc
	mBatch                                                  prometheus.Histogram
}

// New starts a pipeline writing to sink.
func New(cfg Config, sink Sink) *Pipeline {
	p, _ := NewWithError(cfg, sink)
	return p
}

// NewWithError is New for callers that want to know why the WAL could not be opened.
func NewWithError(cfg Config, sink Sink) (*Pipeline, error) {
	cfg.defaults()
	p := &Pipeline{cfg: cfg, ring: NewRing(cfg.RingSize), sink: sink,
		batchc: make(chan []*Event, cfg.Writers*2), stop: make(chan struct{}), auditOut: map[uint64]struct{}{}}
	p.sinkOK.Store(true)
	var walErr error
	if cfg.WALDir != "" {
		if p.wal, walErr = OpenWAL(cfg.WALDir+"/spill", cfg.WALSegmentBytes); walErr == nil {
			p.audit, walErr = OpenWAL(cfg.WALDir+"/audit", cfg.WALSegmentBytes)
		}
		if walErr != nil {
			p.wal, p.audit = nil, nil
		} else {
			p.spillc = make(chan *Event, 8192)
		}
	}
	p.mEmitted = prometheus.NewCounter(prometheus.CounterOpts{Name: "tw_lineage_events_total", Help: "Lineage events accepted into the ring."})
	p.mDropped = prometheus.NewCounter(prometheus.CounterOpts{Name: "tw_lineage_dropped_total", Help: "Lineage events dropped because the ring was full."})
	p.mCommitted = prometheus.NewCounter(prometheus.CounterOpts{Name: "tw_lineage_committed_total", Help: "Lineage events acknowledged by the sink."})
	p.mFailed = prometheus.NewCounter(prometheus.CounterOpts{Name: "tw_lineage_failed_total", Help: "Lineage events lost after sink retries."})
	p.mAuditDegraded = prometheus.NewCounter(prometheus.CounterOpts{Name: "tw_audit_degraded_total", Help: "Audit-critical events that could not be made durable before the action was enforced."})
	p.mDepth = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "tw_lineage_queue_depth", Help: "Events waiting in the ring."}, func() float64 { return float64(p.ring.Len()) })
	p.mBatch = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "tw_lineage_batch_rows", Help: "Rows per sink batch.", Buckets: prometheus.ExponentialBuckets(1, 4, 12)})
	if cfg.Registry != nil {
		cfg.Registry.MustRegister(p.mEmitted, p.mDropped, p.mCommitted, p.mFailed, p.mAuditDegraded, p.mDepth, p.mBatch)
	}
	for i := 0; i < cfg.Writers; i++ {
		p.wg.Add(1)
		go p.writer()
	}
	p.wg.Add(1)
	go p.batcher()
	if p.wal != nil {
		p.wg.Add(2)
		go p.spiller()
		go p.replayer()
		p.recoverAudit()
	}
	return p, walErr
}

// Emit hands an event to the pipeline. It never blocks and never fails the
// caller: a full ring drops the event (counted). Ownership of e transfers.
func (p *Pipeline) Emit(e *Event) bool {
	if p == nil {
		release(e)
		return false
	}
	if p.closed.Load() {
		p.dropped.Add(1)
		p.mDropped.Inc()
		release(e)
		return false
	}
	if !p.ring.Push(e) {
		if p.spillc != nil { // a full ring spills to the WAL instead of losing the event
			select {
			case p.spillc <- e:
				p.emitted.Add(1)
				p.mEmitted.Inc()
				return true
			default:
			}
		}
		p.dropped.Add(1)
		p.mDropped.Inc()
		release(e)
		return false
	}
	p.emitted.Add(1)
	p.mEmitted.Inc()
	return true
}

// Depth is the number of events waiting in the ring.
func (p *Pipeline) Depth() int { return p.ring.Len() }

// Stats returns a snapshot.
func (p *Pipeline) Stats() Stats {
	return Stats{p.emitted.Load(), p.dropped.Load(), p.committed.Load(), p.failed.Load(), p.batches.Load(), p.spilled.Load(), p.replayed.Load(), p.auditSync.Load(), p.auditDegraded.Load()}
}

// EmitAudit is Emit for audit-critical events (an enforced block, a required approval, an approval
// decision). The event is on stable storage before EmitAudit returns, so a crash an instant later does not
// lose it; it then travels the normal path to the sink, where a duplicate (after a replay) is identified by
// its event id. Without a WAL it is Emit. A failure to write the WAL is counted and never fails the data path.
func (p *Pipeline) EmitAudit(e *Event) bool {
	if p == nil {
		release(e)
		return false
	}
	if p.audit != nil {
		e.audit = true
		id := e.ID()
		if err := p.audit.AppendSyncID(e, id); err == nil {
			p.auditSync.Add(1)
			p.auditMu.Lock()
			p.auditOut[id] = struct{}{}
			p.auditMu.Unlock()
		} else {
			// enforcement over auditability (ARCHITECTURE F-16): the block already happened; say that the
			// record is not durable and carry on
			e.Degraded = true
			p.auditDegraded.Add(1)
			p.mAuditDegraded.Inc()
		}
	}
	return p.Emit(e)
}

// spiller moves ring-overflow events into the WAL in batches.
func (p *Pipeline) spiller() {
	defer p.wg.Done()
	buf := make([]*Event, 0, 512)
	flush := func() {
		if len(buf) == 0 {
			return
		}
		if err := p.wal.AppendBatch(buf); err == nil {
			p.spilled.Add(uint64(len(buf)))
		} else {
			p.failed.Add(uint64(len(buf)))
		}
		for _, e := range buf {
			release(e)
		}
		buf = buf[:0]
	}
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case e := <-p.spillc:
			buf = append(buf, e)
			if len(buf) >= 512 {
				flush()
			}
		case <-t.C:
			flush()
		case <-p.stop:
			for {
				select {
				case e := <-p.spillc:
					buf = append(buf, e)
				default:
					flush()
					return
				}
			}
		}
	}
}

// replayer feeds spilled events back to the sink whenever there are any, retrying until it succeeds.
func (p *Pipeline) replayer() {
	defer p.wg.Done()
	every := p.cfg.ReplayEvery
	if every <= 0 {
		every = 2 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			p.ReplayNow()
			p.compactAudit()
		}
	}
}

// ReplayNow hands everything spilled so far to the sink. Events already written before a failure may be
// written again by the next attempt: duplicates are identified by event id.
func (p *Pipeline) ReplayNow() {
	if p.wal == nil || p.wal.Rotate() != nil {
		return
	}
	batch := make([]*Event, 0, p.cfg.BatchRows)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := p.sink.WriteBatch(ctx, batch)
		cancel()
		if err == nil {
			p.replayed.Add(uint64(len(batch)))
			p.committed.Add(uint64(len(batch)))
			p.mCommitted.Add(float64(len(batch)))
		}
		batch = batch[:0]
		return err
	}
	_, _ = p.wal.Replay(func(e *Event) error {
		c := *e
		batch = append(batch, &c)
		if len(batch) >= p.cfg.BatchRows {
			return flush()
		}
		return nil
	})
	// a segment is deleted only if Replay returned nil for all of it; flush the tail after that
	_ = flush()
}

// recoverAudit replays audit records that were durable but may not have reached the sink before a crash.
func (p *Pipeline) recoverAudit() {
	if p.audit == nil || p.audit.Rotate() != nil {
		return
	}
	var batch []*Event
	_, _ = p.audit.Replay(func(e *Event) error {
		c := *e
		batch = append(batch, &c)
		return nil
	})
	if len(batch) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := p.sink.WriteBatch(ctx, batch); err == nil {
			p.replayed.Add(uint64(len(batch)))
			p.committed.Add(uint64(len(batch)))
			p.mCommitted.Add(float64(len(batch)))
		}
		cancel()
	}
}

// compactAudit drops closed audit segments whose events the sink has all committed.
func (p *Pipeline) compactAudit() {
	if p.audit == nil {
		return
	}
	p.auditMu.Lock()
	low := ^uint64(0)
	for id := range p.auditOut {
		if id < low {
			low = id
		}
	}
	p.auditMu.Unlock()
	p.audit.DeleteBelow(low)
}

func (p *Pipeline) batcher() {
	defer p.wg.Done()
	defer close(p.batchc)
	t := time.NewTicker(p.cfg.FlushEvery / 4)
	defer t.Stop()
	batch := make([]*Event, 0, p.cfg.BatchRows)
	last := time.Now()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		p.batchc <- batch
		batch = make([]*Event, 0, p.cfg.BatchRows)
		last = time.Now()
	}
	drain := func() {
		for len(batch) < p.cfg.BatchRows {
			e, ok := p.ring.Pop()
			if !ok {
				return
			}
			batch = append(batch, e)
		}
	}
	for {
		drain()
		if len(batch) >= p.cfg.BatchRows {
			flush()
			continue
		}
		select {
		case <-p.stop:
			for { // final drain
				drain()
				if len(batch) == 0 {
					return
				}
				flush()
			}
		case <-t.C:
			if time.Since(last) >= p.cfg.FlushEvery {
				drain()
				flush()
			}
		default:
			time.Sleep(200 * time.Microsecond) // the ring is empty: do not spin
		}
	}
}

func (p *Pipeline) writer() {
	defer p.wg.Done()
	for batch := range p.batchc {
		n := uint64(len(batch))
		var err error
		for attempt := 0; attempt <= p.cfg.Retries; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err = p.sink.WriteBatch(ctx, batch)
			cancel()
			if err == nil {
				break
			}
			time.Sleep(time.Duration(attempt+1) * 50 * time.Millisecond)
		}
		p.batches.Add(1)
		p.mBatch.Observe(float64(n))
		switch {
		case err == nil:
			p.committed.Add(n)
			p.mCommitted.Add(float64(n))
			p.sinkOK.Store(true)
			p.clearAudit(batch)
		case p.wal != nil && p.wal.AppendBatch(batch) == nil: // the sink would not take it: keep it for the replay
			p.spilled.Add(n)
			p.sinkOK.Store(false)
		default:
			p.failed.Add(n)
			p.mFailed.Add(float64(n))
		}
		for _, e := range batch {
			release(e)
		}
	}
}

func (p *Pipeline) clearAudit(batch []*Event) {
	var ids []uint64
	for _, e := range batch {
		if e.audit {
			ids = append(ids, e.ID())
		}
	}
	if len(ids) == 0 {
		return
	}
	p.auditMu.Lock()
	for _, id := range ids {
		delete(p.auditOut, id)
	}
	p.auditMu.Unlock()
}

// Close stops accepting events, flushes everything queued, and closes the sink.
func (p *Pipeline) Close() error {
	if p == nil || !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(p.stop)
	p.wg.Wait()
	if p.wal != nil {
		p.ReplayNow() // one last attempt to hand spilled events to the sink
		_ = p.wal.Close()
		_ = p.audit.Close()
	}
	return p.sink.Close()
}

// ErrNoSink is returned by constructors that need a sink.
var ErrNoSink = errors.New("lineage: no sink")

// ---- sinks -----------------------------------------------------------------------

// NullSink discards batches (counting them): the Phase 1 default.
type NullSink struct{ Rows atomic.Uint64 }

// WriteBatch implements Sink.
func (s *NullSink) WriteBatch(_ context.Context, b []*Event) error {
	s.Rows.Add(uint64(len(b)))
	return nil
}

// Close implements Sink.
func (s *NullSink) Close() error { return nil }

// MemorySink keeps copies of request events for tests.
type MemorySink struct {
	mu   sync.Mutex
	Reqs []Event
	Fail atomic.Int64 // number of upcoming WriteBatch calls to fail
}

// WriteBatch implements Sink.
func (s *MemorySink) WriteBatch(_ context.Context, b []*Event) error {
	if s.Fail.Add(-1) >= 0 {
		return errors.New("memory sink: injected failure")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range b {
		s.Reqs = append(s.Reqs, *e)
	}
	return nil
}

// Close implements Sink.
func (s *MemorySink) Close() error { return nil }

// Snapshot returns a copy of the stored events.
func (s *MemorySink) Snapshot() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Event(nil), s.Reqs...)
}
