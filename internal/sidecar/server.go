package sidecar

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Server answers classification requests, batching them per model.
type Server struct {
	Models     map[ModelID]Model
	MaxBatch   int           // items per model call (default 64)
	MaxWait    time.Duration // longest a request waits for company (default 500µs)
	QueueDepth int           // jobs queued per model before StatusOverloaded (default 256)
	Logf       func(string, ...any)

	queues map[ModelID]chan *job
	wg     sync.WaitGroup
}

type conn struct {
	c  net.Conn
	mu sync.Mutex
	b  []byte
}

func (c *conn) send(id uint64, st Status, scores []float32, classify bool) {
	c.mu.Lock()
	c.b = AppendResponse(c.b[:0], id, st, scores, classify)
	_, _ = c.c.Write(c.b)
	c.mu.Unlock()
}

type job struct {
	c        *conn
	id       uint64
	items    [][]byte
	deadline time.Time
	done     atomic.Bool // set by whoever answers first
	timer    atomic.Pointer[time.Timer]
}

func (j *job) finish(st Status, scores []float32) {
	if j.done.CompareAndSwap(false, true) {
		if t := j.timer.Load(); t != nil {
			t.Stop()
		}
		j.c.send(j.id, st, scores, true)
	}
}

// Serve accepts connections until ctx ends.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	if s.MaxBatch <= 0 {
		s.MaxBatch = 64
	}
	if s.MaxWait <= 0 {
		s.MaxWait = 500 * time.Microsecond
	}
	if s.QueueDepth <= 0 {
		s.QueueDepth = 256
	}
	s.queues = map[ModelID]chan *job{}
	for id, m := range s.Models {
		q := make(chan *job, s.QueueDepth)
		s.queues[id] = q
		s.wg.Add(1)
		go s.batcher(ctx, m, q)
	}
	go func() { <-ctx.Done(); _ = l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.wg.Wait()
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			continue
		}
		go s.handle(ctx, c)
	}
}

func (s *Server) logf(f string, a ...any) {
	if s.Logf != nil {
		s.Logf(f, a...)
	}
}

func (s *Server) handle(ctx context.Context, nc net.Conn) {
	c := &conn{c: nc}
	defer nc.Close()
	var buf []byte
	var q Request
	for ctx.Err() == nil {
		body, err := ReadFrame(nc, buf)
		if err != nil {
			return
		}
		buf = body[:0]
		arrived := time.Now()
		if err := ParseRequest(body, &q); err != nil {
			c.send(q.ID, StatusBadRequest, nil, false) // the id may be stale; the client treats it as a protocol error
			return
		}
		switch q.Op {
		case OpPing:
			c.send(q.ID, StatusOK, nil, false)
		case OpClassify:
			qu, ok := s.queues[q.Model]
			if !ok || len(q.Items) == 0 {
				c.send(q.ID, StatusBadRequest, nil, true)
				continue
			}
			j := &job{c: c, id: q.ID, deadline: arrived.Add(time.Duration(q.DeadlineUS) * time.Microsecond)}
			for _, it := range q.Items {
				j.items = append(j.items, append([]byte(nil), it...))
			}
			j.timer.Store(time.AfterFunc(time.Until(j.deadline), func() { j.finish(StatusDeadline, nil) }))
			select {
			case qu <- j:
			default:
				j.finish(StatusOverloaded, nil)
			}
		}
	}
}

// batcher groups queued jobs: it waits for company for at most a quarter of the first job's remaining
// budget (and never longer than MaxWait), then runs the model once on everything collected.
func (s *Server) batcher(ctx context.Context, m Model, q chan *job) {
	defer s.wg.Done()
	var carry *job // a job that did not fit the previous batch
	for {
		first := carry
		carry = nil
		if first == nil {
			select {
			case first = <-q:
			case <-ctx.Done():
				return
			}
		}
		batch := []*job{first}
		n := len(first.items)
		// Work-conserving batching: take whatever is already queued without waiting. Only when company is
		// already there (load) is it worth waiting a little for more, for at most a quarter of the first
		// request's remaining budget; a lone request goes straight to the model.
	drain:
		for n < s.MaxBatch {
			select {
			case j := <-q:
				if n+len(j.items) > s.MaxBatch {
					carry = j
					break drain
				}
				batch = append(batch, j)
				n += len(j.items)
			default:
				break drain
			}
		}
		if len(batch) > 1 && carry == nil && n < s.MaxBatch {
			if wait := min(s.MaxWait, time.Until(first.deadline)/4); wait > 0 {
				tm := time.NewTimer(wait)
			collect:
				for n < s.MaxBatch {
					select {
					case j := <-q:
						if n+len(j.items) > s.MaxBatch {
							carry = j
							break collect
						}
						batch = append(batch, j)
						n += len(j.items)
					case <-tm.C:
						break collect
					case <-ctx.Done():
						tm.Stop()
						return
					}
				}
				tm.Stop()
			}
		}
		s.run(m, batch, n)
	}
}

func (s *Server) run(m Model, batch []*job, n int) {
	items := make([][]byte, 0, n)
	live := batch[:0:0]
	for _, j := range batch {
		if j.done.Load() { // already answered (deadline passed while queued)
			continue
		}
		live = append(live, j)
		items = append(items, j.items...)
	}
	if len(items) == 0 {
		return
	}
	scores := make([]float32, len(items))
	func() {
		defer func() {
			if r := recover(); r != nil {
				s.logf("model panic: %v", r)
				for _, j := range live {
					j.finish(StatusInternal, nil)
				}
				scores = nil
			}
		}()
		m.Predict(items, scores)
	}()
	if scores == nil {
		return
	}
	off := 0
	for _, j := range live {
		j.finish(StatusOK, scores[off:off+len(j.items)])
		off += len(j.items)
	}
}
