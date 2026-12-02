package sidecar

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vivekjami/tripwire/internal/cascade"
)

// Errors returned by Client.Classify.
var (
	ErrUnavailable = errors.New("sidecar: unavailable")
	ErrDeadline    = errors.New("sidecar: deadline exceeded")
	ErrOverloaded  = errors.New("sidecar: overloaded")
	ErrServer      = errors.New("sidecar: server error")
)

// Client talks to one twclf over a Unix socket, multiplexing requests on one connection and
// reconnecting on demand. The circuit breaker stops calls while the sidecar is failing.
type Client struct {
	Path    string
	Breaker *cascade.Breaker
	Dial    time.Duration // connect timeout (default 50ms)

	mu      sync.Mutex
	c       net.Conn
	pending map[uint64]chan reply
	nextID  atomic.Uint64
	wmu     sync.Mutex
	wbuf    []byte
}

type reply struct {
	st     Status
	scores []float32
	err    error
}

func (c *Client) conn() (net.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.c != nil {
		return c.c, nil
	}
	d := c.Dial
	if d <= 0 {
		d = 50 * time.Millisecond
	}
	nc, err := net.DialTimeout("unix", c.Path, d)
	if err != nil {
		return nil, err
	}
	c.c = nc
	c.pending = map[uint64]chan reply{}
	go c.readLoop(nc)
	return nc, nil
}

func (c *Client) readLoop(nc net.Conn) {
	var buf []byte
	for {
		body, err := ReadFrame(nc, buf)
		if err != nil {
			c.fail(nc, err)
			return
		}
		buf = body[:0]
		id, st, sc, err := ParseResponse(body, nil)
		if err != nil {
			c.fail(nc, err)
			return
		}
		c.mu.Lock()
		ch := c.pending[id]
		delete(c.pending, id)
		c.mu.Unlock()
		if ch != nil {
			ch <- reply{st: st, scores: sc}
		}
	}
}

// fail drops the connection and wakes every waiter.
func (c *Client) fail(nc net.Conn, err error) {
	_ = nc.Close()
	c.mu.Lock()
	if c.c == nc {
		c.c = nil
	}
	p := c.pending
	c.pending = map[uint64]chan reply{}
	c.mu.Unlock()
	for _, ch := range p {
		ch <- reply{err: err}
	}
}

// Close closes the connection.
func (c *Client) Close() {
	c.mu.Lock()
	nc := c.c
	c.mu.Unlock()
	if nc != nil {
		c.fail(nc, ErrUnavailable)
	}
}

// Classify scores items with a model. The context's deadline is sent to the server and also bounds
// the wait: the call returns by the deadline whatever the server does.
func (c *Client) Classify(ctx context.Context, model ModelID, items [][]byte) ([]float32, error) {
	if c.Breaker != nil && !c.Breaker.Allow() {
		return nil, ErrUnavailable
	}
	scores, err := c.classify(ctx, model, items)
	if c.Breaker != nil {
		// a deadline or overload says the sidecar is slow; a lost connection says it is gone
		c.Breaker.Report(err == nil)
	}
	return scores, err
}

func (c *Client) classify(ctx context.Context, model ModelID, items [][]byte) ([]float32, error) {
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(time.Second)
	}
	remain := time.Until(dl)
	if remain <= 0 {
		return nil, ErrDeadline
	}
	nc, err := c.conn()
	if err != nil {
		return nil, ErrUnavailable
	}
	id := c.nextID.Add(1)
	ch := make(chan reply, 1)
	c.mu.Lock()
	if c.c != nc {
		c.mu.Unlock()
		return nil, ErrUnavailable
	}
	c.pending[id] = ch
	c.mu.Unlock()
	c.wmu.Lock()
	var werr error
	c.wbuf, werr = AppendRequest(c.wbuf[:0], &Request{Op: OpClassify, ID: id, DeadlineUS: uint32(min(remain.Microseconds(), 1<<31)), Model: model, Items: items})
	if werr == nil {
		_ = nc.SetWriteDeadline(dl)
		_, werr = nc.Write(c.wbuf)
	}
	c.wmu.Unlock()
	if werr != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		if errors.Is(werr, ErrFrame) || len(items) > MaxItems {
			return nil, werr
		}
		c.fail(nc, werr)
		return nil, ErrUnavailable
	}
	t := time.NewTimer(remain)
	defer t.Stop()
	select {
	case r := <-ch:
		switch {
		case r.err != nil:
			return nil, ErrUnavailable
		case r.st == StatusOK:
			return r.scores, nil
		case r.st == StatusDeadline:
			return nil, ErrDeadline
		case r.st == StatusOverloaded:
			return nil, ErrOverloaded
		}
		return nil, ErrServer
	case <-t.C:
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, ErrDeadline
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, ErrDeadline
	}
}
