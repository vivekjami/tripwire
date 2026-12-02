package lineage

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// WAL is the lineage write-ahead log (WP4.4, ADR-11). Two uses: audit-critical events (a block, a required
// approval, an approval decision) are appended with a synchronous group commit before the caller proceeds, so a
// crash right after a block never loses it; and batches the sink could not take are spilled to it and
// replayed when the sink recovers.
//
// Format: segment files wal-%08d.seg; each record is len(4, big endian) | crc32c(payload)(4) | payload, the
// payload being the JSON of one Event. A torn tail (a crash mid-write) is cut off when the log is opened;
// a record whose checksum fails ends the readable part of its segment, and is counted.
type WAL struct {
	dir    string
	maxSeg int64

	mu      sync.Mutex
	f       *os.File
	w       *bufio.Writer
	seg     int
	size    int64
	waiters []chan error // callers of AppendSync waiting for the next fsync
	wake    chan struct{}
	quit    chan struct{}
	closed  bool
	wg      sync.WaitGroup

	segMax map[int]uint64 // highest event id appended per segment (in memory; unknown after a restart)

	Corrupt int // records dropped at open because of a bad checksum or a torn write
}

var crcTab = crc32.MakeTable(crc32.Castagnoli)

const (
	segPrefix = "wal-"
	segSuffix = ".seg"
	maxRecord = 1 << 20 // a record larger than this is corruption, not an event
)

// OpenWAL opens (creating if needed) the log in dir, repairing a torn tail.
func OpenWAL(dir string, maxSegBytes int64) (*WAL, error) {
	if maxSegBytes <= 0 {
		maxSegBytes = 64 << 20
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	w := &WAL{dir: dir, maxSeg: maxSegBytes, wake: make(chan struct{}, 1), quit: make(chan struct{}), segMax: map[int]uint64{}}
	segs, err := w.segments()
	if err != nil {
		return nil, err
	}
	for i, s := range segs {
		good, bad, err := scanSegment(filepath.Join(dir, s.name), nil)
		if err != nil {
			return nil, err
		}
		w.Corrupt += bad
		if i == len(segs)-1 { // the segment we will append to: cut anything after the last good record
			if err := os.Truncate(filepath.Join(dir, s.name), good); err != nil {
				return nil, err
			}
		}
	}
	next := 1
	if n := len(segs); n > 0 {
		next = segs[n-1].num
	}
	if err := w.openSegment(next); err != nil {
		return nil, err
	}
	w.wg.Add(1)
	go w.committer()
	return w, nil
}

type segInfo struct {
	name string
	num  int
}

func (w *WAL) segments() ([]segInfo, error) {
	ents, err := os.ReadDir(w.dir)
	if err != nil {
		return nil, err
	}
	var out []segInfo
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, segPrefix) || !strings.HasSuffix(n, segSuffix) {
			continue
		}
		var num int
		if _, err := fmt.Sscanf(strings.TrimSuffix(strings.TrimPrefix(n, segPrefix), segSuffix), "%d", &num); err == nil {
			out = append(out, segInfo{n, num})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].num < out[j].num })
	return out, nil
}

func (w *WAL) openSegment(num int) error {
	f, err := os.OpenFile(filepath.Join(w.dir, fmt.Sprintf("%s%08d%s", segPrefix, num, segSuffix)), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.f, w.w, w.seg, w.size = f, bufio.NewWriterSize(f, 256<<10), num, st.Size()
	return nil
}

// scanSegment reads records from a segment. It returns the offset just after the last good record and
// the number of bad records. fn, when set, receives every good payload.
func scanSegment(path string, fn func(payload []byte) error) (good int64, bad int, err error) {
	f, err := os.Open(path) //nolint:gosec // internal path
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 256<<10)
	var hdr [8]byte
	var off int64
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if err == io.EOF {
				return off, bad, nil
			}
			return off, bad + 1, nil // a torn header
		}
		n := binary.BigEndian.Uint32(hdr[:4])
		if n == 0 || n > maxRecord {
			return off, bad + 1, nil
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return off, bad + 1, nil // a torn payload
		}
		if crc32.Checksum(payload, crcTab) != binary.BigEndian.Uint32(hdr[4:]) {
			return off, bad + 1, nil
		}
		if fn != nil {
			if err := fn(payload); err != nil {
				return off, bad, err
			}
		}
		off += 8 + int64(n)
	}
}

func encode(e *Event) ([]byte, error) { return json.Marshal(e) }

func (w *WAL) writeRecord(payload []byte) error {
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(hdr[4:], crc32.Checksum(payload, crcTab))
	if _, err := w.w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := w.w.Write(payload); err != nil {
		return err
	}
	w.size += 8 + int64(len(payload))
	return nil
}

var errClosed = errors.New("lineage: wal closed")

// AppendSync writes the event and returns only after it is on stable storage. Callers that arrive while an
// fsync is running share the next one (group commit), so the cost per event falls as load rises.
func (w *WAL) AppendSync(e *Event) error {
	return w.AppendSyncID(e, 0)
}

// AppendSyncID is AppendSync that also records the event's id against its segment, so segments whose events
// are all committed can be deleted (DeleteBelow).
func (w *WAL) AppendSyncID(e *Event, id uint64) error {
	p, err := encode(e)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return errClosed
	}
	if err := w.writeRecord(p); err != nil {
		w.mu.Unlock()
		return err
	}
	if id > w.segMax[w.seg] {
		w.segMax[w.seg] = id
	}
	w.waiters = append(w.waiters, done)
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
	return <-done
}

// AppendBatch spills events without waiting for a sync; they are flushed and synced at the next commit,
// rotation or Close. A crash may lose the last few: spilled data is best effort by definition.
func (w *WAL) AppendBatch(es []*Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errClosed
	}
	for _, e := range es {
		p, err := encode(e)
		if err != nil {
			return err
		}
		if err := w.writeRecord(p); err != nil {
			return err
		}
	}
	return w.rotateLocked()
}

func (w *WAL) rotateLocked() error {
	if w.size < w.maxSeg {
		return nil
	}
	if err := w.syncLocked(); err != nil {
		return err
	}
	_ = w.f.Close()
	return w.openSegment(w.seg + 1)
}

func (w *WAL) syncLocked() error {
	if err := w.w.Flush(); err != nil {
		return err
	}
	return w.f.Sync()
}

func (w *WAL) committer() {
	defer w.wg.Done()
	for {
		select {
		case <-w.wake:
		case <-w.quit:
			return
		}
		w.mu.Lock()
		ws := w.waiters
		w.waiters = nil
		err := w.syncLocked()
		if err == nil {
			err = w.rotateLocked()
		}
		w.mu.Unlock()
		for _, c := range ws {
			c <- err
		}
	}
}

// Replay calls fn for every record, oldest first. A segment is deleted once every record in it was
// handled without error, except the one being appended to.
func (w *WAL) Replay(fn func(*Event) error) (n int, err error) {
	w.mu.Lock()
	if err := w.syncLocked(); err != nil {
		w.mu.Unlock()
		return 0, err
	}
	cur := w.seg
	w.mu.Unlock()
	segs, err := w.segments()
	if err != nil {
		return 0, err
	}
	for _, s := range segs {
		path := filepath.Join(w.dir, s.name)
		_, _, err := scanSegment(path, func(p []byte) error {
			var e Event
			if err := json.Unmarshal(p, &e); err != nil {
				return nil // a record that is not an event is skipped, not fatal
			}
			if err := fn(&e); err != nil {
				return err
			}
			n++
			return nil
		})
		if err != nil {
			return n, err
		}
		if s.num != cur {
			_ = os.Remove(path)
		}
	}
	return n, nil
}

// Segments reports how many segment files exist.
func (w *WAL) Segments() int { s, _ := w.segments(); return len(s) }

// Close flushes, syncs and closes the log.
func (w *WAL) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	ws := w.waiters
	w.waiters = nil
	err := w.syncLocked()
	_ = w.f.Close()
	w.mu.Unlock()
	for _, c := range ws {
		c <- err
	}
	close(w.quit)
	w.wg.Wait()
	return err
}

// Rotate closes the current segment (after syncing it) and starts the next, so that Replay can consume
// everything written so far.
func (w *WAL) Rotate() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errClosed
	}
	if err := w.syncLocked(); err != nil {
		return err
	}
	if w.size == 0 {
		return nil
	}
	_ = w.f.Close()
	return w.openSegment(w.seg + 1)
}

// DeleteBelow removes closed segments whose every recorded event id is below id (their events are
// committed elsewhere). Segments from before a restart have no recorded ids and are kept.
func (w *WAL) DeleteBelow(id uint64) int {
	w.mu.Lock()
	cur := w.seg
	w.mu.Unlock()
	segs, _ := w.segments()
	n := 0
	for _, s := range segs {
		if s.num == cur {
			continue
		}
		w.mu.Lock()
		mx, known := w.segMax[s.num]
		w.mu.Unlock()
		if known && mx < id && os.Remove(filepath.Join(w.dir, s.name)) == nil {
			w.mu.Lock()
			delete(w.segMax, s.num)
			w.mu.Unlock()
			n++
		}
	}
	return n
}
