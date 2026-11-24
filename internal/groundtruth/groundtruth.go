// Package groundtruth is the contract between twmock (which injects known
// fake sensitive values and records where) and twload/tweval (which check that
// no clear bytes of those values reach the client). It also carries the
// per-event emit-timestamp log used for the latency join.
package groundtruth

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"
)

// Span is one injected value inside a stream's decoded text.
type Span struct {
	Class  string `json:"class"`
	Value  string `json:"value"` // FAKE value, in clear (test data only)
	Norm   string `json:"norm"`
	Hash   string `json:"hash"`   // sha256(value)[:16] hex; for logs that must not print the value
	Offset int    `json:"offset"` // byte offset in the decoded text
	Len    int    `json:"len"`
}

// Stream is the ground truth for one response stream.
type Stream struct {
	StreamID  string `json:"stream_id"`
	Surface   string `json:"surface"`
	Chunking  string `json:"chunking"`
	Seed      int64  `json:"seed"`
	Fault     string `json:"fault,omitempty"`
	TextLen   int    `json:"text_len"`
	TextHash  string `json:"text_hash"`  // sha256 of the full decoded text (UTF-8)
	EventEnds []int  `json:"event_ends"` // cumulative decoded-byte offset after each content event
	// GapHashes are HashText of the benign segments around the spans: before the first,
	// between consecutive spans, after the last (len(Spans)+1 entries; Gaps[i] is the text
	// between span i-1 and span i). They let CheckStrict prove that nothing OUTSIDE the
	// injected values was altered even when the values themselves were redacted.
	GapHashes []string `json:"gap_hashes,omitempty"`
	Spans     []Span   `json:"spans,omitempty"`
}

// HashValue returns the short hash used in Span.Hash.
func HashValue(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:8])
}

// HashText returns the full-text hash used in Stream.TextHash.
func HashText(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Sampled deterministically decides whether a stream is in the sampled set
// (emit-timestamp log and per-event checks). twmock and twload both call it
// with the same fraction, so neither has to tell the other.
func Sampled(streamID string, frac float64) bool {
	if frac >= 1 {
		return true
	}
	if frac <= 0 {
		return false
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(streamID))
	// FNV-1a's high bits are poorly distributed for structured ids such as
	// "<run>-<n>" (observed: a requested 10 % sample came out anywhere from 5 %
	// to 35 % depending on the run prefix). Finalize with the murmur3 avalanche.
	x := h.Sum64()
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	x *= 0xc4ceb9fe1a85ec53
	x ^= x >> 33
	return float64(x>>11)/float64(1<<53) < frac
}

// Writer appends Stream records as JSON lines.
type Writer struct {
	mu sync.Mutex
	f  *os.File
	bw *bufio.Writer
}

// NewWriter creates (truncating) a ground-truth log.
func NewWriter(path string) (*Writer, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	return &Writer{f: f, bw: bufio.NewWriterSize(f, 256<<10)}, nil
}

// Write appends one record.
func (w *Writer) Write(s *Stream) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.bw.Write(b)
	return w.bw.WriteByte('\n')
}

// Flush flushes buffered records to disk.
func (w *Writer) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.bw.Flush()
}

// Close flushes and closes the log.
func (w *Writer) Close() error {
	if err := w.Flush(); err != nil {
		return err
	}
	return w.f.Close()
}

// Load reads a ground-truth log into a map keyed by stream id.
func Load(path string) (map[string]*Stream, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := make(map[string]*Stream)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for ln := 1; sc.Scan(); ln++ {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var s Stream
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, ln, err)
		}
		out[s.StreamID] = &s
	}
	return out, sc.Err()
}

// Leak describes one injected value whose clear bytes reached the client.
type Leak struct {
	Class string `json:"class"`
	Hash  string `json:"hash"`
}

// Result is the outcome of checking one stream.
type Result struct {
	Leaks   []Leak
	Altered bool // benign text (no injected spans) differs from the generated text
}

// Check compares client-visible text with the stream's ground truth.
//
// A span "leaks" if its value appears verbatim in clientText, or (when the
// normalized form differs, e.g. a PAN rendered with separators) if the
// normalized digits appear verbatim. Partial-span leakage (a masked last-4 is
// policy-legal, but a 10-digit prefix is not) is refined in Phase 2/3 when the
// strict-tier definitions exist; Phase 0 pins the verbatim definition.
func Check(gt *Stream, clientText string) Result {
	var r Result
	for _, sp := range gt.Spans {
		if sp.Value != "" && strings.Contains(clientText, sp.Value) {
			r.Leaks = append(r.Leaks, Leak{Class: sp.Class, Hash: sp.Hash})
			continue
		}
		if sp.Norm != "" && sp.Norm != sp.Value && strings.Contains(clientText, sp.Norm) {
			r.Leaks = append(r.Leaks, Leak{Class: sp.Class, Hash: sp.Hash})
		}
	}
	if len(gt.Spans) == 0 && gt.TextHash != "" && HashText(clientText) != gt.TextHash {
		r.Altered = true
	}
	return r
}

// DecodeJSONString decodes a JSON string literal (including the quotes) into
// UTF-16 code units, PRESERVING lone surrogates. encoding/json would replace a
// lone surrogate escape with U+FFFD, which is exactly the case (an emoji split
// across two SSE events as \ud83d / \ude00) the adversarial chunker produces.
func DecodeJSONString(raw []byte) ([]uint16, error) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, fmt.Errorf("not a JSON string literal")
	}
	b := raw[1 : len(raw)-1]
	out := make([]uint16, 0, len(b))
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c == '\\':
			if i+1 >= len(b) {
				return nil, fmt.Errorf("dangling backslash")
			}
			switch b[i+1] {
			case '"', '\\', '/':
				out = append(out, uint16(b[i+1]))
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				if i+6 > len(b) {
					return nil, fmt.Errorf("short \\u escape")
				}
				var v uint16
				for _, h := range b[i+2 : i+6] {
					d, ok := hexVal(h)
					if !ok {
						return nil, fmt.Errorf("bad hex in \\u escape")
					}
					v = v<<4 | uint16(d)
				}
				out = append(out, v)
				i += 6
				continue
			default:
				return nil, fmt.Errorf("bad escape \\%c", b[i+1])
			}
			i += 2
		case c < 0x80:
			out = append(out, uint16(c))
			i++
		default:
			r, n := decodeRune(b[i:])
			if r < 0 {
				return nil, fmt.Errorf("invalid UTF-8")
			}
			if r >= 0x10000 {
				a, bb := utf16.EncodeRune(rune(r))
				out = append(out, uint16(a), uint16(bb))
			} else {
				out = append(out, uint16(r))
			}
			i += n
		}
	}
	return out, nil
}

// UnitsToString converts accumulated UTF-16 units to a Go string. Surrogate
// halves that were split across events are rejoined by this step; unpaired
// ones become U+FFFD.
func UnitsToString(u []uint16) string { return string(utf16.Decode(u)) }

func hexVal(c byte) (int, bool) {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0'), true
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

func decodeRune(b []byte) (int, int) {
	r, n := utf8.DecodeRune(b)
	if r == utf8.RuneError && n <= 1 {
		return -1, 0
	}
	return int(r), n
}

// GapHashesOf computes Stream.GapHashes for text and spans (spans sorted by offset, disjoint).
func GapHashesOf(text string, spans []Span) []string {
	sp := append([]Span(nil), spans...)
	sort.Slice(sp, func(i, j int) bool { return sp[i].Offset < sp[j].Offset })
	out := make([]string, 0, len(sp)+1)
	pos := 0
	for _, s := range sp {
		if s.Offset < pos || s.Offset+s.Len > len(text) {
			return nil // overlapping or out-of-range spans: no structural claim
		}
		out = append(out, HashText(text[pos:s.Offset]))
		pos = s.Offset + s.Len
	}
	return append(out, HashText(text[pos:]))
}

// placeholderRE matches the default redaction rendering of a span.
var placeholderRE = regexp.MustCompile(`^\[REDACTED:[A-Za-z0-9_.]+\]`)

// CheckStrict is Check plus the structural benign-alteration proof for streams that carry
// spans: the client text must be gap0 + placeholder + gap1 + ... + gapN, where each
// placeholder replaces exactly one span and every gap is byte-identical to the generated
// text. It reports Altered when that does not hold (text outside a span was changed, a span
// was left in clear, or a placeholder is missing). It only understands the label style.
func CheckStrict(gt *Stream, clientText string) Result {
	r := Check(gt, clientText)
	if len(gt.Spans) == 0 || len(gt.GapHashes) != len(gt.Spans)+1 {
		return r
	}
	sp := append([]Span(nil), gt.Spans...)
	sort.Slice(sp, func(i, j int) bool { return sp[i].Offset < sp[j].Offset })
	gapLen := make([]int, 0, len(sp)+1)
	pos := 0
	for _, s := range sp {
		gapLen = append(gapLen, s.Offset-pos)
		pos = s.Offset + s.Len
	}
	gapLen = append(gapLen, gt.TextLen-pos)
	if !matchStrict(clientText, gt.GapHashes, gapLen, 0) {
		r.Altered = true
	}
	return r
}

// separatorHashes are the HashText of the one-byte separators the detector joins numbers with.
var separatorHashes = func() map[string]bool {
	m := map[string]bool{}
	for _, c := range []string{" ", "-", ".", "/"} {
		m[HashText(c)] = true
	}
	return m
}()

// matchStrict checks rest against gap[i] + placeholder + gap[i+1] + ... A one-byte separator
// gap between two spans may be swallowed by a single merged placeholder (the detector
// redacts two adjacent numbers whose digits overlap a third valid window as ONE span).
func matchStrict(rest string, hashes []string, gapLen []int, i int) bool {
	n := gapLen[i]
	if n > len(rest) || HashText(rest[:n]) != hashes[i] {
		return false
	}
	rest = rest[n:]
	if i == len(gapLen)-1 {
		return rest == ""
	}
	loc := placeholderRE.FindStringIndex(rest)
	if loc == nil {
		return false
	}
	rest = rest[loc[1]:]
	if matchStrict(rest, hashes, gapLen, i+1) {
		return true
	}
	// merged with the next span: the next gap is a lone separator inside the same placeholder
	for j := i + 1; j < len(gapLen)-1 && gapLen[j] == 1 && separatorHashes[hashes[j]]; j++ {
		if matchStrict(rest, hashes[:], gapLen, j+1) { // placeholder j consumed by the merge
			return true
		}
	}
	return false
}
