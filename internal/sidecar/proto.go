// Package sidecar is the gateway's link to the stage-3 classifier process (twclf): a small
// length-prefixed binary protocol over a Unix domain socket, with a deadline on every request.
//
// Frame (both directions): uint32 length of the rest, then the body.
//
//	request  body: version(1)=1 op(1) id(8) deadlineUS(4) payload
//	response body: version(1)=1 status(1) id(8) payload
//
// deadlineUS is the time the client will still wait, in microseconds, measured from when the server
// reads the frame; the server must not answer later than that (it answers StatusDeadline instead).
//
// OpClassify payload: model(1) count(2) then count x [len(2) bytes]; the response payload is
// count(2) then count x uint16 score (0..65535 = probability 0..1). OpPing has no payload.
package sidecar

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Protocol limits. Anything larger is refused before it is read.
const (
	Version       = 1
	MaxFrame      = 1 << 20 // 1 MiB
	MaxItems      = 64
	MaxItemBytes  = 1024
	reqHeaderLen  = 1 + 1 + 8 + 4
	respHeaderLen = 1 + 1 + 8
)

// Op is a request type.
type Op uint8

// Operations.
const (
	OpPing Op = iota + 1
	OpClassify
)

// ModelID selects a model.
type ModelID uint8

// Models.
const (
	ModelSecret ModelID = iota + 1 // S3-SECRET: secret vs benign high-entropy token
	ModelNER                       // S3-NER: PERSON / ADDRESS / ORG
	ModelInject                    // S3-INJECT: prompt injection
)

// Status is a response code.
type Status uint8

// Status codes.
const (
	StatusOK Status = iota
	StatusDeadline
	StatusOverloaded
	StatusBadRequest
	StatusInternal
)

func (s Status) String() string {
	switch s {
	case StatusOK:
		return "ok"
	case StatusDeadline:
		return "deadline"
	case StatusOverloaded:
		return "overloaded"
	case StatusBadRequest:
		return "bad_request"
	}
	return "internal"
}

// Request is a decoded request.
type Request struct {
	Op         Op
	ID         uint64
	DeadlineUS uint32
	Model      ModelID
	Items      [][]byte // alias the frame buffer
}

// Errors.
var (
	ErrFrame   = errors.New("sidecar: malformed frame")
	ErrTooBig  = errors.New("sidecar: frame too large")
	ErrVersion = errors.New("sidecar: unsupported protocol version")
)

// ReadFrame reads one frame body into buf (reused when large enough).
func ReadFrame(r io.Reader, buf []byte) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > MaxFrame {
		return nil, ErrTooBig
	}
	if int(n) > cap(buf) {
		buf = make([]byte, n)
	}
	buf = buf[:n]
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// AppendRequest appends a request frame.
func AppendRequest(dst []byte, q *Request) ([]byte, error) {
	if len(q.Items) > MaxItems {
		return dst, fmt.Errorf("sidecar: %d items exceeds %d", len(q.Items), MaxItems)
	}
	start := len(dst)
	dst = append(dst, 0, 0, 0, 0, Version, byte(q.Op))
	dst = binary.BigEndian.AppendUint64(dst, q.ID)
	dst = binary.BigEndian.AppendUint32(dst, q.DeadlineUS)
	if q.Op == OpClassify {
		dst = append(dst, byte(q.Model))
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(q.Items)))
		for _, it := range q.Items {
			if len(it) > MaxItemBytes {
				return dst[:start], fmt.Errorf("sidecar: item of %d bytes exceeds %d", len(it), MaxItemBytes)
			}
			dst = binary.BigEndian.AppendUint16(dst, uint16(len(it)))
			dst = append(dst, it...)
		}
	}
	binary.BigEndian.PutUint32(dst[start:], uint32(len(dst)-start-4))
	return dst, nil
}

// ParseRequest decodes a request body. It never panics and never reads past body.
func ParseRequest(body []byte, q *Request) error {
	if len(body) < reqHeaderLen {
		return ErrFrame
	}
	if body[0] != Version {
		return ErrVersion
	}
	q.Op = Op(body[1])
	q.ID = binary.BigEndian.Uint64(body[2:])
	q.DeadlineUS = binary.BigEndian.Uint32(body[10:])
	q.Items = q.Items[:0]
	p := body[reqHeaderLen:]
	switch q.Op {
	case OpPing:
		if len(p) != 0 {
			return ErrFrame
		}
		return nil
	case OpClassify:
		if len(p) < 3 {
			return ErrFrame
		}
		q.Model = ModelID(p[0])
		n := int(binary.BigEndian.Uint16(p[1:]))
		p = p[3:]
		if n > MaxItems {
			return ErrFrame
		}
		for i := 0; i < n; i++ {
			if len(p) < 2 {
				return ErrFrame
			}
			l := int(binary.BigEndian.Uint16(p))
			p = p[2:]
			if l > MaxItemBytes || l > len(p) {
				return ErrFrame
			}
			q.Items = append(q.Items, p[:l:l])
			p = p[l:]
		}
		if len(p) != 0 {
			return ErrFrame
		}
		return nil
	}
	return ErrFrame
}

// AppendResponse appends a response frame; scores is used only for StatusOK on OpClassify.
func AppendResponse(dst []byte, id uint64, st Status, scores []float32, classify bool) []byte {
	start := len(dst)
	dst = append(dst, 0, 0, 0, 0, Version, byte(st))
	dst = binary.BigEndian.AppendUint64(dst, id)
	if st == StatusOK && classify {
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(scores)))
		for _, s := range scores {
			dst = binary.BigEndian.AppendUint16(dst, scoreToU16(s))
		}
	}
	binary.BigEndian.PutUint32(dst[start:], uint32(len(dst)-start-4))
	return dst
}

func scoreToU16(s float32) uint16 {
	switch {
	case s != s || s <= 0:
		return 0
	case s >= 1:
		return 65535
	}
	return uint16(s*65535 + 0.5)
}

// ParseResponse decodes a response body into its id, status and scores.
func ParseResponse(body []byte, scores []float32) (id uint64, st Status, out []float32, err error) {
	if len(body) < respHeaderLen {
		return 0, 0, nil, ErrFrame
	}
	if body[0] != Version {
		return 0, 0, nil, ErrVersion
	}
	st = Status(body[1])
	id = binary.BigEndian.Uint64(body[2:])
	p := body[respHeaderLen:]
	out = scores[:0]
	if len(p) == 0 {
		return id, st, out, nil
	}
	if len(p) < 2 {
		return id, st, nil, ErrFrame
	}
	n := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if n > MaxItems || len(p) != 2*n {
		return id, st, nil, ErrFrame
	}
	for i := 0; i < n; i++ {
		out = append(out, float32(binary.BigEndian.Uint16(p[2*i:]))/65535)
	}
	return id, st, out, nil
}
