package sidecar

import (
	"bytes"
	"math/rand"
	"reflect"
	"testing"
)

func TestRequestRoundTrip(t *testing.T) {
	q := &Request{Op: OpClassify, ID: 42, DeadlineUS: 3000, Model: ModelNER, Items: [][]byte{[]byte("Jane Doe lives in"), {}, bytes.Repeat([]byte("x"), 1024)}}
	b, err := AppendRequest(nil, q)
	if err != nil {
		t.Fatal(err)
	}
	body, err := ReadFrame(bytes.NewReader(b), nil)
	if err != nil {
		t.Fatal(err)
	}
	var g Request
	if err := ParseRequest(body, &g); err != nil {
		t.Fatal(err)
	}
	if g.Op != q.Op || g.ID != q.ID || g.DeadlineUS != q.DeadlineUS || g.Model != q.Model || !reflect.DeepEqual(g.Items, q.Items) {
		t.Fatalf("round trip changed the request: %+v", g)
	}
}

func TestLimitsAreEnforced(t *testing.T) {
	if _, err := AppendRequest(nil, &Request{Op: OpClassify, Items: make([][]byte, MaxItems+1)}); err == nil {
		t.Fatal("too many items accepted")
	}
	if _, err := AppendRequest(nil, &Request{Op: OpClassify, Items: [][]byte{make([]byte, MaxItemBytes+1)}}); err == nil {
		t.Fatal("oversized item accepted")
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}), nil); err != ErrTooBig {
		t.Fatalf("oversized frame: %v", err)
	}
}

func TestResponseRoundTrip(t *testing.T) {
	b := AppendResponse(nil, 7, StatusOK, []float32{0, 0.5, 1}, true)
	body, _ := ReadFrame(bytes.NewReader(b), nil)
	id, st, sc, err := ParseResponse(body, nil)
	if err != nil || id != 7 || st != StatusOK || len(sc) != 3 || sc[2] != 1 || sc[1] < 0.499 || sc[1] > 0.501 {
		t.Fatalf("%v %v %v %v", id, st, sc, err)
	}
}

// Random and mutated frames never panic and never read out of range.
func TestParsersNeverPanic(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	good, _ := AppendRequest(nil, &Request{Op: OpClassify, ID: 1, DeadlineUS: 100, Model: ModelSecret, Items: [][]byte{[]byte("abc"), []byte("defg")}})
	good = good[4:]
	for i := 0; i < 20000; i++ {
		b := append([]byte(nil), good...)
		switch r.Intn(3) {
		case 0:
			b[r.Intn(len(b))] = byte(r.Intn(256))
		case 1:
			b = b[:r.Intn(len(b))]
		default:
			b = make([]byte, r.Intn(64))
			r.Read(b)
		}
		var q Request
		_ = ParseRequest(b, &q)
		_, _, _, _ = ParseResponse(b, nil)
	}
}

func FuzzSidecarProtocol(f *testing.F) {
	good, _ := AppendRequest(nil, &Request{Op: OpClassify, ID: 1, DeadlineUS: 100, Model: ModelSecret, Items: [][]byte{[]byte("abc")}})
	f.Add(good)
	f.Add(AppendResponse(nil, 1, StatusOK, []float32{0.3}, true))
	f.Fuzz(func(t *testing.T, frame []byte) {
		body, err := ReadFrame(bytes.NewReader(frame), nil)
		if err != nil {
			return
		}
		var q Request
		if ParseRequest(body, &q) == nil {
			// a parsed request must re-encode to an equivalent request
			b, err := AppendRequest(nil, &q)
			if err != nil {
				t.Fatalf("parsed request does not re-encode: %v", err)
			}
			body2, _ := ReadFrame(bytes.NewReader(b), nil)
			var q2 Request
			if err := ParseRequest(body2, &q2); err != nil || q2.Op != q.Op || q2.ID != q.ID || len(q2.Items) != len(q.Items) {
				t.Fatalf("round trip differs: %v", err)
			}
		}
		_, _, _, _ = ParseResponse(body, nil)
	})
}
