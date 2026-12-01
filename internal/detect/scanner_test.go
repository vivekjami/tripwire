package detect

import (
	"strings"
	"testing"
	"unsafe"
)

// ARCHITECTURE §6.3: the saved state is a small value type (<= 256 bytes).
func TestStateIsASmallValue(t *testing.T) {
	if n := unsafe.Sizeof(State{}); n > 256 {
		t.Fatalf("State is %d bytes", n)
	}
	var a T1
	a.Feed([]byte("cvv "), true)
	s := a.Save()
	a.Feed([]byte("zzzzzzzz"), true)
	if s == a.Save() {
		t.Fatal("Save must return a copy that later Feeds do not change")
	}
}

// driveFresh runs text through the Scanner INTERFACE, in fragments, using a brand-new scanner
// for every call and carrying only the saved State across: the whole contract of resumability.
func driveFresh(newScanner func() Scanner, text []byte, cuts []int) []Detection {
	var (
		st      State
		out     []Detection
		pending []byte
		base    int
		inPEM   bool
	)
	prev := 0
	cuts = append(append([]int(nil), cuts...), len(text))
	for k, c := range cuts {
		if c < prev {
			c = prev
		}
		pending = append(pending, text[prev:c]...)
		prev = c
		final := k == len(cuts)-1
		for len(pending) > 0 {
			if inPEM { // a caller that suppresses key blocks: wait for the END marker (or the end)
				i := len(out) - 1
				hdr := out[i].End - out[i].Start
				end, ok := PEMBlockEnd(text[out[i].Start:base+len(pending)], hdr)
				if !ok && !final && end < pemMaxBody+hdr {
					break
				}
				stop := out[i].Start + end
				if stop > base+len(pending) {
					break
				}
				sc := newScanner()
				sc.Restore(State{})
				sc.Skip(text[max(0, stop-ringKeep):stop])
				st = sc.Save()
				out[i].End = stop
				pending = pending[stop-base:]
				base, inPEM = stop, false
				continue
			}
			sc := newScanner()
			sc.Restore(st)
			done, safe := sc.Feed(pending, final)
			for _, d := range done {
				d.Start += base
				d.End += base
				out = append(out, d)
			}
			hdr, isPEM := sc.Header()
			if isPEM {
				out = append(out, Detection{Class: SecretPrivateKey, Start: base + safe, End: base + safe + hdr, Conf: privateKeyConf})
				sc.Skip(pending[safe : safe+hdr])
				st = sc.Save()
				pending = pending[safe+hdr:]
				base += safe + hdr
				inPEM = true
				continue
			}
			st = sc.Save()
			pending = pending[safe:]
			base += safe
			break
		}
	}
	if inPEM { // the text ended inside the block
		i := len(out) - 1
		end, _ := PEMBlockEnd(text[out[i].Start:], out[i].End-out[i].Start)
		out[i].End = out[i].Start + end
	}
	return out
}

func TestScannerResumesFromSavedStateAtEveryCut(t *testing.T) {
	fresh := func() Scanner { return new(T1) }
	checked := 0
	var d Detector
	for _, g := range goldens() {
		text := []byte(g)
		want := nonNil(d.Detect(text))
		for cut := 0; cut <= len(text); cut++ {
			got := nonNil(driveFresh(fresh, text, []int{cut}))
			if !equalDets(got, want) {
				t.Fatalf("%q cut %d:\n got  %+v\n want %+v", g, cut, got, want)
			}
			checked++
		}
		every := make([]int, len(text))
		for i := range every {
			every[i] = i
		}
		if got := nonNil(driveFresh(fresh, text, every)); !equalDets(got, want) {
			t.Fatalf("%q byte at a time:\n got  %+v\n want %+v", g, got, want)
		}
	}
	t.Logf("%d (golden, cut) pairs resumed from a saved state in a new scanner", checked)
}

func equalDets(a, b []Detection) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func BenchmarkScannerSaveRestore(b *testing.B) {
	var t T1
	t.Feed([]byte(strings.Repeat("context before the candidate ", 4)), true)
	var s State
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s = t.Save()
		t.Restore(s)
	}
	_ = s
}
