package dict

import (
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"testing"
	"time"
)

// TestMillionTermProfile records memory and scan speed for a 1M-term dictionary
// (WP3.1). Gated: it takes several seconds and a few hundred MB.
func TestMillionTermProfile(t *testing.T) {
	if os.Getenv("TW_DICT_SCALE") == "" {
		t.Skip("set TW_DICT_SCALE=1")
	}
	r := rand.New(rand.NewSource(3))
	const n = 1_000_000
	ts := make([]Term, n)
	for i := range ts {
		ts[i] = Term{fmt.Sprintf("%c%c%c%c-%07d", 'a'+r.Intn(26), 'a'+r.Intn(26), 'a'+r.Intn(26), 'a'+r.Intn(26), r.Intn(10_000_000)), uint32(i)}
	}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	t0 := time.Now()
	a, err := Build(ts, Options{Fold: true, WordBound: true})
	if err != nil {
		t.Fatal(err)
	}
	build := time.Since(t0)
	runtime.GC()
	runtime.ReadMemStats(&m1)
	text := make([]byte, 8<<20)
	for i := range text {
		text[i] = "abcdefghij -0123456789"[r.Intn(22)]
	}
	var st State
	t1 := time.Now()
	ms := a.Feed(&st, text, true, nil)
	el := time.Since(t1)
	t.Logf("terms=%d states=%d classes=%d table=%.0f MiB build=%v scan=%.0f MB/s matches=%d heap+=%.0f MiB",
		a.Terms(), a.States(), a.nClass, float64(a.Bytes())/(1<<20), build, float64(len(text))/1e6/el.Seconds(), len(ms),
		float64(m1.HeapAlloc-m0.HeapAlloc)/(1<<20))
}

func benchData(r *rand.Rand, nTerms int, sparse bool) (*Automaton, []byte) {
	const al = "abcdefghijklmnopqrstuvwxyz"
	ts := make([]Term, nTerms)
	for i := range ts {
		l := 6 + r.Intn(9)
		b := make([]byte, l)
		for j := range b {
			b[j] = al[r.Intn(26)]
		}
		ts[i] = Term{string(b), uint32(i)}
	}
	o := Options{Fold: true, WordBound: true}
	if sparse {
		o.DenseMaxStates = -1
	}
	a, err := Build(ts, o)
	if err != nil {
		panic(err)
	}
	// prose-like: words of 2..9 letters separated by spaces; a few real terms mixed in
	var text []byte
	for len(text) < 1<<20 {
		if r.Intn(2000) == 0 {
			text = append(text, ts[r.Intn(len(ts))].Text...)
		} else {
			for j, l := 0, 2+r.Intn(8); j < l; j++ {
				text = append(text, al[r.Intn(26)])
			}
		}
		text = append(text, ' ')
	}
	return a, text
}

func benchFeed(b *testing.B, n int, sparse bool) {
	a, text := benchData(rand.New(rand.NewSource(4)), n, sparse)
	dst := make([]Match, 0, 1024)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var st State
		dst = a.Feed(&st, text, true, dst[:0])
	}
}

func BenchmarkFeedDense5k(b *testing.B)  { benchFeed(b, 800, false) }
func BenchmarkFeedSparse5k(b *testing.B) { benchFeed(b, 5000, true) }
func BenchmarkFeedSparse1M(b *testing.B) { benchFeed(b, 300000, true) }

// BenchmarkPrefilterAblation measures the prefilter on prose that contains no term: the case it exists for.
func benchPrefilter(b *testing.B, n int, withFilter bool) {
	r := rand.New(rand.NewSource(5))
	const al = "abcdefghijklmnopqrstuvwxyz"
	ts := make([]Term, n)
	for i := range ts {
		l := 6 + r.Intn(9)
		bb := make([]byte, l)
		for j := range bb {
			bb[j] = al[r.Intn(26)]
		}
		ts[i] = Term{string(bb), uint32(i)}
	}
	a, err := Build(ts, Options{Fold: true, WordBound: true, DenseMaxStates: -1})
	if err != nil {
		b.Fatal(err)
	}
	pf := NewPrefilter(ts, true)
	text := make([]byte, 64<<10) // 64 KiB of prose-like text; terms are random letter strings, so none occurs
	for i := range text {
		text[i] = "etaoin shrdlu 0123456789.,"[r.Intn(26)]
	}
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if withFilter && !pf.MayMatch(text) {
			continue
		}
		var st State
		a.Feed(&st, text, true, nil)
	}
}

func BenchmarkPrefilterOff300k(b *testing.B) { benchPrefilter(b, 300000, false) }
func BenchmarkPrefilterOn300k(b *testing.B)  { benchPrefilter(b, 300000, true) }
func BenchmarkPrefilterOff5k(b *testing.B)   { benchPrefilter(b, 5000, false) }
func BenchmarkPrefilterOn5k(b *testing.B)    { benchPrefilter(b, 5000, true) }
