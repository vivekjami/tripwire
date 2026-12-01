package detect

import (
	"math/rand/v2"
	"strings"
	"testing"
)

var proseWords = strings.Fields(`the of and to in a is that for it as with was on be by this have from or one had not but what all were when we there can an your which their said if do will each about how up out them then she many some so these would other into has more her two like him see time could no make than first been its who now people my made over did down only way find use may water long little very after words called just where most know get through back much before go good new write our used me man too any day same right look think also around another came come work three word must because does part even place well such here take why things help put years different away again off went old number great tell men say small every found still between name should home big give air line set own under read last never us left end along while might next sound below saw something thought both few those always looked show large often together asked house don't world going want school important until form food keep children feet land side without boy once animals life enough took sometimes four head above kind began almost live page got earth need far hand high year mother light country father let night picture being study second soon story since white ever paper hard near sentence better best across during today however sure knew try told young sun thing whole hear example heard several change answer room sea against top turned learn point city play toward five using himself usually`)

func prose(n int) []byte {
	r := rand.New(rand.NewPCG(1, 2))
	var sb strings.Builder
	for sb.Len() < n {
		sb.WriteString(proseWords[r.IntN(len(proseWords))])
		if r.IntN(12) == 0 {
			sb.WriteString(". ")
		} else {
			sb.WriteByte(' ')
		}
	}
	return []byte(sb.String()[:n])
}

// digitDense is adversarial: nothing but short digit groups and separators, so
// every position starts a candidate run.
func digitDense(n int) []byte {
	r := rand.New(rand.NewPCG(3, 4))
	var sb strings.Builder
	seps := []string{" ", "-", ".", "/"}
	for sb.Len() < n {
		for k := 0; k < 1+r.IntN(5); k++ {
			sb.WriteByte(byte('0' + r.IntN(10)))
		}
		sb.WriteString(seps[r.IntN(len(seps))])
	}
	return []byte(sb.String()[:n])
}

func benchDetect(b *testing.B, text []byte) {
	var d Detector
	d.Detect(text) // warm buffers
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.sc.w.scan(text, nil, true, false, false)
	}
}

func BenchmarkScanProse16K(b *testing.B)      { benchDetect(b, prose(16<<10)) }
func BenchmarkScanDigitDense16K(b *testing.B) { benchDetect(b, digitDense(16<<10)) }

func BenchmarkStreamFeedProse(b *testing.B) {
	text := prose(64 << 10)
	frag := text[:48]
	s := NewStream(redactor{})
	var out []byte
	b.SetBytes(int64(len(frag)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		out, _ = s.Feed(frag, out[:0])
	}
}

// A coarse regression floor (the real gate is the benchmark against the plan's
// 300 MB/s prose and 10 MB/s adversarial targets). Skipped under -short and the
// race detector, where timings mean nothing.
func TestFrontEndThroughputFloor(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("timing test")
	}
	for name, c := range map[string]struct {
		text  []byte
		floor float64 // MB/s, far below the measured value, above a gross regression
	}{"prose": {prose(1 << 20), 100}, "digit-dense": {digitDense(256 << 10), 4}} {
		var d Detector
		d.Detect(c.text)
		best := 0.0
		for i := 0; i < 5; i++ {
			r := testing.Benchmark(func(b *testing.B) {
				b.SetBytes(int64(len(c.text)))
				for j := 0; j < b.N; j++ {
					d.sc.w.scan(c.text, nil, true, false, false)
				}
			})
			if v := float64(r.Bytes) * float64(r.N) / r.T.Seconds() / 1e6; v > best {
				best = v
			}
		}
		t.Logf("%s: %.0f MB/s", name, best)
		if best < c.floor {
			t.Errorf("%s throughput %.0f MB/s is below the regression floor %.0f MB/s", name, best, c.floor)
		}
	}
}
