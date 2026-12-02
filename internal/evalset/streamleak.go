package evalset

import (
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"

	"github.com/vivekjami/tripwire/internal/detect"
)

// LeakRow is the stream-leak measurement for one best-effort class.
type LeakRow struct {
	Class       string  `json:"class"`
	N           int     `json:"n"`
	Residual    int     `json:"residual"`    // the value (or its tail) reached the output unredacted
	LeakEvents  int     `json:"leak_events"` // a prefix had been emitted before the anchor arrived
	ResidualPct float64 `json:"residual_pct"`
	LeakPct     float64 `json:"leak_event_pct"`
	HeldMeanB   float64 `json:"held_mean_bytes"` // mean of the largest held amount per text
}

// StreamLeaks runs positive examples of the best-effort (T3) classes through the real streaming chain
// with random fragmentation and counts what leaves. strict selects strict_tail_hold. The cost of the
// strict option is the held-bytes figure.
func StreamLeaks(ex []Example, strict bool, seed uint64) []LeakRow {
	set := &detect.StageSet{T3: &detect.T3Options{StrictTailHold: strict}}
	r := rand.New(rand.NewPCG(seed, seed^0xabcdef))
	type acc struct{ n, residual, leaks, held int }
	by := map[string]*acc{}
	dec := detect.DeciderFunc(func(detect.Detection) detect.Decision { return detect.Decision{Action: detect.Redact} })
	for i := range ex {
		e := &ex[i]
		if len(e.Spans) != 1 || e.Obf != "none" {
			continue
		}
		g := e.Spans[0]
		switch g.Class {
		case "PII.CONTACT.EMAIL", "PII.CONTACT.PHONE", "SECRET.URL_CRED", "SECRET.GENERIC", "SECRET.AWS_SECRET", "GOV.IN_PAN":
		default:
			continue
		}
		st := detect.NewStream(dec)
		st.Chain(set.Chain(dec, nil, nil))
		var out []byte
		held := 0
		text := []byte(e.Text)
		for p := 0; p < len(text); {
			n := 1 + r.IntN(8)
			if p+n > len(text) {
				n = len(text) - p
			}
			out, _ = st.Feed(text[p:p+n], out)
			held = max(held, st.Held())
			p += n
		}
		out, _ = st.Flush(out)
		a := by[g.Class]
		if a == nil {
			a = &acc{}
			by[g.Class] = a
		}
		a.n++
		val := e.Text[g.Start:g.End]
		// the value, or its last quarter, in the output is a residual leak: what follows the anchor
		// must never get out, only an already-emitted prefix may (that is the leak event)
		if strings.Contains(string(out), val) || len(val) >= 8 && strings.Contains(string(out), val[len(val)*3/4:]) {
			a.residual++
		}
		if len(st.StageLeaks()) > 0 {
			a.leaks++
		}
		a.held += held
	}
	var rows []LeakRow
	for c, a := range by {
		rows = append(rows, LeakRow{Class: c, N: a.n, Residual: a.residual, LeakEvents: a.leaks,
			ResidualPct: 100 * float64(a.residual) / float64(a.n), LeakPct: 100 * float64(a.leaks) / float64(a.n), HeldMeanB: float64(a.held) / float64(a.n)})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Class < rows[j].Class })
	return rows
}

// LeakMarkdown renders strict and non-strict measurements side by side.
func LeakMarkdown(plain, strict []LeakRow) string {
	var b strings.Builder
	b.WriteString("## T3 stream leaks (random 1-8 byte fragments, positives only)\n\n| Class | N | residual (default) | leak events (default) | held bytes (default) | residual (strict_tail_hold) | held bytes (strict) |\n|---|---:|---:|---:|---:|---:|---:|\n")
	sm := map[string]LeakRow{}
	for _, s := range strict {
		sm[s.Class] = s
	}
	for _, p := range plain {
		s := sm[p.Class]
		fmt.Fprintf(&b, "| %s | %d | %.1f%% | %.1f%% | %.1f | %.1f%% | %.1f |\n", p.Class, p.N, p.ResidualPct, p.LeakPct, p.HeldMeanB, s.ResidualPct, s.HeldMeanB)
	}
	return b.String()
}
