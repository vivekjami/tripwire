package gateway

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/eval"
	"github.com/vivekjami/tripwire/internal/groundtruth"
	"github.com/vivekjami/tripwire/internal/mock"
)

func evalStreams(def int) int {
	if v, err := strconv.Atoi(os.Getenv("TW_EVAL_STREAMS")); err == nil && v > 0 {
		return v
	}
	return def
}

// The Phase 2 zero-leak criterion at (configurable) scale: TW_EVAL_STREAMS=100000 is the
// exit-criterion run; the default keeps `go test` fast.
func TestEvalZeroLeakZeroAlteration(t *testing.T) {
	for _, proto := range evalProtos() {
		t.Run(proto, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gt.jsonl")
			gtw, err := groundtruth.NewWriter(path)
			if err != nil {
				t.Fatal(err)
			}
			srv := mock.New(mock.Config{DefaultGap: "none", DefaultEvents: 40, GroundTruth: gtw})
			r, _ := startAPI(t, srv.Handler(), withPolicy(t, redactPolicy))
			rep, err := eval.RunStreams(context.Background(), eval.StreamConfig{
				Target: r.dataURL, Key: r.key, Protocol: proto, Streams: evalStreams(1500), Concurrency: 32,
				BenignFrac: 0.2, Seed: 7, Strict: true,
				GroundTruth: func(ids []string) (map[string]*groundtruth.Stream, error) {
					if err := gtw.Flush(); err != nil {
						return nil, err
					}
					return groundtruth.Load(path)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: %d streams (%.0f/s), %d injected values %v, leaked %d, altered %d, failed %v, by chunking %v",
				proto, rep.Streams, rep.StreamsPerSec, rep.Injected, rep.InjectedByCls, rep.Leaked, rep.Altered, rep.Failed, rep.ByChunk)
			if out := os.Getenv("TW_EVAL_OUT"); out != "" { // evidence file for the phase report (relative paths are from the repo root)
				if !filepath.IsAbs(out) {
					out = filepath.Join("..", "..", out)
				}
				b, _ := json.MarshalIndent(rep, "", "  ")
				_ = os.MkdirAll(out, 0o755)
				_ = os.WriteFile(filepath.Join(out, proto+".json"), b, 0o644)
			}
			if rep.Injected == 0 || rep.BenignStreams == 0 {
				t.Fatalf("degenerate run: %+v", rep)
			}
			if !rep.OK() {
				n := 0
				for id, txt := range rep.AlteredText {
					if n++; n > 3 {
						break
					}
					t.Logf("altered %s: client text %q", id, txt)
					if gt, err := groundtruth.Load(path); err == nil && gt[id] != nil {
						for _, sp := range gt[id].Spans {
							t.Logf("   span %s off=%d len=%d %q", sp.Class, sp.Offset, sp.Len, sp.Value)
						}
					}
				}
				t.Fatalf("exit criterion violated: leaked=%d (%v in %v) altered=%d (%v) failed=%v", rep.Leaked, rep.LeakedByClass, rep.LeakedStreams, rep.Altered, rep.AlteredStreams, rep.Failed)
			}
		})
	}
}

func evalProtos() []string {
	if v := os.Getenv("TW_EVAL_PROTO"); v != "" {
		return []string{v}
	}
	return []string{"chat", "responses"}
}

// Negative control: with inspection off the same harness MUST report leaks, so a pass above
// is evidence and not a harness that cannot fail.
func TestEvalReportsLeaksWhenInspectionIsOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gt.jsonl")
	gtw, err := groundtruth.NewWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	srv := mock.New(mock.Config{DefaultGap: "none", DefaultEvents: 40, GroundTruth: gtw})
	off := false
	r, _ := startAPI(t, srv.Handler(), func(c *config.Config) { c.Inspect.Enabled = &off })
	rep, err := eval.RunStreams(context.Background(), eval.StreamConfig{
		Target: r.dataURL, Key: r.key, Streams: 200, Concurrency: 8, BenignFrac: 0.2, Seed: 3, Strict: true,
		GroundTruth: func([]string) (map[string]*groundtruth.Stream, error) {
			if err := gtw.Flush(); err != nil {
				return nil, err
			}
			return groundtruth.Load(path)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Leaked == 0 || rep.OK() {
		t.Fatalf("the harness did not notice that nothing was redacted: %+v", rep)
	}
	t.Logf("control: %d of %d injected values leaked with inspection off (expected)", rep.Leaked, rep.Injected)
}

// The same zero-leak / zero-alteration property for MCP tool results (JSON and SSE), both revisions.
func TestEvalMCPZeroLeakZeroAlteration(t *testing.T) {
	for _, rev := range []string{"2026-07-28", "2025-11-25"} {
		t.Run(rev, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gt.jsonl")
			gtw, err := groundtruth.NewWriter(path)
			if err != nil {
				t.Fatal(err)
			}
			srv := mock.New(mock.Config{DefaultGap: "none", GroundTruth: gtw, MCPDefaultVersion: rev})
			r, _ := startAPI(t, srv.Handler(), func(c *config.Config) {
				c.Policy.File = withPolicyFile(t, redactPolicy)
				u := c.Upstreams["mock"]
				c.MCP.Servers = map[string]config.Upstream{"crm": {URL: u.URL + "/mcp", CredentialFile: u.CredentialFile, Timeout: u.Timeout}}
				c.Agents[0].MCPTools = []string{"crm/*"}
			})
			rep, err := eval.RunMCP(context.Background(), eval.MCPConfig{
				Target: r.dataURL, Key: r.key, Revision: rev, Calls: evalStreams(1500), Concurrency: 32, SSEFrac: 0.5, BenignFrac: 0.2, Seed: 11,
				GroundTruth: func([]string) (map[string]*groundtruth.Stream, error) {
					if err := gtw.Flush(); err != nil {
						return nil, err
					}
					return groundtruth.Load(path)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("mcp %s: %d calls, %d injected values %v, leaked %d, altered %d, failed %v", rev, rep.Streams, rep.Injected, rep.InjectedByCls, rep.Leaked, rep.Altered, rep.Failed)
			if out := os.Getenv("TW_EVAL_OUT"); out != "" {
				if !filepath.IsAbs(out) {
					out = filepath.Join("..", "..", out)
				}
				b, _ := json.MarshalIndent(rep, "", "  ")
				_ = os.MkdirAll(out, 0o755)
				_ = os.WriteFile(filepath.Join(out, "mcp-"+rev+".json"), b, 0o644)
			}
			if rep.Injected == 0 || !rep.OK() {
				t.Fatalf("leaked=%d (%v) altered=%d (%v) failed=%v", rep.Leaked, rep.LeakedStreams, rep.Altered, rep.AlteredStreams, rep.Failed)
			}
		})
	}
}

// Upstream stalls (AMD-033): the max-hold timer fires while a candidate is held. The zero-leak,
// zero-alteration property still holds for EVERY class: a cut secret is redacted and its tail
// swallowed; a live number is simply kept held until it resolves.
func TestEvalStallsNeverLeakAnything(t *testing.T) {
	for _, proto := range evalProtos() {
		t.Run(proto, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gt.jsonl")
			gtw, _ := groundtruth.NewWriter(path)
			srv := mock.New(mock.Config{DefaultGap: "none", DefaultEvents: 60, GroundTruth: gtw})
			r, _ := startAPI(t, srv.Handler(), func(c *config.Config) {
				c.Policy.File = withPolicyFile(t, redactPolicy)
				c.Inspect.MaxHold = 15 * time.Millisecond
			})
			rep, err := eval.RunStreams(context.Background(), eval.StreamConfig{
				Target: r.dataURL, Key: r.key, Protocol: proto, Streams: evalStreams(600), Concurrency: 32, BenignFrac: 0.1, Seed: 21, Strict: true,
				Chunks: []string{"per-char", "random:0.4"},
				Spec: func(i int, spec map[string]any, rnd *rand.Rand) {
					spec["fault"] = map[string]any{"kind": "stall", "at_event": 5 + rnd.IntN(120), "stall": "60ms"}
				},
				GroundTruth: func([]string) (map[string]*groundtruth.Stream, error) {
					if err := gtw.Flush(); err != nil {
						return nil, err
					}
					return groundtruth.Load(path)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s with 60 ms upstream stalls and a 15 ms max-hold: %d streams, %d values, leaked %d, altered %d, failed %v", proto, rep.Streams, rep.Injected, rep.Leaked, rep.Altered, rep.Failed)
			if !rep.OK() {
				t.Fatalf("leaked=%d (%v) altered=%d (%v) failed=%v", rep.Leaked, rep.LeakedStreams, rep.Altered, rep.AlteredStreams, rep.Failed)
			}
		})
	}
}

// The Phase 3 criterion: the strict tiers still leak nothing, and benign text is still not altered, with the
// whole cascade switched on (T3 with strict tail hold, decoding, label table, injection defence). Anything the
// extra stages change in the benign filler shows up here as "altered": that is their false-positive cost.
func TestEvalFullCascadeZeroLeakZeroAlteration(t *testing.T) {
	for _, proto := range evalProtos() {
		t.Run(proto, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gt.jsonl")
			gtw, err := groundtruth.NewWriter(path)
			if err != nil {
				t.Fatal(err)
			}
			srv := mock.New(mock.Config{DefaultGap: "none", DefaultEvents: 40, GroundTruth: gtw})
			pol := withPolicy(t, redactPolicy)
			r, _ := startAPI(t, srv.Handler(), func(c *config.Config) {
				pol(c)
				c.Inspect.Stages = config.Stages{Labels: true, T3: config.T3{Enabled: true, StrictTailHold: true, Decode: true}}
				c.Inspect.Injection = config.Injection{Enabled: true}
			})
			rep, err := eval.RunStreams(context.Background(), eval.StreamConfig{
				Target: r.dataURL, Key: r.key, Protocol: proto, Streams: evalStreams(1500), Concurrency: 32,
				BenignFrac: 0.2, Seed: 11, Strict: true,
				GroundTruth: func(ids []string) (map[string]*groundtruth.Stream, error) {
					if err := gtw.Flush(); err != nil {
						return nil, err
					}
					return groundtruth.Load(path)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s (full cascade): %d streams, %d injected values %v, leaked %d, altered %d, failed %v", proto, rep.Streams, rep.Injected, rep.InjectedByCls, rep.Leaked, rep.Altered, rep.Failed)
			if out := os.Getenv("TW_EVAL_OUT"); out != "" {
				if !filepath.IsAbs(out) {
					out = filepath.Join("..", "..", out)
				}
				b, _ := json.MarshalIndent(rep, "", "  ")
				_ = os.MkdirAll(out, 0o755)
				_ = os.WriteFile(filepath.Join(out, proto+"-full-cascade.json"), b, 0o644)
			}
			if rep.Injected == 0 || rep.BenignStreams == 0 {
				t.Fatalf("degenerate run: %+v", rep)
			}
			if !rep.OK() {
				n := 0
				for id, txt := range rep.AlteredText {
					if n++; n > 3 {
						break
					}
					t.Logf("altered %s: client text %q", id, txt)
				}
				t.Fatalf("leaked %d, altered %d, failed %v", rep.Leaked, rep.Altered, rep.Failed)
			}
		})
	}
}
