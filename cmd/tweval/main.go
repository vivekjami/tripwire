// Command tweval runs evaluations.
//
//	tweval detect -split dev ...   measure the detection pipeline on the evaluation set (WP3.5)
//	tweval gate ...                fail when the dev split regresses against the recorded baseline
//	tweval stream ...              end-to-end ground-truth streams against a running gateway (below)
//
// The stream mode runs end-to-end ground-truth evaluations against a running gateway.
//
//	tweval stream -target http://gw:8080 -key $KEY -ground-truth gt.jsonl -streams 100000
//
// twmock must run with --ground-truth gt.jsonl (the same path, readable here) and the
// gateway must route the model to it with a policy that redacts every injected class.
// Exit status 1 when any injected value leaked, any benign text was altered, or any
// stream failed.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/vivekjami/tripwire/internal/eval"
	"github.com/vivekjami/tripwire/internal/groundtruth"
)

func main() {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "detect":
			os.Exit(runDetect(os.Args[2:]))
		case "gate":
			os.Exit(runGate(os.Args[2:]))
		case "injection":
			os.Exit(runInjection(os.Args[2:]))
		}
	}
	if len(os.Args) < 2 || os.Args[1] != "stream" {
		fmt.Fprintln(os.Stderr, "usage: tweval stream|detect|gate [flags]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("stream", flag.ExitOnError)
	var (
		target  = fs.String("target", "http://127.0.0.1:8080", "gateway data-plane base URL")
		key     = fs.String("key", os.Getenv("TW_KEY"), "agent API key (default $TW_KEY)")
		proto   = fs.String("protocol", "chat", "chat | responses")
		gtPath  = fs.String("ground-truth", "", "twmock ground-truth JSONL (required)")
		streams = fs.Int("streams", 10000, "total streams")
		conc    = fs.Int("concurrency", 64, "parallel clients")
		chunks  = fs.String("chunks", "per-char,random:0.4,adversarial,boundary,token", "chunking modes, cycled")
		classes = fs.String("classes", "", "comma list of classes to inject (default: all generator classes except email)")
		benign  = fs.Float64("benign-frac", 0.2, "fraction of streams with nothing injected")
		events  = fs.Int("events", 40, "approximate content events per stream")
		seed    = fs.Int64("seed", 1, "run seed (stream ids are ev-<seed>-<n>)")
		strict  = fs.Bool("strict", true, "also prove no text outside injected values changed (label-style redaction)")
		model   = fs.String("model", "gpt-4o", "model name")
		wait    = fs.Duration("gt-wait", 30*time.Second, "how long to wait for twmock to flush ground truth")
		out     = fs.String("out", "", "write the JSON report here")
	)
	_ = fs.Parse(os.Args[2:])
	if *gtPath == "" || *key == "" {
		fmt.Fprintln(os.Stderr, "tweval: -ground-truth and -key (or $TW_KEY) are required")
		os.Exit(2)
	}
	cfg := eval.StreamConfig{
		Target: *target, Key: *key, Protocol: *proto, Model: *model, Streams: *streams, Concurrency: *conc,
		Chunks: strings.Split(*chunks, ","), BenignFrac: *benign, Events: *events, Seed: *seed, Strict: *strict,
		GroundTruth: func(ids []string) (map[string]*groundtruth.Stream, error) {
			deadline := time.Now().Add(*wait)
			for {
				gt, err := groundtruth.Load(*gtPath)
				if err == nil {
					missing := 0
					for _, id := range ids {
						if gt[id] == nil {
							missing++
						}
					}
					if missing == 0 || time.Now().After(deadline) {
						return gt, nil
					}
				} else if time.Now().After(deadline) {
					return nil, err
				}
				time.Sleep(time.Second)
			}
		},
	}
	if *classes != "" {
		cfg.Classes = strings.Split(*classes, ",")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	rep, err := eval.RunStreams(ctx, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tweval:", err)
		os.Exit(2)
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(b))
	if *out != "" {
		_ = os.WriteFile(*out, b, 0o644)
	}
	if !rep.OK() {
		fmt.Fprintf(os.Stderr, "FAIL: leaked=%d altered=%d completed=%d/%d\n", rep.Leaked, rep.Altered, rep.Completed, rep.Streams)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "PASS: %d streams, %d injected values, 0 leaked, 0 altered\n", rep.Streams, rep.Injected)
}
