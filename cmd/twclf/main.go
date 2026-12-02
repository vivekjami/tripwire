// Command twclf is the stage-3 classifier sidecar: it serves the sidecar protocol on a Unix socket.
// Models are small hashed-n-gram logistic classifiers loaded from JSON (see models/); a model that is
// not given falls back to a built-in heuristic marked experimental.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/vivekjami/tripwire/internal/sidecar"
)

func main() {
	sock := flag.String("socket", "/run/tripwire/twclf.sock", "Unix socket path")
	secret := flag.String("secret", "", "weights file for S3-SECRET (default: built-in heuristic, experimental)")
	ner := flag.String("ner", "", "weights file for S3-NER")
	inject := flag.String("inject", "", "weights file for S3-INJECT")
	maxBatch := flag.Int("max-batch", 64, "items per model call")
	maxWait := flag.Duration("max-wait", 500*time.Microsecond, "longest a request waits for batch company")
	flag.Parse()

	models := map[sidecar.ModelID]sidecar.Model{sidecar.ModelSecret: sidecar.SecretHeuristic{}}
	for id, path := range map[sidecar.ModelID]string{sidecar.ModelSecret: *secret, sidecar.ModelNER: *ner, sidecar.ModelInject: *inject} {
		if path == "" {
			continue
		}
		m, err := sidecar.LoadLinear(path)
		if err != nil {
			log.Fatalf("twclf: %v", err)
		}
		models[id] = m
	}
	_ = os.Remove(*sock)
	l, err := net.Listen("unix", *sock)
	if err != nil {
		log.Fatalf("twclf: %v", err)
	}
	_ = os.Chmod(*sock, 0o660)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	for id, m := range models {
		c := m.Card()
		fmt.Fprintf(os.Stderr, "twclf: model %d %s %s experimental=%v\n", id, c.Name, c.Version, c.Experimental)
	}
	s := &sidecar.Server{Models: models, MaxBatch: *maxBatch, MaxWait: *maxWait, Logf: log.Printf}
	if err := s.Serve(ctx, l); err != nil {
		log.Fatalf("twclf: %v", err)
	}
}
