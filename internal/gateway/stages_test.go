package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/config"
	"github.com/vivekjami/tripwire/internal/dict"
)

func withStages(t *testing.T, st config.Stages) func(*config.Config) {
	return func(c *config.Config) {
		c.Policy.File = withPolicyFile(t, redactPolicy)
		c.Inspect.Stages = st
	}
}

func stageCfg(t *testing.T) config.Stages {
	f := filepath.Join(t.TempDir(), "terms.txt")
	if err := os.WriteFile(f, []byte("# customer code names\nProject Falcon\nacme-internal\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Stages{
		Dictionaries: []config.Dictionary{{Name: "code names", File: f}},
		Labels:       true,
		T3:           config.T3{Enabled: true, StrictTailHold: true},
	}
}

func TestStagesRedactRequestsThroughTheGateway(t *testing.T) {
	r, rec := startAPI(t, mockUpstream(), withStages(t, stageCfg(t)))
	resp, body := post(t, r, chatBody("Project Falcon: mail jane.doe@example.com, password=Hunter2!x, INTERNAL USE ONLY"), nil)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	_, _, got := rec.snapshot()
	for _, leak := range []string{"Project Falcon", "jane.doe", "Hunter2", "INTERNAL USE ONLY"} {
		if strings.Contains(string(got), leak) {
			t.Errorf("%q reached the upstream: %s", leak, got)
		}
	}
	for _, want := range []string{"CUSTOM.DICT", "PII.CONTACT.EMAIL", "SECRET.GENERIC", "LABEL.CONFIDENTIAL"} {
		if !strings.Contains(string(got), "[REDACTED:"+want+"]") {
			t.Errorf("no %s placeholder in %s", want, got)
		}
	}
}

func TestStagesRedactStreamedResponsesAcrossEvents(t *testing.T) {
	pieces := []string{sseJSON("Write to jane.d"), sseJSON("oe@exam"), sseJSON("ple.com about Project "), sseJSON("Falcon today."), "data: [DONE]\n\n"}
	r, _ := startAPI(t, sseUpstream(pieces, 5*time.Millisecond, nil), withStages(t, stageCfg(t)))
	body := readAll(streamPost(t, r, streamReq))
	got := streamContent(body)
	if got != "Write to [REDACTED:PII.CONTACT.EMAIL] about [REDACTED:CUSTOM.DICT] today." {
		t.Fatalf("client text %q\nraw: %s", got, body)
	}
}

func TestStagesAreOffUnlessConfigured(t *testing.T) {
	r, rec := startAPI(t, mockUpstream(), withStages(t, config.Stages{}))
	post(t, r, chatBody("Project Falcon jane.doe@example.com"), nil)
	_, _, got := rec.snapshot()
	if !strings.Contains(string(got), "Project Falcon") || !strings.Contains(string(got), "jane.doe@example.com") {
		t.Fatalf("stages ran although none were configured: %s", got)
	}
}

func TestPublishingADictionaryChangesNewRequestsOnly(t *testing.T) {
	r, rec := startAPI(t, mockUpstream(), withStages(t, config.Stages{Labels: true}))
	post(t, r, chatBody("secret codename Zephyr here"), nil)
	if _, _, got := rec.snapshot(); !strings.Contains(string(got), "Zephyr") {
		t.Fatalf("unexpected redaction before publish: %s", got)
	}
	a, err := dict.Build([]dict.Term{{Text: "Zephyr", ID: 1}}, dict.Options{Fold: true, WordBound: true})
	if err != nil {
		t.Fatal(err)
	}
	r.s.PublishDictionary("", a)
	post(t, r, chatBody("secret codename Zephyr here"), nil)
	if _, _, got := rec.snapshot(); strings.Contains(string(got), "Zephyr") {
		t.Fatalf("published dictionary not applied: %s", got)
	}
}

func TestBadStageConfigIsRejected(t *testing.T) {
	_, err := buildStages(config.Stages{T3: config.T3{Enabled: true, Disable: []string{"nope"}}})
	if err == nil {
		t.Fatal("unknown detector accepted")
	}
	_, err = buildStages(config.Stages{Dictionaries: []config.Dictionary{{File: "/nonexistent/terms"}}})
	if err == nil {
		t.Fatal("missing dictionary file accepted")
	}
}
