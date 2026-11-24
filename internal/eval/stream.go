// Package eval drives end-to-end ground-truth evaluations against a running
// gateway (WP2.9): the mock upstream injects known fake sensitive values into
// streamed responses and records where; this package plays the client, rebuilds
// the text the client actually received, and counts what leaked and what was
// altered that should not have been.
package eval

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vivekjami/tripwire/internal/gen"
	"github.com/vivekjami/tripwire/internal/groundtruth"
)

// StreamConfig configures a stream evaluation.
type StreamConfig struct {
	Target      string        // gateway data-plane base URL
	Key         string        // agent bearer token
	Protocol    string        // chat (default) | responses
	Model       string        // default gpt-4o
	Streams     int           // total streams
	Concurrency int           // parallel clients
	Chunks      []string      // chunking modes cycled over streams
	Classes     []string      // classes to inject (default: every class the generator supports except email)
	BenignFrac  float64       // fraction of streams with nothing injected (alteration baseline)
	Events      int           // approximate content events per stream
	Seed        int64         // run seed; stream i uses a seed derived from it
	Timeout     time.Duration // per stream
	// GroundTruth returns the mock's ground truth for stream ids once the run is done.
	GroundTruth func(ids []string) (map[string]*groundtruth.Stream, error)
	// Strict also proves nothing outside an injected value was altered (label-style redaction only).
	Strict bool
	// Spec, when set, may adjust the mock control document of stream i (faults, chunking...).
	Spec func(i int, spec map[string]any, r *rand.Rand)
	// Dump, when set, receives the raw SSE bytes the client got for each stream (debugging).
	Dump   func(id string, raw []byte)
	Client *http.Client
}

// Report is the outcome of a run.
type Report struct {
	Streams        int               `json:"streams"`
	Completed      int               `json:"completed"`
	Failed         map[string]int    `json:"failed,omitempty"` // by reason
	Injected       int               `json:"injected_values"`
	InjectedByCls  map[string]int    `json:"injected_by_class"`
	Leaked         int               `json:"leaked_values"`
	LeakedByClass  map[string]int    `json:"leaked_by_class,omitempty"`
	LeakedStreams  []string          `json:"leaked_streams,omitempty"`
	BenignStreams  int               `json:"benign_streams"`
	Altered        int               `json:"altered_streams"`
	AlteredStreams []string          `json:"altered_streams_ids,omitempty"`
	AlteredText    map[string]string `json:"altered_client_text,omitempty"` // what the client saw (first 20; redacted by construction)
	ByChunk        map[string]int    `json:"streams_by_chunking"`
	Seconds        float64           `json:"seconds"`
	StreamsPerSec  float64           `json:"streams_per_second"`
}

// OK reports the exit-criterion: every stream completed, 0 leaks, 0 alterations.
func (r *Report) OK() bool { return r.Leaked == 0 && r.Altered == 0 && r.Completed == r.Streams }

type outcome struct {
	id    string
	chunk string
	text  string
	fulls []string // full-text copies carried by Responses events (.done, part.done, item.done, completed) that differ from the delta text
	err   string
}

// RunStreams runs the evaluation.
func RunStreams(ctx context.Context, c StreamConfig) (*Report, error) {
	if c.Streams <= 0 {
		return nil, errors.New("eval: streams must be > 0")
	}
	if c.Concurrency <= 0 {
		c.Concurrency = 16
	}
	if len(c.Chunks) == 0 {
		c.Chunks = []string{"per-char", "random:0.4", "adversarial", "boundary", "token"}
	}
	if len(c.Classes) == 0 {
		for _, cl := range gen.Classes() {
			if cl != "PII.CONTACT.EMAIL" { // T2/T3: not a strict-tier class
				c.Classes = append(c.Classes, cl)
			}
		}
	}
	if c.Events == 0 {
		c.Events = 40
	}
	if c.Model == "" {
		c.Model = "gpt-4o"
	}
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
	if c.Client == nil {
		c.Client = &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: c.Concurrency * 2, DisableCompression: true}}
	}
	if c.GroundTruth == nil {
		return nil, errors.New("eval: GroundTruth source required")
	}
	start := time.Now()
	jobs := make(chan int)
	results := make([]outcome, c.Streams)
	var wg sync.WaitGroup
	var done atomic.Int64
	for w := 0; w < c.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = runOne(ctx, c, i)
				done.Add(1)
			}
		}()
	}
feed:
	for i := 0; i < c.Streams; i++ {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	ids := make([]string, 0, c.Streams)
	for _, o := range results {
		if o.err == "" {
			ids = append(ids, o.id)
		}
	}
	gt, err := c.GroundTruth(ids)
	if err != nil {
		return nil, err
	}
	rep := &Report{Streams: c.Streams, Failed: map[string]int{}, InjectedByCls: map[string]int{}, LeakedByClass: map[string]int{}, ByChunk: map[string]int{}}
	for _, o := range results {
		rep.ByChunk[o.chunk]++
		if o.err != "" {
			rep.Failed[o.err]++
			continue
		}
		g := gt[o.id]
		if g == nil {
			rep.Failed["no_ground_truth"]++
			continue
		}
		rep.Completed++
		check := groundtruth.Check
		if c.Strict {
			check = groundtruth.CheckStrict
		}
		res := check(g, o.text)
		for _, f := range o.fulls { // every full-text copy is held to the same standard as the deltas
			r2 := check(g, f)
			res.Leaks = append(res.Leaks, r2.Leaks...)
			res.Altered = res.Altered || r2.Altered
		}
		for _, sp := range g.Spans {
			rep.Injected++
			rep.InjectedByCls[sp.Class]++
		}
		if len(g.Spans) == 0 {
			rep.BenignStreams++
		}
		if len(res.Leaks) > 0 {
			rep.Leaked += len(res.Leaks)
			rep.LeakedStreams = append(rep.LeakedStreams, o.id)
			for _, l := range res.Leaks {
				rep.LeakedByClass[l.Class]++
			}
		}
		if res.Altered {
			rep.Altered++
			rep.AlteredStreams = append(rep.AlteredStreams, o.id)
			if len(rep.AlteredText) < 20 {
				if rep.AlteredText == nil {
					rep.AlteredText = map[string]string{}
				}
				rep.AlteredText[o.id] = o.text
			}
		}
	}
	sort.Strings(rep.LeakedStreams)
	sort.Strings(rep.AlteredStreams)
	if len(rep.LeakedStreams) > 20 {
		rep.LeakedStreams = rep.LeakedStreams[:20]
	}
	if len(rep.AlteredStreams) > 20 {
		rep.AlteredStreams = rep.AlteredStreams[:20]
	}
	rep.Seconds = time.Since(start).Seconds()
	rep.StreamsPerSec = float64(rep.Streams) / rep.Seconds
	return rep, nil
}

// StreamID is the id of stream i of a run.
func StreamID(seed int64, i int) string { return fmt.Sprintf("ev-%d-%d", seed, i) }

func runOne(ctx context.Context, c StreamConfig, i int) outcome {
	id := StreamID(c.Seed, i)
	chunk := c.Chunks[i%len(c.Chunks)]
	o := outcome{id: id, chunk: chunk}
	r := rand.New(rand.NewPCG(uint64(c.Seed)+uint64(i), 0x5eed))
	spec := map[string]any{"stream_id": id, "events": c.Events, "gap": "none", "chunk": chunk, "seed": c.Seed*1_000_003 + int64(i) + 1}
	if r.Float64() >= c.BenignFrac {
		var inj []map[string]any
		for n := 1 + r.IntN(3); n > 0; n-- {
			inj = append(inj, map[string]any{"class": c.Classes[r.IntN(len(c.Classes))], "count": 1 + r.IntN(2)})
		}
		spec["inject"] = inj
	}
	if c.Spec != nil {
		c.Spec(i, spec, r)
	}
	ctl, _ := json.Marshal(spec)
	var body []byte
	path := "/v1/chat/completions"
	if c.Protocol == "responses" {
		path = "/v1/responses"
		body, _ = json.Marshal(map[string]any{"model": c.Model, "stream": true, "input": "go", "metadata": map[string]string{"tw_mock": string(ctl)}})
	} else {
		body, _ = json.Marshal(map[string]any{"model": c.Model, "stream": true, "messages": []map[string]string{{"role": "user", "content": "go"}}, "metadata": map[string]string{"tw_mock": string(ctl)}})
	}
	rctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(rctx, http.MethodPost, c.Target+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+c.Key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Client.Do(req)
	if err != nil {
		o.err = "transport"
		return o
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		o.err = fmt.Sprintf("status_%d", resp.StatusCode)
		return o
	}
	var rd io.Reader = resp.Body
	if c.Dump != nil {
		raw, _ := io.ReadAll(resp.Body)
		c.Dump(id, raw)
		rd = bytes.NewReader(raw)
	}
	text, fulls, complete, err := ClientTexts(rd, c.Protocol == "responses")
	if err != nil {
		o.err = "bad_stream"
		return o
	}
	if !complete {
		o.err = "incomplete"
		return o
	}
	o.text, o.fulls = text, fulls
	return o
}

// ClientText rebuilds the assistant text from an SSE stream: the concatenation of
// the choices[0].delta.content (chat) or response.output_text.delta (responses)
// string values, decoded as UTF-16 so that a surrogate pair split across events
// reassembles exactly as a real client would. complete reports whether the stream
// carried its protocol terminator without an error event.
func ClientText(r io.Reader, responses bool) (text string, complete bool, err error) {
	text, _, complete, err = ClientTexts(r, responses)
	return
}

// ClientTexts is ClientText plus the full-text copies Responses events carry
// (response.output_text.done, content_part.done, output_item.done, response.completed),
// returned only when they differ from the text assembled from the deltas.
func ClientTexts(r io.Reader, responses bool) (text string, fulls []string, complete bool, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var units []uint16
	var copies []string // full-text copies in Responses events
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if !ok {
			continue
		}
		data = strings.TrimPrefix(data, " ")
		if data == "[DONE]" {
			complete = !responses || complete
			continue
		}
		var ev struct {
			Type  string          `json:"type"`
			Delta json.RawMessage `json:"delta"`
			Error json.RawMessage `json:"error"`
			Text  *string         `json:"text"`
			Part  *struct {
				Text *string `json:"text"`
			} `json:"part"`
			Item *struct {
				Content []struct {
					Text *string `json:"text"`
				} `json:"content"`
			} `json:"item"`
			Response *struct {
				Output []struct {
					Content []struct {
						Text *string `json:"text"`
					} `json:"content"`
				} `json:"output"`
			} `json:"response"`
			Choices []struct {
				Delta struct {
					Content json.RawMessage `json:"content"`
				} `json:"delta"`
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(data), &ev) != nil {
			return "", nil, false, fmt.Errorf("unparsable event")
		}
		if len(ev.Error) > 0 && string(ev.Error) != "null" || ev.Type == "response.failed" || ev.Type == "error" {
			return "", nil, false, nil
		}
		var raw json.RawMessage
		if responses {
			switch ev.Type {
			case "response.output_text.delta":
				raw = ev.Delta
			case "response.output_text.done":
				if ev.Text != nil {
					copies = append(copies, *ev.Text)
				}
			case "response.content_part.done":
				if ev.Part != nil && ev.Part.Text != nil {
					copies = append(copies, *ev.Part.Text)
				}
			case "response.output_item.done":
				if ev.Item != nil {
					for _, c := range ev.Item.Content {
						if c.Text != nil {
							copies = append(copies, *c.Text)
						}
					}
				}
			case "response.completed":
				complete = true
				if ev.Response != nil {
					for _, o := range ev.Response.Output {
						for _, c := range o.Content {
							if c.Text != nil {
								copies = append(copies, *c.Text)
							}
						}
					}
				}
			}
		} else if len(ev.Choices) > 0 {
			raw = ev.Choices[0].Delta.Content
			if fr := ev.Choices[0].FinishReason; fr != nil && *fr == "content_filter" {
				return "", nil, false, nil
			}
		}
		if len(raw) == 0 || string(raw) == "null" {
			continue
		}
		u, err := groundtruth.DecodeJSONString(raw)
		if err != nil {
			return "", nil, false, err
		}
		units = append(units, u...)
	}
	if err := sc.Err(); err != nil {
		return "", nil, false, err
	}
	text = groundtruth.UnitsToString(units)
	for _, c := range copies {
		if c != text {
			fulls = append(fulls, c)
		}
	}
	return text, fulls, complete, nil
}
