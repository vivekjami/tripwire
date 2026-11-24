package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"

	"github.com/vivekjami/tripwire/internal/gen"
	"github.com/vivekjami/tripwire/internal/groundtruth"
)

// MCPConfig configures an MCP result evaluation: tools/call requests through the gateway whose
// results (JSON or SSE) carry injected values.
type MCPConfig struct {
	Target, Key, Server, Tool string
	Revision                  string // 2026-07-28 (default) | 2025-11-25 (a session is initialised first)
	Calls, Concurrency        int
	SSEFrac, BenignFrac       float64
	Seed                      int64
	GroundTruth               func(ids []string) (map[string]*groundtruth.Stream, error)
	Client                    *http.Client
}

// RunMCP drives the calls and reports leaks and structural alteration of the result text.
func RunMCP(ctx context.Context, c MCPConfig) (*Report, error) {
	if c.Concurrency <= 0 {
		c.Concurrency = 16
	}
	if c.Server == "" {
		c.Server = "crm"
	}
	if c.Tool == "" {
		c.Tool = "get_customer"
	}
	if c.Revision == "" {
		c.Revision = "2026-07-28"
	}
	if c.Client == nil {
		c.Client = &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: c.Concurrency * 2}}
	}
	classes := []string{}
	for _, cl := range gen.Classes() {
		if cl != "PII.CONTACT.EMAIL" {
			classes = append(classes, cl)
		}
	}
	url := c.Target + "/mcp/" + c.Server
	post := func(body []byte, hdr map[string]string) (*http.Response, error) {
		req, _ := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+c.Key)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		return c.Client.Do(req)
	}
	sid := ""
	if c.Revision == "2025-11-25" {
		resp, err := post([]byte(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"tweval","version":"0"}}}`), map[string]string{"MCP-Protocol-Version": c.Revision})
		if err != nil {
			return nil, err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if sid = resp.Header.Get("Mcp-Session-Id"); sid == "" {
			return nil, fmt.Errorf("eval: initialize returned no session")
		}
	}
	type res struct {
		id   string
		text string
		err  string
	}
	out := make([]res, c.Calls)
	var wg sync.WaitGroup
	jobs := make(chan int)
	for w := 0; w < c.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				id := fmt.Sprintf("mcp-%d-%d", c.Seed, i)
				r := rand.New(rand.NewPCG(uint64(c.Seed)+uint64(i), 0xabc))
				spec := map[string]any{"stream_id": id, "events": 30, "seed": c.Seed*1_000_003 + int64(i) + 1}
				if r.Float64() >= c.BenignFrac {
					spec["inject"] = []map[string]any{{"class": classes[r.IntN(len(classes))], "count": 1 + r.IntN(2)}}
				}
				if r.Float64() < c.SSEFrac {
					spec["sse"] = true
				}
				ctl, _ := json.Marshal(spec)
				params := map[string]any{"name": c.Tool, "arguments": map[string]string{"tw_mock": string(ctl)}}
				hdr := map[string]string{"MCP-Protocol-Version": c.Revision}
				if c.Revision == "2026-07-28" {
					params["_meta"] = map[string]string{"io.modelcontextprotocol/protocolVersion": c.Revision}
					hdr["Mcp-Method"], hdr["Mcp-Name"] = "tools/call", c.Tool
				} else {
					hdr["Mcp-Session-Id"] = sid
				}
				body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": i + 1, "method": "tools/call", "params": params})
				resp, err := post(body, hdr)
				if err != nil {
					out[i] = res{id: id, err: "transport"}
					continue
				}
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 {
					out[i] = res{id: id, err: fmt.Sprintf("status_%d", resp.StatusCode)}
					continue
				}
				// the result message: the whole body (JSON) or the last data line carrying a result (SSE)
				msg := raw
				if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
					for _, ln := range strings.Split(string(raw), "\n") {
						if d, ok := strings.CutPrefix(ln, "data:"); ok && strings.Contains(d, `"result"`) {
							msg = []byte(strings.TrimSpace(d))
						}
					}
				}
				var env struct {
					Result struct {
						Content []struct {
							Text string `json:"text"`
						} `json:"content"`
					} `json:"result"`
				}
				if json.Unmarshal(msg, &env) != nil || len(env.Result.Content) == 0 {
					out[i] = res{id: id, err: "bad_result"}
					continue
				}
				out[i] = res{id: id, text: env.Result.Content[0].Text}
			}
		}()
	}
	for i := 0; i < c.Calls; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	ids := make([]string, 0, c.Calls)
	for _, o := range out {
		if o.err == "" {
			ids = append(ids, o.id)
		}
	}
	gt, err := c.GroundTruth(ids)
	if err != nil {
		return nil, err
	}
	rep := &Report{Streams: c.Calls, Failed: map[string]int{}, InjectedByCls: map[string]int{}, LeakedByClass: map[string]int{}, ByChunk: map[string]int{"mcp-" + c.Revision: c.Calls}}
	for _, o := range out {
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
		if len(g.Spans) == 0 {
			rep.BenignStreams++
		}
		r := groundtruth.CheckStrict(g, o.text)
		for _, sp := range g.Spans {
			rep.Injected++
			rep.InjectedByCls[sp.Class]++
		}
		if len(r.Leaks) > 0 {
			rep.Leaked += len(r.Leaks)
			rep.LeakedStreams = append(rep.LeakedStreams, o.id)
		}
		if r.Altered {
			rep.Altered++
			rep.AlteredStreams = append(rep.AlteredStreams, o.id)
		}
	}
	return rep, nil
}
