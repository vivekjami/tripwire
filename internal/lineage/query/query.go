// Package query is the investigation side of lineage (WP4.5): bounded-depth graph questions over the tag,
// flow and finding tables, asked through ClickHouse's HTTP interface with server-side parameters (no value
// is ever pasted into SQL). Nothing here sees a raw sensitive value: tables hold fingerprints, classes and
// names, which is also all an answer can contain.
//
// The queries are written against deploy/ch/migrations. They have been checked for structure (balanced,
// every parameter declared and supplied) and exercised against a stand-in server; they have NOT been run
// against a real ClickHouse in this repository's test environment (none is available there): that is
// part of the Phase 4 rig check.
package query

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Client talks to ClickHouse over HTTP.
type Client struct {
	URL      string // http://host:8123
	User     string
	Password string
	HC       *http.Client
}

// Row is one result row.
type Row map[string]any

// Do runs a parameterised query and returns its rows (FORMAT JSONEachRow).
func (c *Client) Do(ctx context.Context, sql string, params map[string]string) ([]Row, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("default_format", "JSONEachRow")
	q.Set("output_format_json_quote_64bit_integers", "0")
	for k, v := range params {
		q.Set("param_"+k, v)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(sql))
	if err != nil {
		return nil, err
	}
	if c.User != "" {
		req.SetBasicAuth(c.User, c.Password)
	}
	hc := c.HC
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("clickhouse: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var rows []Row
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		if line == "" {
			continue
		}
		var r Row
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, fmt.Errorf("clickhouse: bad row %q: %w", line, err)
		}
		rows = append(rows, r)
	}
	return rows, nil
}

// Common parameters of every question.
type Scope struct {
	Tenant string
	Since  time.Time // inclusive; zero means 24 hours ago
	Limit  int       // rows (default 1000)
}

func (s Scope) params() map[string]string {
	since := s.Since
	if since.IsZero() {
		since = time.Now().Add(-24 * time.Hour)
	}
	lim := s.Limit
	if lim <= 0 {
		lim = 1000
	}
	return map[string]string{"tenant": s.Tenant, "since": since.UTC().Format("2006-01-02 15:04:05.000"), "limit": fmt.Sprint(lim)}
}

// Queries are the named, parameterised statements. {name:Type} is a ClickHouse query parameter.
var Queries = map[string]string{
	// edges leaving a set of source tools: which tools received values that came from them
	"forward_edges": `
SELECT t.source_tool AS from_tool, f.sink_name AS to_tool, f.sink_tier AS tier, f.sink_kind AS sink_kind, f.edge_kind AS edge_kind,
       f.action AS action, f.data_class AS data_class, count() AS flows, uniqExact(f.session_id) AS sessions, min(f.ts) AS first_ts, max(f.ts) AS last_ts
FROM tw.flow_events AS f
INNER JOIN tw.tag_events AS t ON f.tenant_id = t.tenant_id AND f.session_id = t.session_id AND f.tag_id = t.tag_id
WHERE f.tenant_id = {tenant:String} AND f.ts >= {since:DateTime64(3)} AND t.ts >= {since:DateTime64(3)} AND t.source_tool IN {tools:Array(String)}
GROUP BY from_tool, to_tool, tier, sink_kind, edge_kind, action, data_class
ORDER BY flows DESC
LIMIT {limit:UInt32}`,
	// edges arriving at a set of sink tools: where the values they received came from
	"backward_edges": `
SELECT t.source_tool AS from_tool, f.sink_name AS to_tool, f.sink_tier AS tier, f.sink_kind AS sink_kind, f.edge_kind AS edge_kind,
       f.action AS action, f.data_class AS data_class, count() AS flows, uniqExact(f.session_id) AS sessions, min(f.ts) AS first_ts, max(f.ts) AS last_ts
FROM tw.flow_events AS f
INNER JOIN tw.tag_events AS t ON f.tenant_id = t.tenant_id AND f.session_id = t.session_id AND f.tag_id = t.tag_id
WHERE f.tenant_id = {tenant:String} AND f.ts >= {since:DateTime64(3)} AND t.ts >= {since:DateTime64(3)} AND f.sink_name IN {tools:Array(String)}
GROUP BY from_tool, to_tool, tier, sink_kind, edge_kind, action, data_class
ORDER BY flows DESC
LIMIT {limit:UInt32}`,
	// everything that happened in one session, in order
	"session": `
SELECT * FROM (
  SELECT ts, event_id, 'tag' AS what, data_class AS detail, source_tool AS a, source_server AS b, toString(tag_id) AS tag, '' AS action FROM tw.tag_events
    WHERE tenant_id = {tenant:String} AND session_id = {session:UInt128} AND ts >= {since:DateTime64(3)}
  UNION ALL
  SELECT ts, event_id, 'flow', data_class, sink_name, sink_tier, toString(tag_id), toString(action) FROM tw.flow_events
    WHERE tenant_id = {tenant:String} AND session_id = {session:UInt128} AND ts >= {since:DateTime64(3)}
  UNION ALL
  SELECT ts, event_id, 'finding', finding_class, source_tool, source_server, '', toString(score) FROM tw.finding_events
    WHERE tenant_id = {tenant:String} AND session_id = {session:UInt128} AND ts >= {since:DateTime64(3)}
) ORDER BY ts, event_id LIMIT {limit:UInt32}`,
	// what left toward external or third-party destinations without being blocked
	"exfil": `
SELECT f.sink_name AS destination, f.sink_tier AS tier, f.data_class AS data_class, t.source_tool AS from_tool, f.action AS action, f.edge_kind AS edge_kind,
       count() AS flows, uniqExact(f.session_id) AS sessions, max(f.ts) AS last_ts
FROM tw.flow_events AS f
LEFT JOIN tw.tag_events AS t ON f.tenant_id = t.tenant_id AND f.session_id = t.session_id AND f.tag_id = t.tag_id
WHERE f.tenant_id = {tenant:String} AND f.ts >= {since:DateTime64(3)} AND f.sink_tier IN ('external', 'third_party') AND f.action != 'block'
GROUP BY destination, tier, data_class, from_tool, action, edge_kind
ORDER BY flows DESC
LIMIT {limit:UInt32}`,
	// which tool introduced an injection, and what left afterwards in the same session
	"injection": `
SELECT n.source_server AS server, n.source_tool AS introduced_by, n.finding_class AS finding, n.score AS score, n.ts AS found_at,
       f.sink_name AS then_sent_to, f.sink_tier AS tier, f.data_class AS data_class, f.action AS action, f.ts AS sent_at
FROM tw.finding_events AS n
LEFT JOIN tw.flow_events AS f ON n.tenant_id = f.tenant_id AND n.session_id = f.session_id AND f.ts >= n.ts AND f.sink_tier IN ('external', 'third_party')
WHERE n.tenant_id = {tenant:String} AND n.ts >= {since:DateTime64(3)} AND n.finding_class LIKE 'injection%'
ORDER BY n.ts, f.ts
LIMIT {limit:UInt32}`,
	// every use of one tag (by its hex id), in time order
	"tag": `
SELECT ts, session_id, sink_name, sink_tier, direction, action, edge_kind, rule_id FROM tw.flow_events
WHERE tenant_id = {tenant:String} AND tag_id = {tag:UInt128} AND ts >= {since:DateTime64(3)}
ORDER BY ts LIMIT {limit:UInt32}`,
}

// Check verifies the structure of every saved query: parentheses balance, and every {name:Type} parameter is
// one the caller of that query supplies. It is the check that can run without a server.
func Check() error {
	supplied := map[string][]string{
		"forward_edges": {"tenant", "since", "limit", "tools"}, "backward_edges": {"tenant", "since", "limit", "tools"},
		"session": {"tenant", "since", "limit", "session"}, "exfil": {"tenant", "since", "limit"},
		"injection": {"tenant", "since", "limit"}, "tag": {"tenant", "since", "limit", "tag"},
	}
	for name, sql := range Queries {
		depth := 0
		for _, c := range sql {
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth < 0 {
				return fmt.Errorf("%s: unbalanced parentheses", name)
			}
		}
		if depth != 0 {
			return fmt.Errorf("%s: unbalanced parentheses", name)
		}
		ok := map[string]bool{}
		for _, p := range supplied[name] {
			ok[p] = true
		}
		for rest := sql; ; {
			i := strings.Index(rest, "{")
			if i < 0 {
				break
			}
			j := strings.Index(rest[i:], "}")
			if j < 0 {
				return fmt.Errorf("%s: unterminated parameter", name)
			}
			p := rest[i+1 : i+j]
			if k := strings.Index(p, ":"); k > 0 {
				if !ok[p[:k]] {
					return fmt.Errorf("%s: parameter %q is not supplied", name, p[:k])
				}
			}
			rest = rest[i+j+1:]
		}
	}
	return nil
}

// Edge is one hop of the traversal.
type Edge struct {
	From, To  string
	Tier      string
	Kind      string // exact | unknown_source
	Action    string
	Class     string
	Flows     int
	Sessions  int
	Depth     int
	FirstSeen string
	LastSeen  string
}

// Walk follows edges from a set of tools, forward (where did their data go) or backward (where did the data
// they received come from), for at most maxDepth hops. Each tool is expanded once.
func (c *Client) Walk(ctx context.Context, sc Scope, start []string, forward bool, maxDepth int) ([]Edge, error) {
	if maxDepth < 1 {
		maxDepth = 1
	}
	if maxDepth > 8 {
		return nil, errors.New("query: depth is limited to 8")
	}
	seen := map[string]bool{}
	frontier := append([]string(nil), start...)
	var out []Edge
	sql := Queries["forward_edges"]
	if !forward {
		sql = Queries["backward_edges"]
	}
	for depth := 1; depth <= maxDepth && len(frontier) > 0; depth++ {
		for _, t := range frontier {
			seen[t] = true
		}
		p := sc.params()
		b, _ := json.Marshal(frontier)
		p["tools"] = string(b)
		rows, err := c.Do(ctx, sql, p)
		if err != nil {
			return out, err
		}
		var next []string
		for _, r := range rows {
			e := Edge{From: str(r["from_tool"]), To: str(r["to_tool"]), Tier: str(r["tier"]), Kind: str(r["edge_kind"]), Action: str(r["action"]),
				Class: str(r["data_class"]), Flows: int(num(r["flows"])), Sessions: int(num(r["sessions"])), Depth: depth, FirstSeen: str(r["first_ts"]), LastSeen: str(r["last_ts"])}
			out = append(out, e)
			n := e.To
			if !forward {
				n = e.From
			}
			if n != "" && !seen[n] {
				seen[n] = true
				next = append(next, n)
			}
		}
		sort.Strings(next)
		frontier = next
	}
	return out, nil
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func num(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case string:
		var f float64
		fmt.Sscan(t, &f)
		return f
	}
	return 0
}

// Explain describes an edge kind in words, so an answer never presents inference as observation.
func Explain(kind string) string {
	switch kind {
	case "exact":
		return "exact: the same fingerprint was seen entering this session, then leaving"
	case "unknown_source":
		return "unknown source: the value left, but this session never saw it enter (state was lost, or it came from outside)"
	case "shingle":
		return "context-implied: a fragment of a record matched (approximate)"
	}
	return kind
}
