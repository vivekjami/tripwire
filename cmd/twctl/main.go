// Command twctl is the operator's command line for a running Tripwire.
//
//	twctl approvals list
//	twctl approvals approve <id> [-why "reason"]
//	twctl approvals deny    <id> [-why "reason"]
//	twctl lineage forward|backward -tool NAME [-depth N]   where did a tool's data go / where did a tool's inputs come from
//	twctl lineage session -session ID                      one session's tags, flows and findings in order
//	twctl lineage exfil                                    what left toward external destinations, unblocked
//	twctl lineage injection                                which tool introduced an injection and what left afterwards
//	twctl lineage tag -tag HEX                             every use of one fingerprint
//	twctl lineage forget -tenant T -epoch N                cryptographic erasure: retire a fingerprint key epoch
//
// Approvals talk to the admin plane (default http://127.0.0.1:9090; -admin or $TW_ADMIN) with the approver's bearer
// token ($TW_APPROVER_TOKEN). Lineage queries arrive with the lineage store (Phase 4).
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("twctl", flag.ContinueOnError)
	fs.SetOutput(errw)
	admin := fs.String("admin", envOr("TW_ADMIN", "http://127.0.0.1:9090"), "admin plane base URL")
	token := fs.String("token", os.Getenv("TW_APPROVER_TOKEN"), "approver bearer token (default $TW_APPROVER_TOKEN)")
	why := fs.String("why", "", "justification recorded with the decision")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) >= 1 && rest[0] == "lineage" {
		return runLineage(rest[1:], out, errw)
	}
	if len(rest) < 2 || rest[0] != "approvals" {
		fmt.Fprintln(errw, "usage: twctl [-admin URL] [-token T] approvals list | approve <id> | deny <id>\n       twctl lineage forward|backward|session|exfil|injection|tag|forget ... (twctl lineage -h)")
		return 2
	}
	hc := &http.Client{Timeout: 10 * time.Second}
	call := func(method, path string, body []byte) (int, []byte, error) {
		req, err := http.NewRequest(method, strings.TrimRight(*admin, "/")+path, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+*token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, b, nil
	}
	switch rest[1] {
	case "list":
		code, b, err := call("GET", "/admin/approvals", nil)
		if err != nil || code != 200 {
			return fail(errw, code, b, err)
		}
		var raw struct {
			Pending []map[string]any `json:"pending"`
		}
		_ = json.Unmarshal(b, &raw)
		if len(raw.Pending) == 0 {
			fmt.Fprintln(out, "no pending requests")
			return 0
		}
		for _, p := range raw.Pending {
			fmt.Fprintf(out, "%v  agent=%v tool=%v class=%v rule=%v expires=%v\n", p["approval_id"], p["agent"], p["tool"], p["class"], p["rule"], p["expires"])
		}
		return 0
	case "approve", "deny":
		if len(rest) != 3 {
			fmt.Fprintln(errw, "usage: twctl approvals", rest[1], "<id>")
			return 2
		}
		body, _ := json.Marshal(map[string]string{"justification": *why})
		code, b, err := call("POST", "/admin/approvals/"+rest[2]+"/"+rest[1], body)
		if err != nil || code != 200 {
			return fail(errw, code, b, err)
		}
		fmt.Fprintf(out, "%s: %s\n", rest[1], strings.TrimSpace(string(b)))
		return 0
	}
	fmt.Fprintln(errw, "unknown command", rest[1])
	return 2
}

func fail(w io.Writer, code int, body []byte, err error) int {
	if err != nil {
		fmt.Fprintln(w, "twctl:", err)
	} else {
		fmt.Fprintf(w, "twctl: HTTP %d: %s\n", code, strings.TrimSpace(string(body)))
	}
	return 1
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
