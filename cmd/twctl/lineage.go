package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/vivekjami/tripwire/internal/lineage"
	"github.com/vivekjami/tripwire/internal/lineage/query"
)

// runLineage implements the investigation commands (WP4.5). Every answer says, per edge, whether it was
// observed (exact) or inferred (unknown source), and -explain spells that out.
func runLineage(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("twctl lineage", flag.ContinueOnError)
	fs.SetOutput(errw)
	var (
		chURL   = fs.String("ch", envOr("TW_CH_URL", "http://127.0.0.1:8123"), "ClickHouse HTTP endpoint")
		chUser  = fs.String("ch-user", envOr("TW_CH_USER", "default"), "ClickHouse user")
		chPass  = fs.String("ch-password-file", "", "file holding the ClickHouse password")
		tenant  = fs.String("tenant", "", "tenant (required)")
		since   = fs.Duration("since", 24*time.Hour, "look back this far")
		limit   = fs.Int("limit", 1000, "rows")
		tool    = fs.String("tool", "", "tool name (forward, backward)")
		depth   = fs.Int("depth", 2, "hops to follow (1-8)")
		sess    = fs.String("session", "", "session id as the client sent it (session)")
		tagHex  = fs.String("tag", "", "tag id, 32 hex characters (tag)")
		asJSON  = fs.Bool("json", false, "JSON output")
		explain = fs.Bool("explain", false, "say what each edge kind means")
		epoch   = fs.Int("epoch", 0, "key epoch to retire (forget)")
		keyring = fs.String("keyring", "", "keyring file (forget)")
		master  = fs.String("master-key-file", "", "master key file (forget)")
	)
	if len(args) == 0 {
		fmt.Fprintln(errw, "usage: twctl lineage forward|backward|session|exfil|injection|tag|forget [flags]")
		return 2
	}
	sub := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *tenant == "" {
		fmt.Fprintln(errw, "twctl lineage: -tenant is required")
		return 2
	}
	if sub == "forget" {
		return forget(*tenant, uint16(*epoch), *keyring, *master, out, errw)
	}
	c := &query.Client{URL: *chURL, User: *chUser}
	if *chPass != "" {
		b, err := os.ReadFile(*chPass) //nolint:gosec // operator-supplied path
		if err != nil {
			fmt.Fprintln(errw, "twctl lineage:", err)
			return 1
		}
		c.Password = strings.TrimSpace(string(b))
	}
	sc := query.Scope{Tenant: *tenant, Since: time.Now().Add(-*since), Limit: *limit}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	switch sub {
	case "forward", "backward":
		if *tool == "" {
			fmt.Fprintln(errw, "twctl lineage:", sub, "needs -tool")
			return 2
		}
		edges, err := c.Walk(ctx, sc, []string{*tool}, sub == "forward", *depth)
		if err != nil {
			fmt.Fprintln(errw, "twctl lineage:", err)
			return 1
		}
		if *asJSON {
			return emit(out, edges)
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "DEPTH\tFROM\tTO\tTIER\tCLASS\tACTION\tEDGE\tFLOWS\tSESSIONS\tLAST")
		for _, e := range edges {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n", e.Depth, e.From, e.To, e.Tier, e.Class, e.Action, e.Kind, e.Flows, e.Sessions, e.LastSeen)
		}
		tw.Flush()
		if *explain {
			kinds := map[string]bool{}
			for _, e := range edges {
				kinds[e.Kind] = true
			}
			for k := range kinds {
				fmt.Fprintln(out, "  *", query.Explain(k))
			}
		}
		return 0
	case "session":
		if *sess == "" {
			fmt.Fprintln(errw, "twctl lineage: session needs -session")
			return 2
		}
		return rows(ctx, c, out, errw, "session", sc, map[string]string{"session": u128(lineage.SessionID16(*sess))}, *asJSON)
	case "tag":
		b, err := hex.DecodeString(*tagHex)
		if err != nil || len(b) != 16 {
			fmt.Fprintln(errw, "twctl lineage: -tag must be 32 hex characters")
			return 2
		}
		var t [16]byte
		copy(t[:], b)
		return rows(ctx, c, out, errw, "tag", sc, map[string]string{"tag": u128(t)}, *asJSON)
	case "exfil", "injection":
		return rows(ctx, c, out, errw, sub, sc, nil, *asJSON)
	}
	fmt.Fprintln(errw, "twctl lineage: unknown command", sub)
	return 2
}

func u128(b [16]byte) string { return new(big.Int).SetBytes(b[:]).String() }

func rows(ctx context.Context, c *query.Client, out, errw io.Writer, name string, sc query.Scope, extra map[string]string, asJSON bool) int {
	p := map[string]string{"tenant": sc.Tenant, "since": sc.Since.UTC().Format("2006-01-02 15:04:05.000"), "limit": fmt.Sprint(max(sc.Limit, 1))}
	for k, v := range extra {
		p[k] = v
	}
	rs, err := c.Do(ctx, query.Queries[name], p)
	if err != nil {
		fmt.Fprintln(errw, "twctl lineage:", err)
		return 1
	}
	if asJSON {
		return emit(out, rs)
	}
	if len(rs) == 0 {
		fmt.Fprintln(out, "no rows")
		return 0
	}
	var cols []string
	for k := range rs[0] {
		cols = append(cols, k)
	}
	sortStrings(cols)
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, strings.ToUpper(strings.Join(cols, "\t")))
	for _, r := range rs {
		vals := make([]string, len(cols))
		for i, k := range cols {
			vals[i] = fmt.Sprint(r[k])
		}
		fmt.Fprintln(tw, strings.Join(vals, "\t"))
	}
	tw.Flush()
	return 0
}

func emit(out io.Writer, v any) int {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Fprintln(out, string(b))
	return 0
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// forget retires a key epoch: every tag fingerprinted under it becomes unlinkable and unverifiable. The
// rows stay in the store and mean nothing.
func forget(tenant string, epoch uint16, keyringPath, masterPath string, out, errw io.Writer) int {
	if epoch == 0 || keyringPath == "" || masterPath == "" {
		fmt.Fprintln(errw, "twctl lineage forget: -epoch, -keyring and -master-key-file are required")
		return 2
	}
	master, err := os.ReadFile(masterPath) //nolint:gosec // operator-supplied path
	if err != nil {
		fmt.Fprintln(errw, "twctl lineage forget:", err)
		return 1
	}
	if t := strings.TrimSpace(string(master)); len(t) >= 64 {
		if raw, err := hex.DecodeString(t); err == nil {
			master = raw
		}
	}
	kr, err := lineage.OpenKeyring(master, keyringPath)
	if err != nil {
		fmt.Fprintln(errw, "twctl lineage forget:", err)
		return 1
	}
	if err := kr.Retire(tenant, epoch); err != nil {
		fmt.Fprintln(errw, "twctl lineage forget:", err)
		return 1
	}
	fmt.Fprintf(out, "retired key epoch %d of tenant %q: its fingerprints can no longer be derived or matched\n", epoch, tenant)
	return 0
}
