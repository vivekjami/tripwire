package detect

import (
	"strings"
	"testing"
)

const testFormats = `
# vendor formats
SECRET.GENERIC  acme_live_   alnum   24 24   92
SECRET.GENERIC  hvs.         b64url  20 100
SECRET.GENERIC  glpat-       b64url  20 20
`

func fmtRun(t *testing.T, text string, cuts []int) string {
	fs, err := ParseFormats(strings.NewReader(testFormats))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := runStage(&FormatScan{Formats: fs}, []byte(text), cuts)
	return string(b)
}

func TestFormatsDetectVendorTokens(t *testing.T) {
	text := "keys: acme_live_aB3dE5gH7jK9mN1pQ3sT5vX7 and hvs.CAESIJlU9JMYEhOOq7a_Xs1Q-xyz and glpat-aBcDeFgHiJkLmNoPqRsT; but acme_live_short and xacme_live_aB3dE5gH7jK9mN1pQ3sT5vX7 stay"
	got := fmtRun(t, text, nil)
	for _, s := range []string{": [REDACTED", "keys: acme_live", "hvs.CAES", "glpat-aBcD"}[1:] {
		if strings.Contains(got, s) {
			t.Errorf("%q survived: %s", s, got)
		}
	}
	if !strings.Contains(got, "acme_live_short") || !strings.Contains(got, "xacme_live_aB3d") {
		t.Errorf("near-misses were redacted: %s", got)
	}
	want := got
	for c := 1; c < len(text); c++ {
		if g := fmtRun(t, text, []int{c}); g != want {
			t.Fatalf("cut %d:\n got %s\nwant %s", c, g, want)
		}
	}
}

func TestParseFormatsRejectsBadLines(t *testing.T) {
	for _, bad := range []string{"NOPE.CLASS ab alnum 1 2", "SECRET.GENERIC a alnum 1 2", "SECRET.GENERIC ab weird 1 2", "SECRET.GENERIC ab alnum 5 2", "SECRET.GENERIC ab alnum 1", "SECRET.GENERIC ab alnum 1 2 900"} {
		if _, err := ParseFormats(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
