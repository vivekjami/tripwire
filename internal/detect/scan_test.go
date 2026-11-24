package detect

import (
	"fmt"
	"strings"
	"testing"
)

func detectStrings(t *testing.T, s string) []string {
	t.Helper()
	var d Detector
	var out []string
	for _, x := range d.Detect([]byte(s)) {
		out = append(out, fmt.Sprintf("%s:%q@%d-%d/%d", x.Class, s[x.Start:x.End], x.Start, x.End, x.Conf))
	}
	return out
}

func TestScanBasics(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []string
	}{
		{"hello world", nil},
		{"order 12345 shipped", nil},
		{"card 4111111111111111 ok", []string{`PCI.PAN:"4111111111111111"@5-21/98`}},
		{"4111 1111 1111 1111", []string{`PCI.PAN:"4111 1111 1111 1111"@0-19/90`}},
		{"4111-1111-1111-1111.", []string{`PCI.PAN:"4111-1111-1111-1111"@0-19/90`}},
		{"pay 378282246310005 now", []string{`PCI.PAN:"378282246310005"@4-19/90`}},
		{"4111111111111112", nil}, // Luhn fails
		{"12345 4111 1111 1111 1111", []string{`PCI.PAN:"4111 1111 1111 1111"@6-25/90`}},
		{"key AKIAIOSFODNN7EXAMPLE end", []string{`SECRET.AWS_ACCESS_KEY:"AKIAIOSFODNN7EXAMPLE"@4-24/95`}},
		{"token ghp_abcdefghijklmnopqrstuvwxyz0123456789 x", []string{`SECRET.GITHUB_TOKEN:"ghp_abcdefghijklmnopqrstuvwxyz0123456789"@6-46/95`}},
		{"iban GB82 WEST 1234 5698 7654 32 thanks", []string{`FIN.IBAN:"GB82 WEST 1234 5698 7654 32"@5-32/95`}},
		{"iban GB82WEST12345698765433", nil}, // bad checksum
		{"ssn 123-45-6789 on file", []string{`GOV.US_SSN:"123-45-6789"@4-15/97`}},
		{"routing number 021000021 ok", []string{`FIN.US_ROUTING:"021000021"@15-24/95`}},
		{"cvv 123", []string{`PCI.CVV:"123"@4-7/95`}},
		{"the number 123 is small", nil},
		{"exp 12/26", []string{`PCI.EXPIRY:"12/26"@4-9/90`}},
		{"price 12/26", nil},
	} {
		got := detectStrings(t, c.in)
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%q\n got %v\nwant %v", c.in, got, c.want)
		}
	}
}

func TestPrivateKeyBlock(t *testing.T) {
	body := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabcdef\n-----END RSA PRIVATE KEY-----"
	got := detectStrings(t, "before "+body+" after")
	if len(got) != 1 || !strings.HasPrefix(got[0], "SECRET.PRIVATE_KEY:") || !strings.Contains(got[0], "@7-") {
		t.Fatalf("%v", got)
	}
	if got := detectStrings(t, "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"); len(got) != 0 {
		t.Fatalf("a certificate is not a secret: %v", got)
	}
	if got := detectStrings(t, "-----BEGIN PUBLIC KEY-----\nMIIB"); len(got) != 0 {
		t.Fatalf("a public key is not a secret: %v", got)
	}
	// unterminated: the block runs to the end of the text
	un := "x -----BEGIN PRIVATE KEY-----\nAAAA\nBBBB"
	if got := detectStrings(t, un); len(got) != 1 || !strings.HasSuffix(got[0], fmt.Sprintf("-%d/98", len(un))) {
		t.Fatalf("%v", got)
	}
}

func TestEvasionsAreNormalized(t *testing.T) {
	zw := "\u200b"
	for name, in := range map[string]string{
		"zero-width inside the number": "4111" + zw + "1111" + zw + "1111" + zw + "1111",
		"fullwidth digits":             "４１１１１１１１１１１１１１１１",
		"arabic-indic digits":          "٤١١١١١١١١١١١١١١١", // 4 then fifteen 1s in Arabic-Indic
		"nbsp separators":              "4111\u00a01111\u00a01111\u00a01111",
		"non-breaking hyphen":          "4111\u20111111\u20111111\u20111111",
		"slash separators":             "4111/1111/1111/1111",
		"homoglyph in AWS prefix":      "АKIAIOSFODNN7EXAMPLE", // Cyrillic А
	} {
		got := detectStrings(t, "x "+in+" y")
		if len(got) != 1 {
			t.Errorf("%s: %v", name, got)
		}
	}
	// 9 consecutive zero-width characters are a hard break
	nine := strings.Repeat(zw, 9)
	if got := detectStrings(t, "4111111111111"+nine+"111"); len(got) != 0 {
		t.Errorf("a long zero-width run must break the candidate: %v", got)
	}
	if got := detectStrings(t, "4111111111111"+strings.Repeat(zw, 8)+"111"); len(got) != 1 {
		t.Errorf("8 zero-width characters are transparent: %v", got)
	}
}

func TestJWT(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I1vfyKCS7yFdpg"
	got := detectStrings(t, "Authorization: Bearer "+jwt+".")
	if len(got) != 1 || !strings.HasPrefix(got[0], "SECRET.JWT:") || !strings.HasSuffix(got[0], "/92") {
		t.Fatalf("%v", got)
	}
	if got := detectStrings(t, "see eyJabcdefghijklmn.def.ghi for details"); len(got) != 1 || !strings.HasSuffix(got[0], "/45") {
		t.Fatalf("a shape-only JWT must be reported with low confidence: %v", got)
	}
	if got := detectStrings(t, "eyJhbGciOiJIUzI1NiJ9"); len(got) != 0 {
		t.Fatalf("one segment is not a JWT: %v", got)
	}
}

func TestOtherSecretFormats(t *testing.T) {
	for name, in := range map[string]string{
		"slack":       "xoxb-1234567890-abcdefghij",
		"stripe live": "sk_live_" + strings.Repeat("a1", 12),
		"google":      "AIza" + strings.Repeat("Ab1_-", 7),
		"anthropic":   "sk-ant-api03-" + strings.Repeat("Ab1_-", 12),
		"openai":      "sk-proj-" + strings.Repeat("Ab1", 10),
		"github pat":  "github_pat_" + strings.Repeat("A1_", 28),
	} {
		got := detectStrings(t, "key="+in+" end")
		if len(got) != 1 {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, in := range map[string]string{
		"words that start like prefixes": "task-force-alpha-bravo-charlie-delta-echo",
		"sk- without digits":             "sk-abcdefghijklmnopqrstuvwxyz",
		"AKIA too short":                 "AKIAABCDEF",
		"embedded in a word":             "zAKIAIOSFODNN7EXAMPLE",
	} {
		if got := detectStrings(t, in); len(got) != 0 {
			t.Errorf("%s: unexpected %v", name, got)
		}
	}
}
