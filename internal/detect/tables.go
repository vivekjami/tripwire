package detect

import (
	"sort"

	"github.com/vivekjami/tripwire/internal/validate"
)

type charset [256]bool

func mkset(parts ...string) (c charset) {
	for _, p := range parts {
		for i := 0; i < len(p); i++ {
			c[p[i]] = true
		}
	}
	return
}

const (
	lower = "abcdefghijklmnopqrstuvwxyz"
	upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digs  = "0123456789"
)

var (
	setAlnum    = mkset(lower, upper, digs)
	setUpperNum = mkset(upper, digs)
	setB64URL   = mkset(lower, upper, digs, "_-")
	setSlack    = mkset(lower, upper, digs, "-")
	setJWT      = mkset(lower, upper, digs, "_-.")
	setPATBody  = mkset(lower, upper, digs, "_")
)

// secretSpec describes a prefix-literal secret: literal, then a body of
// characters from set that is either exactly `fixed` long or runs to the first
// character outside the set (min..max).
type secretSpec struct {
	prefix   string
	class    Class
	set      *charset
	fixed    int
	min, max int
	conf     uint8
	needMix  bool // body must contain at least one letter and one digit
}

// secretSpecs are the formats of ARCHITECTURE §6.2. Formats are data: new
// vendors are added here (and to the eval generators) without touching the scanner.
var secretSpecs = func() []secretSpec {
	s := []secretSpec{
		{prefix: "AKIA", class: SecretAWSAccessKey, set: &setUpperNum, fixed: 16, conf: 95},
		{prefix: "ASIA", class: SecretAWSAccessKey, set: &setUpperNum, fixed: 16, conf: 95},
		{prefix: "ghp_", class: SecretGitHubToken, set: &setAlnum, fixed: 36, conf: 95},
		{prefix: "gho_", class: SecretGitHubToken, set: &setAlnum, fixed: 36, conf: 95},
		{prefix: "ghu_", class: SecretGitHubToken, set: &setAlnum, fixed: 36, conf: 95},
		{prefix: "ghs_", class: SecretGitHubToken, set: &setAlnum, fixed: 36, conf: 95},
		{prefix: "ghr_", class: SecretGitHubToken, set: &setAlnum, fixed: 36, conf: 95},
		{prefix: "github_pat_", class: SecretGitHubToken, set: &setPATBody, min: 22, max: 100, conf: 95},
		{prefix: "xoxb-", class: SecretSlack, set: &setSlack, min: 10, max: 100, conf: 95},
		{prefix: "xoxa-", class: SecretSlack, set: &setSlack, min: 10, max: 100, conf: 95},
		{prefix: "xoxp-", class: SecretSlack, set: &setSlack, min: 10, max: 100, conf: 95},
		{prefix: "xoxr-", class: SecretSlack, set: &setSlack, min: 10, max: 100, conf: 95},
		{prefix: "xoxs-", class: SecretSlack, set: &setSlack, min: 10, max: 100, conf: 95},
		{prefix: "xoxe-", class: SecretSlack, set: &setSlack, min: 10, max: 100, conf: 95},
		{prefix: "xapp-", class: SecretSlack, set: &setSlack, min: 10, max: 100, conf: 95},
		{prefix: "sk_live_", class: SecretStripe, set: &setAlnum, min: 16, max: 128, conf: 95},
		{prefix: "rk_live_", class: SecretStripe, set: &setAlnum, min: 16, max: 128, conf: 95},
		{prefix: "sk_test_", class: SecretStripe, set: &setAlnum, min: 16, max: 128, conf: 60},
		{prefix: "rk_test_", class: SecretStripe, set: &setAlnum, min: 16, max: 128, conf: 60},
		{prefix: "AIza", class: SecretGoogleAPI, set: &setB64URL, fixed: 35, conf: 95},
		{prefix: "sk-ant-", class: SecretAnthropic, set: &setB64URL, min: 40, max: 300, conf: 95, needMix: true},
		{prefix: "sk-", class: SecretOpenAI, set: &setB64URL, min: 20, max: 200, conf: 90, needMix: true},
	}
	sort.SliceStable(s, func(i, j int) bool { return len(s[i].prefix) > len(s[j].prefix) }) // longest literal first
	return s
}()

// secretByFirst indexes secretSpecs by first byte (longest literal first).
var secretByFirst = func() (m [256][]int) {
	for i, sp := range secretSpecs {
		m[sp.prefix[0]] = append(m[sp.prefix[0]], i)
	}
	return
}()

const (
	jwtPrefix  = "eyJ"
	jwtMaxLen  = 4096
	pemBegin   = "-----BEGIN "
	pemEnd     = "-----END "
	pemDashes  = "-----"
	pemKeyTail = "PRIVATE KEY"
	pemMaxBody = 64 << 10 // a private-key block longer than this is closed at the cap
	pemMaxLbl  = 40
)

// ibanFirst[c] is true when some IBAN country code starts with letter c.
var ibanFirst = func() (t [256]bool) {
	for _, e := range []string{"AD", "AE", "AL", "AT", "AZ", "BA", "BE", "BG", "BH", "BR", "BY", "CH", "CR", "CY", "CZ", "DE", "DK", "DO", "EE", "EG",
		"ES", "FI", "FO", "FR", "GB", "GE", "GI", "GL", "GR", "GT", "HR", "HU", "IE", "IL", "IQ", "IS", "IT", "JO", "KW", "KZ", "LB", "LC", "LI", "LT",
		"LU", "LV", "LY", "MC", "MD", "ME", "MK", "MR", "MT", "MU", "NL", "NO", "PK", "PL", "PS", "PT", "QA", "RO", "RS", "SA", "SC", "SE", "SI", "SK",
		"SM", "ST", "SV", "TL", "TN", "TR", "UA", "VA", "VG", "XK"} {
		t[e[0]] = true
	}
	return
}()

// Keyword sets (ASCII, case-insensitive, matched on word boundaries) for the
// 64-byte context window that precedes a candidate.
var (
	kwPAN     = []string{"card", "cc", "visa", "mastercard", "amex", "pan", "credit", "debit", "payment"}
	kwSSN     = []string{"ssn", "social security", "ss#", "ss #"}
	kwABA     = []string{"routing", "aba", "rtn", "transit"}
	kwAadhaar = []string{"aadhaar", "aadhar", "uidai", "uid"}
	kwCVV     = []string{"cvv", "cvv2", "cvc", "cvc2", "csc", "cid", "security code"}
	kwExpiry  = []string{"exp", "expiry", "expires", "expiration", "valid thru", "valid through", "valid until"}
)

// ctxWindow is how many original bytes before a candidate are searched for keywords.
const ctxWindow = 64

// validators referenced by tables (kept here so the scan code reads declaratively).
var _ = validate.Luhn
