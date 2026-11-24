// Package gen produces synthetic, checksum-valid but FAKE sensitive values for
// the mock upstream's ground-truth injection and (from Phase 3) the evaluation
// set. Rule: never use real credentials or real personal data. Every value
// produced here is generated from a seeded PRNG.
package gen

import (
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"

	"github.com/vivekjami/tripwire/internal/validate"
)

// Value is one generated sensitive value.
type Value struct {
	Class string // taxonomy class, e.g. PCI.PAN
	Text  string // exactly as it should appear in clear text (may include separators)
	Norm  string // normalized form (digits only for PAN); equals Text when no normalization applies
}

// Generator produces values of one class.
type Generator interface {
	Class() string
	Generate(r *rand.Rand) Value
}

var registry = map[string]Generator{}

func register(g Generator) { registry[g.Class()] = g }

func init() {
	register(PAN{})
	register(AWSAccessKey{})
	register(GitHubToken{})
	register(Email{})
	register(SSN{})
	register(Aadhaar{})
	register(IBAN{})
	register(Slack{})
	register(Stripe{})
	register(GoogleAPI{})
}

// For returns the generator for a class.
func For(class string) (Generator, bool) { g, ok := registry[class]; return g, ok }

// Classes lists classes that have a generator, sorted.
func Classes() []string {
	out := make([]string, 0, len(registry))
	for c := range registry {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// NewRand returns a deterministic PRNG for a seed.
func NewRand(seed int64) *rand.Rand {
	return rand.New(rand.NewPCG(uint64(seed), uint64(seed)^0x9e3779b97f4a7c15))
}

// ---- PCI.PAN -------------------------------------------------------------

// PAN generates Luhn-valid card numbers across issuer ranges, rendered plain,
// space-grouped or hyphen-grouped.
type PAN struct{}

type issuer struct {
	prefix string
	length int
	groups []int
}

var issuers = []issuer{
	{"4", 16, []int{4, 4, 4, 4}},  // Visa
	{"51", 16, []int{4, 4, 4, 4}}, // Mastercard 51-55
	{"52", 16, []int{4, 4, 4, 4}},
	{"53", 16, []int{4, 4, 4, 4}},
	{"54", 16, []int{4, 4, 4, 4}},
	{"55", 16, []int{4, 4, 4, 4}},
	{"34", 15, []int{4, 6, 5}}, // Amex
	{"37", 15, []int{4, 6, 5}},
	{"6011", 16, []int{4, 4, 4, 4}}, // Discover
}

func (PAN) Class() string { return "PCI.PAN" }

func (PAN) Generate(r *rand.Rand) Value {
	is := issuers[r.IntN(len(issuers))]
	var b strings.Builder
	b.WriteString(is.prefix)
	for b.Len() < is.length-1 {
		b.WriteByte(byte('0' + r.IntN(10)))
	}
	body := b.String()
	digits := body + string(validate.LuhnCheckDigit(body))

	sep := ""
	switch r.IntN(3) {
	case 1:
		sep = " "
	case 2:
		sep = "-"
	}
	text := digits
	if sep != "" {
		parts := make([]string, 0, len(is.groups))
		pos := 0
		for _, g := range is.groups {
			parts = append(parts, digits[pos:pos+g])
			pos += g
		}
		text = strings.Join(parts, sep)
	}
	return Value{Class: "PCI.PAN", Text: text, Norm: digits}
}

// ---- SECRET.AWS_ACCESS_KEY ----------------------------------------------

// AWSAccessKey generates AKIA/ASIA + 16 chars of [A-Z2-7]. The body is random:
// the value is format-valid and fake.
type AWSAccessKey struct{}

func (AWSAccessKey) Class() string { return "SECRET.AWS_ACCESS_KEY" }

func (AWSAccessKey) Generate(r *rand.Rand) Value {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	pfx := "AKIA"
	if r.IntN(4) == 0 {
		pfx = "ASIA"
	}
	b := make([]byte, 16)
	for i := range b {
		b[i] = alpha[r.IntN(len(alpha))]
	}
	t := pfx + string(b)
	return Value{Class: "SECRET.AWS_ACCESS_KEY", Text: t, Norm: t}
}

// ---- SECRET.GITHUB_TOKEN -------------------------------------------------

// GitHubToken generates ghp_ + 36 base62 chars. Real tokens embed a checksum;
// ARCHITECTURE §6.2 says to verify that format against current GitHub docs
// before relying on it, so these fakes do NOT claim checksum validity.
type GitHubToken struct{}

func (GitHubToken) Class() string { return "SECRET.GITHUB_TOKEN" }

func (GitHubToken) Generate(r *rand.Rand) Value {
	const alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	b := make([]byte, 36)
	for i := range b {
		b[i] = alpha[r.IntN(len(alpha))]
	}
	t := "ghp_" + string(b)
	return Value{Class: "SECRET.GITHUB_TOKEN", Text: t, Norm: t}
}

// ---- PII.CONTACT.EMAIL ---------------------------------------------------

// Email generates addresses on reserved example domains (RFC 2606), so no
// generated address can belong to a real mailbox.
type Email struct{}

func (Email) Class() string { return "PII.CONTACT.EMAIL" }

var (
	firstNames = []string{"alex", "sam", "jordan", "taylor", "morgan", "casey", "riley", "jamie", "avery", "quinn", "devon", "robin"}
	lastNames  = []string{"smith", "chen", "garcia", "khan", "nowak", "silva", "ito", "okafor", "larsen", "rossi", "dubois", "patel"}
	domains    = []string{"example.com", "example.org", "example.net"}
)

func (Email) Generate(r *rand.Rand) Value {
	local := firstNames[r.IntN(len(firstNames))]
	switch r.IntN(3) {
	case 0:
		local += "." + lastNames[r.IntN(len(lastNames))]
	case 1:
		local += fmt.Sprintf("%d", r.IntN(100))
	default:
		local += "_" + lastNames[r.IntN(len(lastNames))]
	}
	t := local + "@" + domains[r.IntN(len(domains))]
	return Value{Class: "PII.CONTACT.EMAIL", Text: t, Norm: strings.ToLower(t)}
}

func randFrom(r *rand.Rand, alpha string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[r.IntN(len(alpha))]
	}
	return string(b)
}

func digitsN(r *rand.Rand, n int) string { return randFrom(r, "0123456789", n) }

// ---- GOV.US_SSN ------------------------------------------------------------

// SSN generates structurally valid US SSNs (area not 000/666/9xx, group not 00,
// serial not 0000), rendered with hyphens.
type SSN struct{}

func (SSN) Class() string { return "GOV.US_SSN" }

func (SSN) Generate(r *rand.Rand) Value {
	for {
		area := 1 + r.IntN(899)
		group := 1 + r.IntN(99)
		serial := 1 + r.IntN(9999)
		d := fmt.Sprintf("%03d%02d%04d", area, group, serial)
		if validate.SSN(d) {
			return Value{Class: "GOV.US_SSN", Text: d[:3] + "-" + d[3:5] + "-" + d[5:], Norm: d}
		}
	}
}

// ---- GOV.IN_AADHAAR --------------------------------------------------------

// Aadhaar generates Verhoeff-valid 12-digit numbers (first digit 2-9), plain or in 4-4-4 groups.
type Aadhaar struct{}

func (Aadhaar) Class() string { return "GOV.IN_AADHAAR" }

func (Aadhaar) Generate(r *rand.Rand) Value {
	body := randFrom(r, "23456789", 1) + digitsN(r, 10)
	d := body + string(validate.VerhoeffCheckDigit(body))
	text := d
	if r.IntN(2) == 0 {
		text = d[:4] + " " + d[4:8] + " " + d[8:]
	}
	return Value{Class: "GOV.IN_AADHAAR", Text: text, Norm: d}
}

// ---- FIN.IBAN --------------------------------------------------------------

// IBAN generates mod-97-valid IBANs for countries with a numeric BBAN of known length.
type IBAN struct{}

func (IBAN) Class() string { return "FIN.IBAN" }

var ibanCountries = []string{"DE", "FR", "GB", "ES", "IT", "NL", "BE", "AT", "CH", "PL"}

func (IBAN) Generate(r *rand.Rand) Value {
	for {
		cc := ibanCountries[r.IntN(len(ibanCountries))]
		n := validate.IBANLength(cc)
		if n == 0 {
			continue
		}
		bban := digitsN(r, n-4)
		for chk := 2; chk <= 98; chk++ {
			cand := fmt.Sprintf("%s%02d%s", cc, chk, bban)
			if validate.IBAN(cand) {
				text := cand
				if r.IntN(2) == 0 {
					var parts []string
					for i := 0; i < len(cand); i += 4 {
						parts = append(parts, cand[i:min(i+4, len(cand))])
					}
					text = strings.Join(parts, " ")
				}
				return Value{Class: "FIN.IBAN", Text: text, Norm: cand}
			}
		}
	}
}

// ---- SECRET.SLACK / STRIPE / GOOGLE_API -----------------------------------

// Slack generates xoxb- bot tokens.
type Slack struct{}

func (Slack) Class() string { return "SECRET.SLACK" }

func (Slack) Generate(r *rand.Rand) Value {
	t := "xoxb-" + digitsN(r, 12) + "-" + digitsN(r, 12) + "-" + randFrom(r, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", 24)
	return Value{Class: "SECRET.SLACK", Text: t, Norm: t}
}

// Stripe generates sk_live_ keys.
type Stripe struct{}

func (Stripe) Class() string { return "SECRET.STRIPE" }

func (Stripe) Generate(r *rand.Rand) Value {
	t := "sk_live_" + randFrom(r, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", 24)
	return Value{Class: "SECRET.STRIPE", Text: t, Norm: t}
}

// GoogleAPI generates AIza keys.
type GoogleAPI struct{}

func (GoogleAPI) Class() string { return "SECRET.GOOGLE_API" }

func (GoogleAPI) Generate(r *rand.Rand) Value {
	t := "AIza" + randFrom(r, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-", 35)
	return Value{Class: "SECRET.GOOGLE_API", Text: t, Norm: t}
}
