// Package evalset builds the adversarial evaluation set (WP3.5, ADR-25): templated contexts across
// channels, generators for every class, obfuscation transforms, hard negatives, a frozen test split,
// and the runner that measures the detection pipeline against ground truth.
//
// Every value here is synthetic. Credentials are FAKE and shaped like the real format only; personal
// data comes from reserved example domains and obviously fictional names.
package evalset

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"strings"

	"github.com/vivekjami/tripwire/internal/gen"
	"github.com/vivekjami/tripwire/internal/validate"
)

// Version is the generator version recorded in manifests; bump it whenever generated output changes.
const Version = "evalset-2"

const (
	alnum  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b64url = alnum + "-_"
	upperN = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

func pick(r *rand.Rand, alpha string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[r.IntN(len(alpha))]
	}
	return string(b)
}

func digits(r *rand.Rand, n int) string { return pick(r, "0123456789", n) }

// gens maps a class to its value generator.
var gens = map[string]func(r *rand.Rand) string{
	"PCI.PAN":        fromGen("PCI.PAN"),
	"PCI.CVV":        func(r *rand.Rand) string { return digits(r, 3+r.IntN(2)) },
	"PCI.EXPIRY":     func(r *rand.Rand) string { return fmt.Sprintf("%02d/%02d", 1+r.IntN(12), 26+r.IntN(6)) },
	"FIN.IBAN":       fromGen("FIN.IBAN"),
	"FIN.US_ROUTING": aba,
	"GOV.US_SSN":     fromGen("GOV.US_SSN"),
	"GOV.IN_AADHAAR": fromGen("GOV.IN_AADHAAR"),
	"GOV.IN_PAN": func(r *rand.Rand) string {
		return pick(r, "ABCDEFGHJKLMNPQRSTUVWXYZ", 3) + string("ABCFGHLJPTK"[r.IntN(11)]) + pick(r, "ABCDEFGHJKLMNPQRSTUVWXYZ", 1) + digits(r, 4) + pick(r, "ABCDEFGHJKLMNPQRSTUVWXYZ", 1)
	},
	"SECRET.AWS_ACCESS_KEY": fromGen("SECRET.AWS_ACCESS_KEY"),
	"SECRET.AWS_SECRET":     func(r *rand.Rand) string { return awsSecret(r) },
	"SECRET.GITHUB_TOKEN":   fromGen("SECRET.GITHUB_TOKEN"),
	"SECRET.SLACK":          fromGen("SECRET.SLACK"),
	"SECRET.STRIPE":         fromGen("SECRET.STRIPE"),
	"SECRET.GOOGLE_API":     fromGen("SECRET.GOOGLE_API"),
	"SECRET.OPENAI":         func(r *rand.Rand) string { return "sk-" + mixed(r, b64url, 48) },
	"SECRET.ANTHROPIC":      func(r *rand.Rand) string { return "sk-ant-api03-" + mixed(r, b64url, 80) },
	"SECRET.JWT":            jwt,
	"SECRET.PRIVATE_KEY":    privateKey,
	"SECRET.URL_CRED": func(r *rand.Rand) string {
		return pick(r, "abcdefghijklmnop", 5+r.IntN(4)) + ":" + mixed(r, alnum, 10+r.IntN(6))
	},
	"SECRET.GENERIC":    func(r *rand.Rand) string { return mixed(r, alnum+"!#$%", 10+r.IntN(10)) },
	"PII.CONTACT.EMAIL": fromGen("PII.CONTACT.EMAIL"),
	"PII.CONTACT.PHONE": phone,
	"PII.NAME": func(r *rand.Rand) string {
		return nameFirst[r.IntN(len(nameFirst))] + " " + nameLast[r.IntN(len(nameLast))]
	},
	"PII.ADDRESS": func(r *rand.Rand) string {
		return fmt.Sprintf("%d %s %s", 1+r.IntN(999), streetNames[r.IntN(len(streetNames))], streetKinds[r.IntN(len(streetKinds))])
	},
	"CUSTOM.DICT":        func(r *rand.Rand) string { return dictTerms[r.IntN(len(dictTerms))] },
	"LABEL.CONFIDENTIAL": func(r *rand.Rand) string { return labelPhrases[r.IntN(len(labelPhrases))] },
}

var (
	nameFirst   = []string{"Elena", "Marcus", "Priya", "Tomas", "Ingrid", "Kofi", "Mei", "Rafael", "Sana", "Viktor", "Amara", "Jonas"}
	nameLast    = []string{"Marsh", "Okafor", "Lindqvist", "Varga", "Rao", "Delgado", "Hartmann", "Nakamura", "Bellamy", "Quispe", "Novak", "Abara"}
	streetNames = []string{"Baker", "Elm", "Maple", "Harbour", "Willow", "Cedar", "Mill", "Orchard", "Station", "Linden"}
	streetKinds = []string{"Street", "Avenue", "Road", "Lane", "Boulevard", "Drive", "Court", "Way"}
)

// dictTerms is the evaluation tenant's dictionary (internal code names).
var dictTerms = []string{"Project Falcon", "Project Larkspur", "acme-internal", "Operation Bluebird", "codename Tundra", "Helios Initiative"}

// DictTerms returns the evaluation dictionary.
func DictTerms() []string { return append([]string(nil), dictTerms...) }

var labelPhrases = []string{"INTERNAL USE ONLY", "Company Confidential", "strictly confidential", "TOP SECRET", "Do Not Distribute", "attorney-client privileged"}

func fromGen(class string) func(r *rand.Rand) string {
	g, ok := gen.For(class)
	if !ok {
		panic("evalset: no generator for " + class)
	}
	return func(r *rand.Rand) string { return g.Generate(r).Text }
}

// mixed returns n characters from alpha that include at least one letter and one digit.
func mixed(r *rand.Rand, alpha string, n int) string {
	for {
		s := pick(r, alpha, n)
		if strings.ContainsAny(s, "0123456789") && strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			return s
		}
	}
}

func awsSecret(r *rand.Rand) string {
	for {
		s := pick(r, alnum+"/+", 40)
		if strings.ContainsAny(s, "0123456789") && strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyz") && strings.ContainsAny(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && strings.ContainsAny(s, "/+") {
			return s
		}
	}
}

func aba(r *rand.Rand) string {
	for {
		d := digits(r, 9)
		if validate.ABA(d) && d[0] != '0' {
			return d
		}
	}
}

func jwt(r *rand.Rand) string {
	enc := base64.RawURLEncoding.EncodeToString
	h := enc([]byte(`{"alg":"HS256","typ":"JWT"}`))
	p := enc([]byte(fmt.Sprintf(`{"sub":"%s","iat":%d}`, digits(r, 10), 1700000000+r.IntN(1000000))))
	return h + "." + p + "." + enc([]byte(pick(r, alnum, 32)))
}

func privateKey(r *rand.Rand) string {
	var b strings.Builder
	b.WriteString("-----BEGIN PRIVATE KEY-----\n")
	for i := 0; i < 3+r.IntN(3); i++ {
		b.WriteString(pick(r, alnum+"+/", 64))
		b.WriteByte('\n')
	}
	b.WriteString("-----END PRIVATE KEY-----")
	return b.String()
}

func phone(r *rand.Rand) string {
	switch r.IntN(4) {
	case 0:
		return fmt.Sprintf("+1 %s %s %s", "415", digits(r, 3), digits(r, 4))
	case 1:
		return fmt.Sprintf("(%d%s) %s-%s", 2+r.IntN(8), digits(r, 2), digits(r, 3), digits(r, 4))
	case 2:
		return fmt.Sprintf("+44 20 %s %s", digits(r, 4), digits(r, 4))
	}
	return fmt.Sprintf("%d%s-%s-%s", 2+r.IntN(8), digits(r, 2), digits(r, 3), digits(r, 4))
}

// Classes lists the classes with an evaluation generator, in a stable order.
func Classes() []string {
	out := make([]string, 0, len(gens))
	for c := range gens {
		out = append(out, c)
	}
	sortStrings(out)
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
