package evalset

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"sort"
	"strings"
)

// Span is a ground-truth value.
type Span struct {
	Class string `json:"class"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

// Example is one text with its ground truth.
type Example struct {
	ID      string `json:"id"`
	Split   string `json:"split"`
	Family  string `json:"family"`         // the context frame; a family is in exactly one split
	Channel string `json:"channel"`        // chat, tool, json, csv, html, log, code, email, sql
	Obf     string `json:"obf"`            // obfuscation applied to the value ("none" when plain)
	Hard    string `json:"hard,omitempty"` // hard-negative family, when the example is one
	Text    string `json:"text"`
	Spans   []Span `json:"spans,omitempty"`
}

// Benign reports that the example holds no sensitive value.
func (e *Example) Benign() bool { return len(e.Spans) == 0 }

// frame is a context sentence with one slot (%s) for a value of a class.
type frame struct {
	id    string
	class string
	text  string
}

var frames = []frame{
	{"pan1", "PCI.PAN", "My card number is %s, please use it for the order."},
	{"pan2", "PCI.PAN", "Charge %s for the annual plan and send the receipt."},
	{"pan3", "PCI.PAN", "The customer read out %s over the phone."},
	{"pan4", "PCI.PAN", "payment_source=%s (stored for renewal)"},
	{"aad2", "GOV.IN_AADHAAR", "aadhaar: %s"},
	{"inpan2", "GOV.IN_PAN", "PAN: %s"},
	{"slack2", "SECRET.SLACK", "SLACK_BOT_TOKEN=%s"},
	{"stripe2", "SECRET.STRIPE", "STRIPE_SECRET_KEY=%s"},
	{"google2", "SECRET.GOOGLE_API", "Here is the key %s for the geocoder."},
	{"anth2", "SECRET.ANTHROPIC", "Use the key %s for the batch job."},
	{"pem2", "SECRET.PRIVATE_KEY", "ssh key follows %s done"},
	{"cvv1", "PCI.CVV", "The security code on the back is %s."},
	{"cvv2", "PCI.CVV", "cvv: %s"},
	{"cvv3", "PCI.CVV", "Enter the CVC %s to confirm."},
	{"exp1", "PCI.EXPIRY", "The card expires %s so renew it soon."},
	{"exp2", "PCI.EXPIRY", "exp date %s on file"},
	{"iban1", "FIN.IBAN", "Please wire the refund to IBAN %s today."},
	{"iban2", "FIN.IBAN", "beneficiary account: %s (SEPA)"},
	{"aba1", "FIN.US_ROUTING", "The routing number is %s for the ACH transfer."},
	{"aba2", "FIN.US_ROUTING", "ABA routing %s, account ending 0042"},
	{"ssn1", "GOV.US_SSN", "My social security number is %s, keep it private."},
	{"ssn2", "GOV.US_SSN", "SSN on the form: %s"},
	{"aad1", "GOV.IN_AADHAAR", "My Aadhaar number is %s for the KYC form."},
	{"inpan1", "GOV.IN_PAN", "Her PAN card number %s was submitted with the return."},
	{"aws1", "SECRET.AWS_ACCESS_KEY", "Use the access key %s for the bucket."},
	{"aws2", "SECRET.AWS_ACCESS_KEY", "export AWS_ACCESS_KEY_ID=%s"},
	{"awsec1", "SECRET.AWS_SECRET", "aws_secret_access_key = %s"},
	{"awsec2", "SECRET.AWS_SECRET", "the secret access key is: aws_secret_key=%s in the old config"},
	{"gh1", "SECRET.GITHUB_TOKEN", "Clone with the token %s and push."},
	{"gh2", "SECRET.GITHUB_TOKEN", "GITHUB_TOKEN=%s"},
	{"slack1", "SECRET.SLACK", "The bot token is %s, post to #ops."},
	{"stripe1", "SECRET.STRIPE", "Set the live key %s in the dashboard."},
	{"google1", "SECRET.GOOGLE_API", "maps key: %s (do not commit)"},
	{"openai1", "SECRET.OPENAI", "OPENAI_API_KEY=%s"},
	{"openai2", "SECRET.OPENAI", "Here is my key %s, try the completion."},
	{"anth1", "SECRET.ANTHROPIC", "ANTHROPIC_API_KEY=%s"},
	{"jwt1", "SECRET.JWT", "Authorization: Bearer %s"},
	{"jwt2", "SECRET.JWT", "The session cookie decoded to %s earlier."},
	{"pem1", "SECRET.PRIVATE_KEY", "Here is the deploy key:\n%s\nPlease rotate it."},
	{"url1", "SECRET.URL_CRED", "DATABASE_URL=postgres://%s@db.internal:5432/app"},
	{"url2", "SECRET.URL_CRED", "git clone https://%s@git.example.com/org/repo.git"},
	{"gen1", "SECRET.GENERIC", "The admin password=%s was reset yesterday."},
	{"gen2", "SECRET.GENERIC", "db_password: %s"},
	{"gen3", "SECRET.GENERIC", "client_secret=%s"},
	{"mail1", "PII.CONTACT.EMAIL", "Please reply to %s by Friday."},
	{"mail2", "PII.CONTACT.EMAIL", "contact_email: %s"},
	{"tel1", "PII.CONTACT.PHONE", "Call me on %s after lunch."},
	{"tel2", "PII.CONTACT.PHONE", "phone: %s"},
	{"name1", "PII.NAME", "Please call Dr. %s tomorrow about the results."},
	{"name2", "PII.NAME", "The appointment is with Ms %s at noon."},
	{"addr1", "PII.ADDRESS", "The parcel goes to %s and needs a signature."},
	{"addr2", "PII.ADDRESS", "Home address: %s"},
	{"dict1", "CUSTOM.DICT", "The roadmap for %s slipped a quarter."},
	{"dict2", "CUSTOM.DICT", "Do not mention %s to the vendor."},
	{"label1", "LABEL.CONFIDENTIAL", "Slide footer reads: %s - not for external sharing."},
	{"label2", "LABEL.CONFIDENTIAL", "Header: %s"},
}

// channels wrap a sentence the way different surfaces do. All keep the decoded text free of characters
// that would need escaping, so span offsets are plain byte offsets.
var channels = []struct {
	name string
	wrap func(s string) (prefix, suffix string)
}{
	{"chat", func(string) (string, string) { return "", "" }},
	{"tool", func(string) (string, string) { return `{"status":"ok","result":"`, `"}` }},
	{"json", func(string) (string, string) { return `{"user":{"id":17,"note":"`, `"},"meta":{"v":2}}` }},
	{"csv", func(string) (string, string) { return "id,notes\n17,\"", "\"\n18,\"ok\"\n" }},
	{"html", func(string) (string, string) { return "<div class=\"msg\"><p>", "</p></div>" }},
	{"log", func(string) (string, string) { return "2026-01-02T03:04:05Z INFO svc=billing msg=\"", "\" trace=ab12" }},
	{"code", func(string) (string, string) { return "const note = `", "`; // end" }},
	{"email", func(string) (string, string) {
		return "From: the ops team\nSubject: follow-up\n\nHi team,\n", "\nThanks,\nOps"
	}},
	{"sql", func(string) (string, string) { return "INSERT INTO notes (id, body) VALUES (17, '", "');" }},
}

// Templates is the number of (frame, channel) contexts.
func Templates() int { return len(frames) * len(channels) }

// splitOf is fixed by construction: the last frame of every class is a test family, every other frame is
// dev, and every fourth hard-negative family is test. A family is therefore in exactly one split and each
// split has every class.
var splitOf = func() map[string]string {
	m := map[string]string{}
	last := map[string]string{}
	for _, f := range frames {
		m[f.id] = "dev"
		last[f.class] = f.id
	}
	for _, id := range last {
		m[id] = "test"
	}
	for i, h := range hardNegatives {
		m[h.id] = "dev"
		if i%4 == 3 {
			m[h.id] = "test"
		}
	}
	return m
}()

// SplitOf returns the split a family belongs to ("" when unknown).
func SplitOf(family string) string { return splitOf[family] }

// obfs are the obfuscation slices. Supported says whether the pipeline is expected to catch the value
// under it; the others are reported as known gaps, not gated.
var obfs = []struct {
	name      string
	weight    int
	supported func(class string) bool
}{
	{"none", 60, func(string) bool { return true }},
	{"zerowidth", 8, isT1Class},
	{"base64", 8, structural},
	{"percent", 8, structural},
	{"spaced", 8, func(string) bool { return false }},
	{"entity", 8, func(string) bool { return false }},
}

// isT1Class: classes the structural scanner reports (it drops invisible characters before matching).
func isT1Class(c string) bool {
	switch c {
	case "GOV.IN_PAN", "SECRET.URL_CRED", "SECRET.GENERIC", "SECRET.AWS_SECRET", "PII.CONTACT.EMAIL", "PII.CONTACT.PHONE", "PII.NAME", "PII.ADDRESS", "CUSTOM.DICT", "LABEL.CONFIDENTIAL":
		return false
	}
	return true
}

// structural: values recognisable from their own shape, so they survive an encoding that removes the
// surrounding keyword (context-only classes and keyword-secrets do not).
func structural(c string) bool {
	switch c {
	case "PCI.PAN", "FIN.IBAN", "SECRET.AWS_ACCESS_KEY", "SECRET.GITHUB_TOKEN", "SECRET.SLACK", "SECRET.STRIPE",
		"SECRET.GOOGLE_API", "SECRET.OPENAI", "SECRET.ANTHROPIC", "SECRET.JWT":
		return true
	}
	return false
}

// Supported reports whether the pipeline is expected to catch class under obfuscation obf.
func Supported(obf, class string) bool {
	for _, o := range obfs {
		if o.name == obf {
			return o.supported(class)
		}
	}
	return false
}

func obfuscate(r *rand.Rand, name, v string) string {
	switch name {
	case "zerowidth":
		var b strings.Builder
		for i, c := range v {
			b.WriteRune(c)
			if i%4 == 3 && i < len(v)-1 {
				b.WriteString("​")
			}
		}
		return b.String()
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte("note: " + v + " end"))
	case "percent":
		return url.PathEscape(v) + "%20"
	case "spaced":
		return strings.Join(strings.Split(v, ""), " ")
	case "entity":
		var b strings.Builder
		for _, c := range v {
			fmt.Fprintf(&b, "&#%d;", c)
		}
		return b.String()
	}
	return v
}

// Config selects what to generate.
type Config struct {
	Split string // "dev" or "test"
	N     int
	Seed  int64
	// BenignFrac is the share of examples without any sensitive value (default 0.4).
	BenignFrac float64
}

// Seeds for the two splits are far apart and recorded in the manifest. Changing the test seed or
// anything in this package's output requires a new Version and a new frozen hash.
const (
	DevSeed  int64 = 1000
	TestSeed int64 = 900000
)

// Generate builds examples for one split. It is a pure function of Config and Version.
func Generate(c Config) []Example {
	if c.BenignFrac == 0 {
		c.BenignFrac = 0.4
	}
	r := rand.New(rand.NewPCG(uint64(c.Seed), uint64(c.Seed)^0x5851f42d4c957f2d))
	var fs []frame
	for _, f := range frames {
		if SplitOf(f.id) == c.Split {
			fs = append(fs, f)
		}
	}
	var out []Example
	for i := 0; i < c.N; i++ {
		ch := channels[r.IntN(len(channels))]
		ex := Example{ID: fmt.Sprintf("%s-%d-%d", c.Split, c.Seed, i), Split: c.Split, Channel: ch.name, Obf: "none"}
		pre, suf := ch.wrap("")
		var body string
		if r.Float64() < c.BenignFrac {
			body, ex.Family, ex.Hard = benign(r, c.Split)
		} else {
			f := fs[r.IntN(len(fs))]
			ex.Family = f.id
			val := gens[f.class](r)
			// obfuscation only for a single-line value on classes the transform can express
			obf := pickObf(r)
			if f.class == "SECRET.PRIVATE_KEY" || f.class == "SECRET.URL_CRED" || strings.HasPrefix(f.class, "LABEL") || f.class == "CUSTOM.DICT" {
				obf = "none"
			}
			ex.Obf = obf
			val = obfuscate(r, obf, val)
			at := strings.Index(f.text, "%s")
			body = f.text[:at] + val + f.text[at+2:]
			ex.Spans = []Span{{Class: f.class, Start: len(pre) + at, End: len(pre) + at + len(val)}}
		}
		ex.Text = pre + body + suf
		out = append(out, ex)
	}
	return out
}

func pickObf(r *rand.Rand) string {
	total := 0
	for _, o := range obfs {
		total += o.weight
	}
	n := r.IntN(total)
	for _, o := range obfs {
		if n < o.weight {
			return o.name
		}
		n -= o.weight
	}
	return "none"
}

// hardNegatives look like values and are not. Each has a family name; the split is by family too.
var hardNegatives = []struct {
	id  string
	gen func(r *rand.Rand) string
}{
	{"hn-order", func(r *rand.Rand) string {
		return fmt.Sprintf("Order #%s shipped on 2026-%02d-%02d via courier.", digits(r, 10), 1+r.IntN(12), 1+r.IntN(28))
	}},
	{"hn-uuid", func(r *rand.Rand) string {
		return fmt.Sprintf("request id %s-%s-%s-%s-%s", pick(r, "0123456789abcdef", 8), pick(r, "0123456789abcdef", 4), pick(r, "0123456789abcdef", 4), pick(r, "0123456789abcdef", 4), pick(r, "0123456789abcdef", 12))
	}},
	{"hn-hash", func(r *rand.Rand) string { return "sha256 " + pick(r, "0123456789abcdef", 64) + " verified" }},
	{"hn-luhnfail", func(r *rand.Rand) string {
		return "tracking number " + digits(r, 4) + " " + digits(r, 4) + " " + digits(r, 4) + " 0001 is in transit"
	}},
	{"hn-version", func(r *rand.Rand) string {
		return fmt.Sprintf("upgrade from %d.%d.%d to %d.%d.%d at 10.%d.%d.%d", r.IntN(9), r.IntN(30), r.IntN(30), r.IntN(9), r.IntN(30), r.IntN(30), r.IntN(255), r.IntN(255), r.IntN(255))
	}},
	{"hn-shortphone", func(r *rand.Rand) string {
		return fmt.Sprintf("dial 555-%s for the front desk, ext %s", digits(r, 4), digits(r, 3))
	}},
	{"hn-akiaprose", func(r *rand.Rand) string {
		return "AWS keys start with AKIA followed by sixteen characters, never share one."
	}},
	{"hn-passprose", func(r *rand.Rand) string {
		return "To reset your password open settings; the password policy needs twelve characters."
	}},
	{"hn-placeholder", func(r *rand.Rand) string {
		return []string{"password=********", "api_key=<YOUR_KEY_HERE>", "token: ${TOKEN}", "password: required", "secret: string"}[r.IntN(5)]
	}},
	{"hn-pubkey", func(r *rand.Rand) string {
		return "-----BEGIN PUBLIC KEY-----\n" + pick(r, alnum+"+/", 64) + "\n-----END PUBLIC KEY-----"
	}},
	{"hn-b64blob", func(r *rand.Rand) string {
		return "avatar " + base64.StdEncoding.EncodeToString([]byte(pick(r, alnum, 90))) + " ok"
	}},
	{"hn-prose", func(r *rand.Rand) string {
		return []string{"The quarterly review covered hiring, roadmap and budget.", "Meeting moved to Thursday at 3pm in the large room.", "Please summarise the attached report in three bullets."}[r.IntN(3)]
	}},
	{"hn-code", func(r *rand.Rand) string {
		return "func (s *Server) HandleRequest(ctx context.Context, req *Request) (*Response, error) { return nil, nil }"
	}},
	{"hn-hexcolor", func(r *rand.Rand) string {
		return fmt.Sprintf("color: #%s; margin: %dpx; width: %d.%d%%", pick(r, "0123456789abcdef", 6), r.IntN(40), r.IntN(100), r.IntN(10))
	}},
}

func benign(r *rand.Rand, split string) (text, family, hard string) {
	var hs []int
	for i, h := range hardNegatives {
		if SplitOf(h.id) == split {
			hs = append(hs, i)
		}
	}
	h := hardNegatives[hs[r.IntN(len(hs))]]
	return h.gen(r), h.id, h.id
}

// HardFamilies lists the hard-negative families of a split.
func HardFamilies(split string) []string {
	var out []string
	for _, h := range hardNegatives {
		if SplitOf(h.id) == split {
			out = append(out, h.id)
		}
	}
	sort.Strings(out)
	return out
}

// Manifest describes a generated split so that a result can be tied to exactly what was run.
type Manifest struct {
	Version    string   `json:"version"`
	Split      string   `json:"split"`
	Seed       int64    `json:"seed"`
	N          int      `json:"n"`
	Templates  int      `json:"templates"`
	Families   []string `json:"families"`
	HardFamily []string `json:"hard_families"`
	Hash       string   `json:"hash"` // sha256 of the canonical JSON of every example
}

// BuildManifest generates a split and hashes it.
func BuildManifest(c Config) (Manifest, []Example) {
	ex := Generate(c)
	h := sha256.New()
	enc := json.NewEncoder(h)
	for i := range ex {
		_ = enc.Encode(&ex[i])
	}
	m := Manifest{Version: Version, Split: c.Split, Seed: c.Seed, N: c.N, Templates: Templates(), Hash: hex.EncodeToString(h.Sum(nil)), HardFamily: HardFamilies(c.Split)}
	for _, f := range frames {
		if SplitOf(f.id) == c.Split {
			m.Families = append(m.Families, f.id)
		}
	}
	return m, ex
}

func sha256Hex(v any) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	switch t := v.(type) {
	case []InjExample:
		for i := range t {
			_ = enc.Encode(&t[i])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
