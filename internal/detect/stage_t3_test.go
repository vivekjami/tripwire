package detect

import (
	"math/rand"
	"strings"
	"testing"
)

func t3Run(opt T3Options, text string, cuts []int) (string, *StageStream) {
	b, ss := runStage(&T3{Opt: opt}, []byte(text), cuts)
	return string(b), ss
}

func TestT3Goldens(t *testing.T) {
	strict := T3Options{StrictTailHold: true}
	pos := []struct{ text, class, val string }{
		{"mail me at jane.doe+work@example.co.uk today", "PII.CONTACT.EMAIL", "jane.doe+work@example.co.uk"},
		{"call +44 20 7946 0958 now", "PII.CONTACT.PHONE", "+44 20 7946 0958"},
		{"phone: (415) 555-2671 ok", "PII.CONTACT.PHONE", "(415) 555-2671"},
		{"tel 4155552671 ok", "PII.CONTACT.PHONE", "4155552671"},
		{"dsn postgres://admin:S3cr3tPw@db.internal:5432/app", "SECRET.URL_CRED", "admin:S3cr3tPw"},
		{"password=Hunter2!x", "SECRET.GENERIC", "Hunter2!x"},
		{`{"db_password": "correct-horse9"}`, "SECRET.GENERIC", "correct-horse9"},
		{"api_key: 9fA3kLm0Qx7ZpR2vB8nT5wYc", "SECRET.GENERIC", "9fA3kLm0Qx7ZpR2vB8nT5wYc"},
		{"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "SECRET.AWS_SECRET", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		{"PAN ABCPE1234F filed", "GOV.IN_PAN", "ABCPE1234F"},
	}
	for _, c := range pos {
		out, ss := t3Run(strict, c.text, nil)
		if strings.Contains(out, c.val) || !strings.Contains(out, "[REDACTED:"+c.class+"]") {
			t.Errorf("%q: not redacted as %s: %q (dets %v)", c.text, c.class, out, ss.Dets)
		}
	}
	neg := []string{
		"write to the team about the 2024 plan",
		"password: required", "password: string", "token: null", "secret: ${SECRET}",
		"the password policy needs 12 characters", "see https://example.com/docs and http://localhost:8080/x",
		"version 1.2.3.4 and 192.168.100.200", "order 12345 shipped on 2024-05-06", "ABCDE12345 is not a PAN, ABCXE1234F neither",
		"email us at @handle or a@b or a@b.c", "call 555-1234 later", "amount 1,234,567,890.00",
		"password=[REDACTED:SECRET.GENERIC]", "api_key: ********************",
	}
	for _, s := range neg {
		if out, ss := t3Run(strict, s, nil); out != s {
			t.Errorf("false positive on %q -> %q (dets %v)", s, out, ss.Dets)
		}
	}
}

const t3Corpus = "Contact jane.doe+work@example.co.uk or +44 20 7946 0958; backup (415) 555-2671. " +
	"Use postgres://admin:S3cr3tPw@db.internal:5432/app with password=Hunter2!x and api_key: 9fA3kLm0Qx7ZpR2vB8nT5wYc. " +
	"PAN ABCPE1234F, aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY. Plain prose stays: version 1.2.3 on 2024-05-06 and https://example.com/docs ok."

// With StrictTailHold every value is held whole, so output must not depend on how the text is cut.
func TestT3SplitInvariantWithStrictTailHold(t *testing.T) {
	opt := T3Options{StrictTailHold: true}
	want, _ := t3Run(opt, t3Corpus, nil)
	for _, bad := range []string{"jane.doe", "7946 0958", "555-2671", "S3cr3tPw", "Hunter2", "9fA3kLm0", "ABCPE1234F", "wJalrXUt"} {
		if strings.Contains(want, bad) {
			t.Fatalf("%q survived: %s", bad, want)
		}
	}
	for c := 1; c < len(t3Corpus); c++ {
		if got, _ := t3Run(opt, t3Corpus, []int{c}); got != want {
			t.Fatalf("split %d:\n got %s\nwant %s", c, got, want)
		}
	}
	var cuts []int
	for c := 1; c < len(t3Corpus); c++ {
		cuts = append(cuts, c)
	}
	if got, _ := t3Run(opt, t3Corpus, cuts); got != want {
		t.Fatalf("bytewise:\n got %s\nwant %s", got, want)
	}
}

// Without StrictTailHold an address whose '@' arrives late is still redacted from the anchor on,
// and the part already emitted is recorded as a leak.
func TestT3EmailLeakIsRecorded(t *testing.T) {
	text := "mail john.smith@example.com now"
	out, ss := t3Run(T3Options{}, text, []int{10, 16}) // "mail john." | "smith@" | rest
	if strings.Contains(out, "example.com") || strings.Contains(out, "smith") {
		t.Fatalf("redaction missed the remainder: %q", out)
	}
	if len(ss.Leaks) != 1 || ss.Leaks[0].Class != PIIEmail || ss.Leaks[0].Bytes == 0 {
		t.Fatalf("leak not recorded: %+v out=%q", ss.Leaks, out)
	}
	if whole, ss2 := t3Run(T3Options{}, text, nil); strings.Contains(whole, "john") || len(ss2.Leaks) != 0 {
		t.Fatalf("unsplit text leaked: %q %+v", whole, ss2.Leaks)
	}
}

// Prose is not held by the T3 stage (apart from a trailing number- or anchor-shaped token).
func TestT3ProseIsNotHeld(t *testing.T) {
	ss := NewStageStream(&T3{Opt: T3Options{StrictTailHold: false}}, labelDecider())
	var out []byte
	out, _ = ss.Feed([]byte("the quick brown fox jumps "), out)
	if ss.Held() != 0 {
		t.Fatalf("held %d bytes of prose", ss.Held())
	}
}

// Random texts built from values, near-misses and prose, cut at random places, must give the
// whole-text output when the tail hold is strict.
func TestT3RandomSplitInvariance(t *testing.T) {
	frag := []string{
		"jane.doe@example.com", "a@b.co", "x@y", "john@", "@home", "+1 415 555 2671", "(415) 555-2671", "415-555-2671", "tel 4155552671",
		"postgres://u:pw1@host/db", "http://host:80/x", "https://a.b/c?d=e@f", "password=Abcdef1!", "password: required", "token=", "api_key: 9fA3kLm0Qx7ZpR2vB8nT5wYc",
		"ABCPE1234F", "ABCDE1234", "ABCPE12345F", "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"the", "quick", "brown", "fox", "2024-05-06", "1.2.3.4", "12345", " ", " ", " ", "\n", ".", ",", ":", "/", "://", "=", "\"", "'",
	}
	r := rand.New(rand.NewSource(11))
	opt := T3Options{StrictTailHold: true}
	for iter := 0; iter < 5000; iter++ {
		var sb strings.Builder
		for i, n := 0, 2+r.Intn(14); i < n; i++ {
			sb.WriteString(frag[r.Intn(len(frag))])
			if r.Intn(3) > 0 {
				sb.WriteByte(' ')
			}
		}
		text := sb.String()
		want, _ := t3Run(opt, text, nil)
		for k := 0; k < 6; k++ {
			var cuts []int
			for c := 1; c < len(text); c++ {
				if r.Intn(1+len(text)/(1+k*2)) == 0 {
					cuts = append(cuts, c)
				}
			}
			if got, _ := t3Run(opt, text, cuts); got != want {
				t.Fatalf("iter %d cuts %v\ntext %q\n got %q\nwant %q", iter, cuts, text, got, want)
			}
		}
	}
}

func FuzzT3Stage(f *testing.F) {
	f.Add(t3Corpus, 17)
	f.Add("x@y.co password=Abcdef1! tel +1 415 555 2671 ABCPE1234F", 9)
	f.Fuzz(func(t *testing.T, text string, cut int) {
		if len(text) > 4096 {
			return
		}
		opt := T3Options{StrictTailHold: true}
		want, _ := t3Run(opt, text, nil)
		if cut < 0 {
			cut = -cut
		}
		if len(text) > 1 {
			if got, _ := t3Run(opt, text, []int{1 + cut%(len(text)-1)}); got != want {
				t.Fatalf("split changed output:\n got %q\nwant %q", got, want)
			}
		}
		// the non-strict mode must not panic or lose text outside values
		t3Run(T3Options{}, text, []int{len(text) / 2})
	})
}

// Without strict_tail_hold part of a value may leave before its anchor arrives (a recorded leak), but
// whatever follows the anchor must never get out, wherever the stream is cut.
func TestT3NeverLetsTheTailOutWhateverTheCuts(t *testing.T) {
	values := []struct{ text, tail string }{
		{"mail jane.doe@example.com now", "example.com"},
		{"mail x@y.example.co.uk now", "example.co.uk"},
		{"postgres://admin:S3cr3tPw@db.internal/app", "S3cr3tPw"},
		{"password=Hunter2!xyz ok", "r2!xyz"},
		{"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY end", "EXAMPLEKEY"},
	}
	r := rand.New(rand.NewSource(21))
	for _, v := range values {
		for iter := 0; iter < 3000; iter++ {
			var cuts []int
			for c := 1; c < len(v.text); c++ {
				if r.Intn(4) == 0 {
					cuts = append(cuts, c)
				}
			}
			out, _ := t3Run(T3Options{}, v.text, cuts)
			if strings.Contains(out, v.tail) {
				t.Fatalf("tail %q leaked with cuts %v: %q", v.tail, cuts, out)
			}
		}
	}
}

// Found by FuzzT3Stage: a keyword followed by a long run of blanks before its operator was recognised in a
// whole text but not in fragments (the context window is 64 bytes). The gap is bounded, so both agree.
func TestT3KeywordGapIsBoundedSoSplitsAgree(t *testing.T) {
	text := "pwd" + strings.Repeat(" ", 100) + "=0000A0 "
	want, _ := t3Run(T3Options{StrictTailHold: true}, text, nil)
	for c := 1; c < len(text); c++ {
		if got, _ := t3Run(T3Options{StrictTailHold: true}, text, []int{c}); got != want {
			t.Fatalf("cut %d changed the output:\n got %q\nwant %q", c, got, want)
		}
	}
	if strings.Contains(want, "[REDACTED") {
		t.Fatalf("a keyword 100 blanks away from its value was treated as a context: %q", want)
	}
	near := "pwd   =0000A0 "
	if out, _ := t3Run(T3Options{StrictTailHold: true}, near, nil); !strings.Contains(out, "[REDACTED:SECRET.GENERIC]") {
		t.Fatalf("a near keyword stopped working: %q", out)
	}
}
