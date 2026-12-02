package vault

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vivekjami/tripwire/internal/detect"
)

func newVault(t *testing.T, o Options) *Vault {
	t.Helper()
	v, err := New(bytes.Repeat([]byte{7}, 32), o)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestRoundTripAndDeterminism(t *testing.T) {
	v := newVault(t, Options{})
	a, err := v.Tokenize("acme", "s1", "PCI.PAN", []byte("4111111111111111"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := v.Tokenize("acme", "s1", "PCI.PAN", []byte("4111111111111111"))
	if a != b {
		t.Fatalf("same value, different tokens: %s %s", a, b)
	}
	c, _ := v.Tokenize("acme", "s1", "PCI.PAN", []byte("5500005555555559"))
	if c == a {
		t.Fatal("different values share a token")
	}
	val, class, err := v.Detokenize("acme", "s1", a)
	if err != nil || string(val) != "4111111111111111" || class != "PCI.PAN" {
		t.Fatalf("%q %q %v", val, class, err)
	}
	if !IsToken(a) || !strings.HasPrefix(a, "tw_kp_") {
		t.Fatalf("token format: %s", a)
	}
}

func TestTokensAreNotLinkableAcrossSessionsOrTenants(t *testing.T) {
	v := newVault(t, Options{})
	a, _ := v.Tokenize("acme", "s1", "PCI.PAN", []byte("4111111111111111"))
	b, _ := v.Tokenize("acme", "s2", "PCI.PAN", []byte("4111111111111111"))
	c, _ := v.Tokenize("other", "s1", "PCI.PAN", []byte("4111111111111111"))
	if a == b || a == c || b == c {
		t.Fatalf("tokens link sessions or tenants: %s %s %s", a, b, c)
	}
	// a token cannot be redeemed by another session or tenant
	if _, _, err := v.Detokenize("acme", "s2", a); err != ErrSession {
		t.Fatalf("cross-session redeem: %v", err)
	}
	if _, _, err := v.Detokenize("other", "s1", a); err != ErrSession {
		t.Fatalf("cross-tenant redeem: %v", err)
	}
	if _, _, err := v.Detokenize("acme", "s1", "tw_kp_abcdefghijkl"); err != ErrUnknown {
		t.Fatalf("forged token: %v", err)
	}
	if st := v.Stats(); st.Unknown < 3 {
		t.Fatalf("unknown counter %+v", st)
	}
}

// The tokenizer's own output must never be detected as sensitive: not by T1, not by any stage.
func TestTokensNeverRetriggerDetection(t *testing.T) {
	v := newVault(t, Options{})
	var det detect.Detector
	classes := []string{"PCI.PAN", "PCI.CVV", "FIN.IBAN", "GOV.US_SSN", "PII.CONTACT.EMAIL", "PII.CONTACT.PHONE", "SECRET.GENERIC", "UNKNOWN"}
	set := &detect.StageSet{T3: &detect.T3Options{StrictTailHold: true}, Decode: true}
	det.Stages = set.Scanners()
	for i := 0; i < 5000; i++ {
		tok, err := v.Tokenize("t", fmt.Sprint("s", i%7), classes[i%len(classes)], []byte(fmt.Sprintf("value-%d-%d", i, i*31)))
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{tok, "card " + tok + " ok", "cvv " + tok, "password=" + tok, "key: " + tok + ".", `{"a":"` + tok + `"}`} {
			if d := det.Detect([]byte(text)); len(d) != 0 {
				t.Fatalf("token re-triggered detection in %q: %+v", text, d)
			}
		}
	}
}

func TestFindTokens(t *testing.T) {
	v := newVault(t, Options{})
	a, _ := v.Tokenize("t", "s", "PCI.PAN", []byte("x1"))
	b, _ := v.Tokenize("t", "s", "PII.CONTACT.EMAIL", []byte("x2"))
	s := "send " + a + " and (" + b + "), not x" + a + " nor " + a + "z nor tw_kp_short"
	got := Find([]byte(s))
	if len(got) != 2 || s[got[0][0]:got[0][1]] != a || s[got[1][0]:got[1][1]] != b {
		t.Fatalf("%v in %q", got, s)
	}
}

func TestExpiryZeroisationAndCaps(t *testing.T) {
	now := time.Unix(1000, 0)
	v := newVault(t, Options{TTL: time.Minute, MaxPerSession: 3, Now: func() time.Time { return now }})
	var toks []string
	for i := 0; i < 3; i++ {
		tok, err := v.Tokenize("t", "s", "PCI.PAN", []byte(fmt.Sprint("v", i)))
		if err != nil {
			t.Fatal(err)
		}
		toks = append(toks, tok)
	}
	if _, err := v.Tokenize("t", "s", "PCI.PAN", []byte("v-extra")); err != ErrFull {
		t.Fatalf("per-session cap: %v", err)
	}
	if _, err := v.Tokenize("t", "other-session", "PCI.PAN", []byte("v-extra")); err != nil {
		t.Fatalf("another session must be unaffected: %v", err)
	}
	// keep the ciphertext slice to prove it is zeroed on eviction
	sh := v.shardOf(toks[0])
	sh.mu.Lock()
	ct := sh.m[toks[0]].ct
	sh.mu.Unlock()
	now = now.Add(2 * time.Minute)
	if n := v.Sweep(); n < 3 {
		t.Fatalf("swept %d", n)
	}
	if bytes.Count(ct, []byte{0}) != len(ct) {
		t.Fatal("evicted ciphertext was not zeroed")
	}
	if _, _, err := v.Detokenize("t", "s", toks[0]); err != ErrUnknown {
		t.Fatalf("expired token redeemed: %v", err)
	}
	if _, err := v.Tokenize("t", "s", "PCI.PAN", []byte("after")); err != nil {
		t.Fatalf("capacity not released by eviction: %v", err)
	}
}

func TestVaultDownFailsClosedForTheCaller(t *testing.T) {
	v := newVault(t, Options{})
	v.SetDown(true)
	if _, err := v.Tokenize("t", "s", "PCI.PAN", []byte("4111111111111111")); err != ErrUnavailable {
		t.Fatalf("down vault: %v", err)
	}
	if v.Stats().Fallback != 1 {
		t.Fatal("fallback not counted")
	}
}

func TestConcurrentUseIsSafe(t *testing.T) {
	v := newVault(t, Options{})
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				val := []byte(fmt.Sprint("v", i%50))
				tok, err := v.Tokenize("t", fmt.Sprint("s", g%4), "PCI.PAN", val)
				if err != nil {
					t.Error(err)
					return
				}
				got, _, err := v.Detokenize("t", fmt.Sprint("s", g%4), tok)
				if err != nil || !bytes.Equal(got, val) {
					t.Errorf("round trip: %q %v", got, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestWeakMasterKeyIsRefused(t *testing.T) {
	if _, err := New([]byte("short"), Options{}); err == nil {
		t.Fatal("short master key accepted")
	}
}
