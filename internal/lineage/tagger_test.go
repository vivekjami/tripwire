package lineage

import (
	"bytes"
	"path/filepath"
	"testing"
)

func newTagger(t *testing.T, path string, mode Linkability) *Tagger {
	t.Helper()
	kr, err := OpenKeyring(bytes.Repeat([]byte{1}, 32), path)
	if err != nil {
		t.Fatal(err)
	}
	return &Tagger{Keys: kr, Default: mode}
}

func fp(t *testing.T, tg *Tagger, tenant, sess, class, v string) [16]byte {
	t.Helper()
	tag, _, ok, err := tg.Fingerprint(tenant, sess, class, []byte(v))
	if err != nil || !ok {
		t.Fatalf("%s %q: ok=%v err=%v", class, v, ok, err)
	}
	return tag
}

func TestNormalizationGivesOneTagPerValue(t *testing.T) {
	tg := newTagger(t, "", LinkTenant)
	a := fp(t, tg, "t", "s", "PCI.PAN", "4111 1111 1111 1111")
	for _, v := range []string{"4111-1111-1111-1111", "4111111111111111", " 4111 1111-1111 1111 "} {
		if fp(t, tg, "t", "s", "PCI.PAN", v) != a {
			t.Fatalf("%q is a different tag", v)
		}
	}
	if fp(t, tg, "t", "s", "PCI.PAN", "4111 1111 1111 1112") == a {
		t.Fatal("a different number has the same tag")
	}
	if fp(t, tg, "t", "s", "PII.CONTACT.EMAIL", " Jane@Example.COM ") != fp(t, tg, "t", "s", "PII.CONTACT.EMAIL", "jane@example.com") {
		t.Fatal("e-mail case matters")
	}
	if fp(t, tg, "t", "s", "FIN.IBAN", "gb82 west 1234 5698 7654 32") != fp(t, tg, "t", "s", "FIN.IBAN", "GB82WEST12345698765432") {
		t.Fatal("IBAN formatting matters")
	}
	// the class is part of the fingerprint: the same digits as another class are another tag
	if fp(t, tg, "t", "s", "GOV.US_SSN", "123456789") == fp(t, tg, "t", "s", "FIN.US_ROUTING", "123456789") {
		t.Fatal("two classes share a tag")
	}
}

func TestTenantsNeverShareTagsAndModesBehave(t *testing.T) {
	tg := newTagger(t, "", LinkTenant)
	if fp(t, tg, "acme", "s1", "PCI.PAN", "4111111111111111") == fp(t, tg, "other", "s1", "PCI.PAN", "4111111111111111") {
		t.Fatal("two tenants share a tag")
	}
	if fp(t, tg, "acme", "s1", "PCI.PAN", "4111111111111111") != fp(t, tg, "acme", "s2", "PCI.PAN", "4111111111111111") {
		t.Fatal("tenant mode: sessions must share a tag")
	}
	ts := newTagger(t, "", LinkSession)
	if fp(t, ts, "acme", "s1", "PCI.PAN", "4111111111111111") == fp(t, ts, "acme", "s2", "PCI.PAN", "4111111111111111") {
		t.Fatal("session mode: sessions must not share a tag")
	}
	if _, _, ok, _ := tg.Fingerprint("acme", "s", "PCI.CVV", []byte("123")); ok {
		t.Fatal("a CVV was fingerprinted: a three-digit value space is a lookup table")
	}
}

func TestKeyEpochRotationAndCryptographicErasure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kr.json")
	tg := newTagger(t, path, LinkTenant)
	v := []byte("4111111111111111")
	tag1, e1, _, _ := tg.Fingerprint("acme", "s", "PCI.PAN", v)
	if e1 != 1 {
		t.Fatalf("first epoch %d", e1)
	}
	e2, err := tg.Keys.Rotate("acme")
	if err != nil || e2 != 2 {
		t.Fatalf("rotate: %d %v", e2, err)
	}
	tag2, e, _, _ := tg.Fingerprint("acme", "s", "PCI.PAN", v)
	if e != 2 || tag2 == tag1 {
		t.Fatalf("a new epoch must give a new tag: epoch %d", e)
	}
	// old tags stay matchable while their epoch lives
	if again, err := tg.FingerprintAt("acme", "s", "PCI.PAN", v, 1); err != nil || again != tag1 {
		t.Fatalf("the old epoch no longer reproduces its tag: %v", err)
	}
	// the keyring file survives a restart
	tg2 := newTagger(t, path, LinkTenant)
	if again, err := tg2.FingerprintAt("acme", "s", "PCI.PAN", v, 1); err != nil || again != tag1 {
		t.Fatalf("after a restart: %v", err)
	}
	// retire epoch 1: it can no longer be derived, even with the master secret and the file
	if err := tg2.Keys.Retire("acme", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := tg2.FingerprintAt("acme", "s", "PCI.PAN", v, 1); err != ErrRetired {
		t.Fatalf("a retired epoch still derives: %v", err)
	}
	tg3 := newTagger(t, path, LinkTenant)
	if _, err := tg3.FingerprintAt("acme", "s", "PCI.PAN", v, 1); err != ErrRetired {
		t.Fatalf("the erasure did not survive a restart: %v", err)
	}
	if tag, err := tg3.FingerprintAt("acme", "s", "PCI.PAN", v, 2); err != nil || tag != tag2 {
		t.Fatalf("retiring epoch 1 damaged epoch 2: %v", err)
	}
	// retiring the current epoch moves on to a fresh one
	if err := tg3.Keys.Retire("acme", 2); err != nil {
		t.Fatal(err)
	}
	if _, cur, _, _ := tg3.Fingerprint("acme", "s", "PCI.PAN", v); cur != 3 {
		t.Fatalf("after retiring the current epoch new tags use %d", cur)
	}
	// the master secret alone, without the salts, derives nothing useful
	if _, err := OpenKeyring([]byte("short"), ""); err == nil {
		t.Fatal("a short master secret was accepted")
	}
}
