package validate

import (
	"math/rand/v2"
	"strings"
	"testing"
)

func TestPANVectors(t *testing.T) {
	for s, net := range map[string]Network{
		"4111111111111111": NetVisa, "4012888888881881": NetVisa, "4222222222222": NetVisa,
		"5555555555554444": NetMastercard, "5105105105105100": NetMastercard, "2223003122003222": NetMastercard,
		"378282246310005": NetAmex, "371449635398431": NetAmex,
		"6011111111111117": NetDiscover, "6011000990139424": NetDiscover,
		"3530111333300000": NetJCB, "3566002020360505": NetJCB,
		"30569309025904": NetDiners, "38520000023237": NetDiners,
		"6200000000000005": NetUnionPay, "6759649826438453": NetMaestro,
	} {
		got, ok := IINRange(s)
		if !ok || got != net {
			t.Errorf("IINRange(%s) = %q,%v want %q", s, got, ok, net)
		}
		if !PAN(s) {
			t.Errorf("PAN(%s) = false", s)
		}
	}
	for _, s := range []string{
		"4111111111111112",     // Luhn fails
		"1234567812345678",     // no issuer range
		"411111111111111",      // Visa with 15 digits
		"371449635398432",      // Amex, Luhn fails
		"4111 1111 1111 1111",  // separators are the caller's job
		"",                     // empty
		"41111111111111111111", // 20 digits
	} {
		if PAN(s) {
			t.Errorf("PAN(%q) = true", s)
		}
	}
}

func TestABA(t *testing.T) {
	for _, s := range []string{"021000021", "011401533", "091000019", "322271627", "121000358", "026009593"} {
		if !ABA(s) {
			t.Errorf("ABA(%s) = false (published routing number)", s)
		}
	}
	for _, s := range []string{"021000022", "12345678", "1234567890", "02100002a", ""} {
		if ABA(s) {
			t.Errorf("ABA(%q) = true", s)
		}
	}
}

func TestVerhoeffVectors(t *testing.T) {
	// Published: check digit of 236 is 3; of 12345 is 1.
	if !Verhoeff("2363") || !Verhoeff("123451") {
		t.Fatal("published Verhoeff vectors rejected")
	}
	if got := VerhoeffCheckDigit("236"); got != '3' {
		t.Fatalf("check digit of 236 = %c", got)
	}
	if got := VerhoeffCheckDigit("12345"); got != '1' {
		t.Fatalf("check digit of 12345 = %c", got)
	}
	if Verhoeff("2364") || Verhoeff("2") || Verhoeff("23a3") {
		t.Fatal("invalid input accepted")
	}
}

// Verhoeff's defining property (a self-check of the transcribed tables): it
// detects every single-digit error and every adjacent transposition.
func TestVerhoeffDetectsAllSingleErrorsAndTranspositions(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	for n := 0; n < 300; n++ {
		l := 4 + r.IntN(14)
		var b strings.Builder
		for i := 0; i < l; i++ {
			b.WriteByte(byte('0' + r.IntN(10)))
		}
		body := b.String()
		full := body + string(VerhoeffCheckDigit(body))
		if !Verhoeff(full) {
			t.Fatalf("round trip failed for %s", full)
		}
		for i := 0; i < len(full); i++ {
			for d := byte('0'); d <= '9'; d++ {
				if d == full[i] {
					continue
				}
				m := []byte(full)
				m[i] = d
				if Verhoeff(string(m)) {
					t.Fatalf("single-digit error undetected: %s -> %s", full, m)
				}
			}
			if i+1 < len(full) && full[i] != full[i+1] {
				m := []byte(full)
				m[i], m[i+1] = m[i+1], m[i]
				if Verhoeff(string(m)) {
					t.Fatalf("transposition undetected: %s -> %s", full, m)
				}
			}
		}
	}
}

func TestAadhaar(t *testing.T) {
	body := "23456789012"
	ok := body + string(VerhoeffCheckDigit(body))
	if !Aadhaar(ok) {
		t.Fatalf("%s rejected", ok)
	}
	if Aadhaar("0"+ok[1:]) || Aadhaar("1"+ok[1:]) {
		t.Fatal("first digit must be 2-9")
	}
	if Aadhaar(ok[:11]) || Aadhaar(ok+"0") {
		t.Fatal("length must be 12")
	}
}

func TestSSN(t *testing.T) {
	for _, s := range []string{"123456789", "078051120", "219099999", "001010001", "899999999"} {
		if !SSN(s) {
			t.Errorf("SSN(%s) = false", s)
		}
	}
	for _, s := range []string{"000121234", "666121234", "900121234", "987654321", "123001234", "123450000", "12345678", "12345678a"} {
		if SSN(s) {
			t.Errorf("SSN(%s) = true", s)
		}
	}
}

func TestIBANTableIsSelfChecked(t *testing.T) {
	// Every example either passed mod-97 (and defines its country's length) or was
	// dropped. Report how many were dropped: a high number means mis-transcribed examples.
	dropped := 0
	for _, e := range ibanExamples {
		if !IBANChecksum(e) {
			dropped++
			t.Logf("example %s failed mod-97 and is NOT in the table", e)
		}
	}
	if dropped > 0 {
		t.Fatalf("%d published examples failed mod-97: fix the transcription (the table is only as good as its examples)", dropped)
	}
	if n := IBANCountries(); n < 70 {
		t.Fatalf("only %d countries in the IBAN table", n)
	}
	for c, want := range map[string]int{"GB": 22, "DE": 22, "FR": 27, "NL": 18, "NO": 15, "MT": 31, "SC": 31, "RU": 0} {
		if got := IBANLength(c); got != want {
			t.Errorf("IBANLength(%s) = %d want %d", c, got, want)
		}
	}
}

func TestIBAN(t *testing.T) {
	for _, s := range []string{"GB82WEST12345698765432", "DE89370400440532013000", "FR1420041010050500013M02606", "NO9386011117947", "MT84MALT011000012345MTLCAST001S"} {
		if !IBAN(s) {
			t.Errorf("IBAN(%s) = false", s)
		}
	}
	for _, s := range []string{
		"GB82WEST12345698765433", // bad checksum
		"GB82WEST1234569876543",  // short
		"XX82WEST12345698765432", // unknown country
		"gb82west12345698765432", // lowercase is the caller's concern
		"GB82 WEST 1234 5698 7654 32",
		"", "GB82",
	} {
		if IBAN(s) {
			t.Errorf("IBAN(%q) = true", s)
		}
	}
	// mod-97 guarantees detection of every single-DIGIT substitution where both
	// characters are digits (letter-for-digit swaps are not guaranteed by the standard).
	base := "GB82WEST12345698765432"
	for i := 4; i < len(base); i++ {
		if base[i] < '0' || base[i] > '9' {
			continue
		}
		for c := byte('0'); c <= '9'; c++ {
			if c == base[i] {
				continue
			}
			m := []byte(base)
			m[i] = c
			if IBAN(string(m)) {
				t.Fatalf("single-digit substitution undetected at %d: %s", i, m)
			}
		}
	}
}

func FuzzValidatorsNeverPanic(f *testing.F) {
	for _, s := range []string{"4111111111111111", "GB82WEST12345698765432", "021000021", "2363", "", "x", "00000000000000000000"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = PAN(s)
		_ = ABA(s)
		_ = Verhoeff(s)
		_ = Aadhaar(s)
		_ = SSN(s)
		_ = IBAN(s)
		_, _ = IINRange(s)
	})
}

// FuzzValidatorsVsReference compares each optimized validator with a slow,
// obviously-correct big-integer / table-free reference.
func FuzzValidatorsVsReference(f *testing.F) {
	f.Add("4111111111111111")
	f.Add("GB82WEST12345698765432")
	f.Fuzz(func(t *testing.T, s string) {
		if IBANChecksum(s) != refMod97(s) {
			t.Fatalf("IBAN mod-97 differs from reference for %q", s)
		}
		if Luhn(s) != refLuhn(s) {
			t.Fatalf("Luhn differs from reference for %q", s)
		}
	})
}

// refMod97 does the mod-97 test with explicit big arithmetic on a decimal string.
func refMod97(s string) bool {
	if len(s) < 5 {
		return false
	}
	r := s[4:] + s[:4]
	var dec strings.Builder
	for i := 0; i < len(r); i++ {
		c := r[i]
		switch {
		case c >= '0' && c <= '9':
			dec.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			dec.WriteString(itoa(int(c-'A') + 10))
		default:
			return false
		}
	}
	rem := 0
	for _, ch := range dec.String() {
		rem = (rem*10 + int(ch-'0')) % 97
	}
	return rem == 1
}

func refLuhn(s string) bool {
	if len(s) < 2 {
		return false
	}
	var digits []int
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
		digits = append(digits, int(c-'0'))
	}
	sum := 0
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if (len(digits)-1-i)%2 == 1 {
			d *= 2
			d = d/10 + d%10
		}
		sum += d
	}
	return sum%10 == 0
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
