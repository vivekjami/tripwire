package validate

import "strings"

// ---- Card networks (IIN / BIN ranges) ------------------------------------------

// Network is a payment card network recognised by IINRange.
type Network string

// Networks. The ranges below are the publicly documented issuer ranges; they
// intentionally cover the major networks and err on the side of recognising a
// number as a card (a missed card is a leak; an extra match costs a redaction
// that policy can downgrade by confidence).
const (
	NetVisa       Network = "visa"
	NetMastercard Network = "mastercard"
	NetAmex       Network = "amex"
	NetDiscover   Network = "discover"
	NetJCB        Network = "jcb"
	NetDiners     Network = "diners"
	NetUnionPay   Network = "unionpay"
	NetMaestro    Network = "maestro"
	NetNone       Network = ""
)

func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// IINRange classifies a digit string (13-19 digits) by issuer range and checks
// that its length is legal for that network. It does NOT check Luhn.
func IINRange(d string) (Network, bool) {
	n := len(d)
	if n < 13 || n > 19 {
		return NetNone, false
	}
	for i := 0; i < n; i++ {
		if d[i] < '0' || d[i] > '9' {
			return NetNone, false
		}
	}
	p2, p3, p4, p6 := atoi(d[:2]), atoi(d[:3]), atoi(d[:4]), atoi(d[:6])
	switch {
	case d[0] == '4': // Visa
		return NetVisa, n == 13 || n == 16 || n == 19
	case p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720: // Mastercard
		return NetMastercard, n == 16
	case p2 == 34 || p2 == 37: // American Express
		return NetAmex, n == 15
	case p4 == 6011, p3 >= 644 && p3 <= 649, p2 == 65, p6 >= 622126 && p6 <= 622925: // Discover
		return NetDiscover, n >= 16 && n <= 19
	case p4 >= 3528 && p4 <= 3589: // JCB
		return NetJCB, n >= 16 && n <= 19
	case p3 >= 300 && p3 <= 305, p2 == 36, p2 == 38, p2 == 39: // Diners Club
		return NetDiners, n >= 14 && n <= 19
	case p2 == 62: // UnionPay
		return NetUnionPay, n >= 16 && n <= 19
	case p2 == 50, p2 >= 56 && p2 <= 69: // Maestro and other 5x/6x ranges
		return NetMaestro, n >= 12 && n <= 19
	}
	return NetNone, false
}

// PAN reports whether d (digits only) is a plausible payment card number:
// legal issuer range and length, and a valid Luhn checksum.
func PAN(d string) bool {
	if _, ok := IINRange(d); !ok {
		return false
	}
	return Luhn(d)
}

// ---- ABA routing numbers --------------------------------------------------------

// ABA reports whether d is nine digits satisfying the 3-7-1 weighted checksum
// (3(d1+d4+d7) + 7(d2+d5+d8) + (d3+d6+d9) ≡ 0 mod 10).
func ABA(d string) bool {
	if len(d) != 9 {
		return false
	}
	w := [9]int{3, 7, 1, 3, 7, 1, 3, 7, 1}
	sum := 0
	for i := 0; i < 9; i++ {
		if d[i] < '0' || d[i] > '9' {
			return false
		}
		sum += w[i] * int(d[i]-'0')
	}
	return sum%10 == 0
}

// ---- Verhoeff (Aadhaar) ---------------------------------------------------------

var verhoeffD = [10][10]byte{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
	{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
	{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
	{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
	{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
	{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
	{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
	{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
	{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
	{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
}

var verhoeffP = [8][10]byte{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
	{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
	{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
	{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
	{9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
	{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
	{2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
	{7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
}

var verhoeffInv = [10]byte{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}

// Verhoeff reports whether d (digits only, check digit last) is Verhoeff-valid.
func Verhoeff(d string) bool {
	if len(d) < 2 {
		return false
	}
	var c byte
	for i := 0; i < len(d); i++ {
		ch := d[len(d)-1-i]
		if ch < '0' || ch > '9' {
			return false
		}
		c = verhoeffD[c][verhoeffP[i%8][ch-'0']]
	}
	return c == 0
}

// VerhoeffCheckDigit returns the digit that makes prefix+digit Verhoeff-valid.
func VerhoeffCheckDigit(prefix string) byte {
	var c byte
	for i := 0; i < len(prefix); i++ {
		ch := prefix[len(prefix)-1-i]
		c = verhoeffD[c][verhoeffP[(i+1)%8][ch-'0']]
	}
	return '0' + verhoeffInv[c]
}

// Aadhaar reports whether d is a plausible Aadhaar number: 12 digits, first
// digit 2-9, Verhoeff-valid.
func Aadhaar(d string) bool {
	return len(d) == 12 && d[0] >= '2' && d[0] <= '9' && Verhoeff(d)
}

// ---- US Social Security Numbers -------------------------------------------------

// SSN reports whether d (nine digits) satisfies the structural rules for an
// issuable SSN: area not 000, 666 or 900-999; group not 00; serial not 0000.
func SSN(d string) bool {
	if len(d) != 9 {
		return false
	}
	for i := 0; i < 9; i++ {
		if d[i] < '0' || d[i] > '9' {
			return false
		}
	}
	area, group, serial := d[:3], d[3:5], d[5:]
	if area == "000" || area == "666" || area[0] == '9' {
		return false
	}
	return group != "00" && serial != "0000"
}

// ---- IBAN -----------------------------------------------------------------------

// ibanExamples are published example IBANs (registry / national banking
// associations' documentation). The per-country length table is DERIVED from
// them, and a country is kept only if its example passes ISO 7064 mod-97
// (TestIBANTableDerivedFromChecksummedExamples), so a mis-remembered example
// cannot silently put a wrong length in the table.
var ibanExamples = []string{
	"AD1200012030200359100100", "AE070331234567890123456", "AL47212110090000000235698741", "AT611904300234573201",
	"AZ21NABZ00000000137010001944", "BA391290079401028494", "BE68539007547034", "BG80BNBG96611020345678",
	"BH67BMAG00001299123456", "BR1800360305000010009795493C1", "BY13NBRB3600900000002Z00AB00", "CH9300762011623852957",
	"CR05015202001026284066", "CY17002001280000001200527600", "CZ6508000000192000145399", "DE89370400440532013000",
	"DK5000400440116243", "DO28BAGR00000001212453611324", "EE382200221020145685", "EG380019000500000000263180002",
	"ES9121000418450200051332", "FI2112345600000785", "FO6264600001631634", "FR1420041010050500013M02606",
	"GB82WEST12345698765432", "GE29NB0000000101904917", "GI75NWBK000000007099453", "GL8964710001000206",
	"GR1601101250000000012300695", "GT82TRAJ01020000001210029690", "HR1210010051863000160", "HU42117730161111101800000000",
	"IE29AIBK93115212345678", "IL620108000000099999999", "IQ98NBIQ850123456789012", "IS140159260076545510730339",
	"IT60X0542811101000000123456", "JO94CBJO0010000000000131000302", "KW81CBKU0000000000001234560101", "KZ86125KZT5004100100",
	"LB62099900000001001901229114", "LC55HEMM000100010012001200023015", "LI21088100002324013AA", "LT121000011101001000",
	"LU280019400644750000", "LV80BANK0000435195001", "LY83002048000020100120361", "MC5811222000010123456789030",
	"MD24AG000225100013104168", "ME25505000012345678951", "MK07250120000058984", "MR1300020001010000123456753",
	"MT84MALT011000012345MTLCAST001S", "MU17BOMM0101101030300200000MUR", "NL91ABNA0417164300", "NO9386011117947",
	"PK36SCBL0000001123456702", "PL61109010140000071219812874", "PS92PALS000000000400123456702", "PT50000201231234567890154",
	"QA58DOHB00001234567890ABCDEFG", "RO49AAAA1B31007593840000", "RS35260005601001611379", "SA0380000000608010167519",
	"SC18SSCB11010000000000001497USD", "SE4550000000058398257466", "SI56263300012039086", "SK3112000000198742637541",
	"SM86U0322509800000000270100", "ST68000100010051845310112", "SV62CENR00000000000000700025", "TL380080012345678910157",
	"TN5910006035183598478831", "TR330006100519786457841326", "UA213223130000026007233566001", "VA59001123000012345678",
	"VG96VPVG0000012345678901", "XK051212012345678906",
}

var ibanLen = func() map[string]int {
	m := make(map[string]int, len(ibanExamples))
	for _, e := range ibanExamples {
		if len(e) >= 4 && IBANChecksum(e) {
			m[e[:2]] = len(e)
		}
	}
	return m
}()

// IBANLength returns the registered IBAN length for a country (0 if unknown).
func IBANLength(country string) int { return ibanLen[country] }

// IBANCountries returns the number of countries in the length table.
func IBANCountries() int { return len(ibanLen) }

// IBANChecksum reports whether s (letters and digits, no spaces) passes the
// ISO 7064 mod-97-10 check: move the first four characters to the end, map
// letters to 10-35, and the resulting number mod 97 must be 1.
func IBANChecksum(s string) bool {
	if len(s) < 5 {
		return false
	}
	s = s[4:] + s[:4]
	rem := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// IBAN reports whether s (uppercase letters and digits, no separators) is a
// well-formed IBAN: known country, exact registered length, digits in the check
// positions, and a valid mod-97 checksum.
func IBAN(s string) bool {
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	if s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' || s[2] < '0' || s[2] > '9' || s[3] < '0' || s[3] > '9' {
		return false
	}
	want := IBANLength(s[:2])
	if want == 0 || len(s) != want {
		return false
	}
	return IBANChecksum(s)
}

// StripSpaces removes ASCII spaces (IBANs are printed in groups of four).
func StripSpaces(s string) string { return strings.ReplaceAll(s, " ", "") }
