package lineage

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"strings"
)

// Linkability says how far a fingerprint can be matched (ARCHITECTURE section 10.2).
type Linkability uint8

// Linkability modes.
const (
	LinkTenant  Linkability = iota // the same value gets the same tag in every session of the tenant
	LinkSession                    // the same value gets a different tag in every session
)

// Normalize reduces a detected value to the form that is fingerprinted, so formatting differences
// ("4111 1111 1111 1111", "4111-1111-1111-1111") give one tag.
func Normalize(class string, raw []byte) []byte {
	switch class {
	case "PCI.PAN", "PCI.CVV", "GOV.US_SSN", "GOV.IN_AADHAAR", "FIN.US_ROUTING":
		out := make([]byte, 0, len(raw))
		for _, c := range raw {
			if c >= '0' && c <= '9' {
				out = append(out, c)
			}
		}
		return out
	case "FIN.IBAN", "GOV.IN_PAN":
		out := make([]byte, 0, len(raw))
		for _, c := range bytes.ToUpper(raw) {
			if c != ' ' && c != '-' {
				out = append(out, c)
			}
		}
		return out
	case "PII.CONTACT.EMAIL":
		return bytes.ToLower(bytes.TrimSpace(raw))
	case "PII.CONTACT.PHONE":
		out := make([]byte, 0, len(raw))
		for i, c := range raw {
			if c >= '0' && c <= '9' || c == '+' && i == 0 {
				out = append(out, c)
			}
		}
		return out
	case "PII.NAME", "PII.ADDRESS", "PII.ORG", "CUSTOM.DICT":
		return []byte(strings.Join(strings.Fields(strings.ToLower(string(raw))), " "))
	}
	return raw
}

// Tagger fingerprints values. A fingerprint is HMAC-SHA256 over class and normalized value under the
// tenant's epoch key (and, in session mode, the session id), cut to 16 bytes. It reveals nothing without
// the key and, with it, only confirms a guess: low-entropy classes (a 3-digit CVV) are deliberately not
// tagged.
type Tagger struct {
	Keys *Keyring
	// Mode per class; classes not listed use Default.
	Mode    map[string]Linkability
	Default Linkability
	// MinDigits skips classes whose normalized value is too short to be worth a tag (default: CVV and
	// expiry are never tagged).
	NoTag map[string]bool
}

// DefaultNoTag lists classes that are never fingerprinted: their value space is too small, so a
// fingerprint would be a lookup table rather than a protection.
var DefaultNoTag = map[string]bool{"PCI.CVV": true, "PCI.EXPIRY": true}

// Fingerprint returns the tag id, the epoch used, and whether the class is tagged at all.
func (t *Tagger) Fingerprint(tenant, session, class string, raw []byte) (tag [16]byte, epoch uint16, ok bool, err error) {
	noTag := t.NoTag
	if noTag == nil {
		noTag = DefaultNoTag
	}
	if noTag[class] {
		return tag, 0, false, nil
	}
	epoch, err = t.Keys.CurrentEpoch(tenant)
	if err != nil {
		return tag, 0, false, err
	}
	tag, err = t.FingerprintAt(tenant, session, class, raw, epoch)
	return tag, epoch, err == nil, err
}

// FingerprintAt fingerprints under a given epoch (used to look up older tags).
func (t *Tagger) FingerprintAt(tenant, session, class string, raw []byte, epoch uint16) ([16]byte, error) {
	var tag [16]byte
	key, err := t.Keys.Key(tenant, epoch)
	if err != nil {
		return tag, err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(class))
	m.Write([]byte{0})
	mode, ok := t.Mode[class]
	if !ok {
		mode = t.Default
	}
	if mode == LinkSession {
		m.Write([]byte(session))
		m.Write([]byte{0})
	}
	m.Write(Normalize(class, raw))
	copy(tag[:], m.Sum(nil))
	return tag, nil
}
