// Package vault is the tokenization vault (WP3.6, ADR-14): a reversible, session-scoped replacement
// of a sensitive value by an opaque token, so a model can refer to a value it never sees and an
// authorized tool can still receive the real one.
//
// Token: "tw_" + 2-letter class code + "_" + 12 letters derived from HMAC-SHA256(sessionKey, class | value).
// It is ASCII, letters and underscores only (so it contains no digit run and matches no detector), is
// deterministic within a session (same value, same token) and unlinkable across sessions (a session key
// is derived per tenant and session). The value is kept as AES-256-GCM under a per-tenant data key with
// the tenant, session and class bound as additional data; entries expire and are zeroed.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Errors.
var (
	ErrUnavailable = errors.New("vault: unavailable")
	ErrFull        = errors.New("vault: session or global capacity reached")
	ErrUnknown     = errors.New("vault: unknown token")
	ErrSession     = errors.New("vault: token belongs to another session or tenant")
)

const (
	shardCount = 32
	idLen      = 12
	letters    = "abcdefghijklmnopqrstuvwxyz"
	// Prefix starts every token; detokenization scans outbound data for it.
	Prefix = "tw_"
)

// classCodes are fixed two-letter codes (no keyword a detector looks for).
var classCodes = map[string]string{
	"PCI.PAN": "kp", "PCI.CVV": "kc", "PCI.EXPIRY": "ke", "FIN.IBAN": "fb", "FIN.US_ROUTING": "fr",
	"GOV.US_SSN": "gs", "GOV.IN_AADHAAR": "ga", "GOV.IN_PAN": "gp", "PII.CONTACT.EMAIL": "pe",
	"PII.CONTACT.PHONE": "pt", "PII.NAME": "pn", "PII.ADDRESS": "pa", "PII.ORG": "po", "CUSTOM.DICT": "cd",
}

func classCode(class string) string {
	if c, ok := classCodes[class]; ok {
		return c
	}
	return "xx"
}

// Options configure a vault.
type Options struct {
	TTL           time.Duration // entry lifetime (default 1h)
	MaxPerSession int           // entries per (tenant, session) (default 4096)
	MaxTotal      int           // entries overall (default 1,000,000)
	Now           func() time.Time
}

type entry struct {
	tenant, session, class string
	nonce                  [12]byte
	ct                     []byte
	expires                time.Time
}

type shard struct {
	mu sync.Mutex
	m  map[string]*entry
}

// Vault is safe for concurrent use.
type Vault struct {
	master []byte
	opt    Options
	shards [shardCount]shard
	total  atomic.Int64
	down   atomic.Bool

	mu       sync.Mutex
	perSess  map[string]int // tenant|session -> entries
	dekCache sync.Map       // tenant -> cipher.AEAD

	// counters (exported through Stats)
	unknown, fallback, issued, revealed atomic.Int64
}

// New returns a vault keyed by a master secret of at least 32 bytes.
func New(master []byte, opt Options) (*Vault, error) {
	if len(master) < 32 {
		return nil, errors.New("vault: master key must be at least 32 bytes")
	}
	if opt.TTL <= 0 {
		opt.TTL = time.Hour
	}
	if opt.MaxPerSession <= 0 {
		opt.MaxPerSession = 4096
	}
	if opt.MaxTotal <= 0 {
		opt.MaxTotal = 1_000_000
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	v := &Vault{master: append([]byte(nil), master...), opt: opt, perSess: map[string]int{}}
	for i := range v.shards {
		v.shards[i].m = map[string]*entry{}
	}
	return v, nil
}

// SetDown simulates (or reports) an outage: while down, Tokenize fails and the caller falls back to
// redaction. It is never a path to letting the value through.
func (v *Vault) SetDown(down bool) { v.down.Store(down) }

func (v *Vault) mac(label string, parts ...string) []byte {
	h := hmac.New(sha256.New, v.master)
	h.Write([]byte(label))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return h.Sum(nil)
}

func (v *Vault) aead(tenant string) cipher.AEAD {
	if a, ok := v.dekCache.Load(tenant); ok {
		return a.(cipher.AEAD)
	}
	blk, _ := aes.NewCipher(v.mac("dek", tenant))
	g, _ := cipher.NewGCM(blk)
	v.dekCache.Store(tenant, g)
	return g
}

func (v *Vault) shardOf(token string) *shard {
	h := uint32(2166136261)
	for i := 0; i < len(token); i++ {
		h ^= uint32(token[i])
		h *= 16777619
	}
	return &v.shards[h%shardCount]
}

// Tokenize stores value and returns its token. The same (tenant, session, class, value) always gives
// the same token. It fails with ErrUnavailable or ErrFull; callers then redact.
func (v *Vault) Tokenize(tenant, session, class string, value []byte) (string, error) {
	if v.down.Load() {
		v.fallback.Add(1)
		return "", ErrUnavailable
	}
	sk := v.mac("session", tenant, session)
	h := hmac.New(sha256.New, sk)
	h.Write([]byte(class))
	h.Write([]byte{0})
	h.Write(value)
	sum := h.Sum(nil)
	var id [idLen]byte
	for i := range id {
		id[i] = letters[int(sum[i])*len(letters)/256]
	}
	tok := Prefix + classCode(class) + "_" + string(id[:])
	sh := v.shardOf(tok)
	sh.mu.Lock()
	if e, ok := sh.m[tok]; ok && e.tenant == tenant && e.session == session && e.class == class {
		e.expires = v.opt.Now().Add(v.opt.TTL) // a repeated value keeps its token alive
		sh.mu.Unlock()
		return tok, nil
	}
	sh.mu.Unlock()
	key := tenant + "|" + session
	v.mu.Lock()
	if v.perSess[key] >= v.opt.MaxPerSession || int(v.total.Load()) >= v.opt.MaxTotal {
		v.mu.Unlock()
		v.fallback.Add(1)
		return "", ErrFull
	}
	v.perSess[key]++
	v.mu.Unlock()
	e := &entry{tenant: tenant, session: session, class: class, expires: v.opt.Now().Add(v.opt.TTL)}
	if _, err := io.ReadFull(rand.Reader, e.nonce[:]); err != nil {
		v.release(key)
		v.fallback.Add(1)
		return "", ErrUnavailable
	}
	e.ct = v.aead(tenant).Seal(nil, e.nonce[:], value, aad(tenant, session, class))
	sh.mu.Lock()
	sh.m[tok] = e
	sh.mu.Unlock()
	v.total.Add(1)
	v.issued.Add(1)
	return tok, nil
}

func aad(tenant, session, class string) []byte {
	return []byte(tenant + "\x00" + session + "\x00" + class)
}

func (v *Vault) release(key string) {
	v.mu.Lock()
	if v.perSess[key] > 0 {
		v.perSess[key]--
		if v.perSess[key] == 0 {
			delete(v.perSess, key)
		}
	}
	v.mu.Unlock()
}

// Detokenize returns the value and class of a token for the given tenant and session. A token from
// another session or tenant, an expired one, or an unknown one fails; unknown tokens are counted (a
// spike is an enumeration or injection signal).
func (v *Vault) Detokenize(tenant, session, token string) (value []byte, class string, err error) {
	sh := v.shardOf(token)
	sh.mu.Lock()
	e, ok := sh.m[token]
	if ok && !v.opt.Now().Before(e.expires) {
		v.evictLocked(sh, token, e)
		ok = false
	}
	sh.mu.Unlock()
	if !ok {
		v.unknown.Add(1)
		return nil, "", ErrUnknown
	}
	if e.tenant != tenant || e.session != session {
		v.unknown.Add(1)
		return nil, "", ErrSession
	}
	pt, derr := v.aead(tenant).Open(nil, e.nonce[:], e.ct, aad(tenant, session, e.class))
	if derr != nil {
		v.unknown.Add(1)
		return nil, "", ErrUnknown
	}
	v.revealed.Add(1)
	return pt, e.class, nil
}

// Class returns the class of a token for this tenant and session without decrypting the value, so a
// caller can check authorization before anything is revealed.
func (v *Vault) Class(tenant, session, token string) (string, error) {
	sh := v.shardOf(token)
	sh.mu.Lock()
	e, ok := sh.m[token]
	if ok && !v.opt.Now().Before(e.expires) {
		v.evictLocked(sh, token, e)
		ok = false
	}
	sh.mu.Unlock()
	if !ok {
		v.unknown.Add(1)
		return "", ErrUnknown
	}
	if e.tenant != tenant || e.session != session {
		v.unknown.Add(1)
		return "", ErrSession
	}
	return e.class, nil
}

func (v *Vault) evictLocked(sh *shard, token string, e *entry) {
	for i := range e.ct {
		e.ct[i] = 0
	}
	delete(sh.m, token)
	v.total.Add(-1)
	v.release(e.tenant + "|" + e.session)
}

// Sweep removes expired entries (zeroing them) and returns how many were removed.
func (v *Vault) Sweep() int {
	now, n := v.opt.Now(), 0
	for i := range v.shards {
		sh := &v.shards[i]
		sh.mu.Lock()
		for tok, e := range sh.m {
			if !now.Before(e.expires) {
				v.evictLocked(sh, tok, e)
				n++
			}
		}
		sh.mu.Unlock()
	}
	return n
}

// Forget removes every entry of a session (zeroing them).
func (v *Vault) Forget(tenant, session string) int {
	n := 0
	for i := range v.shards {
		sh := &v.shards[i]
		sh.mu.Lock()
		for tok, e := range sh.m {
			if e.tenant == tenant && e.session == session {
				v.evictLocked(sh, tok, e)
				n++
			}
		}
		sh.mu.Unlock()
	}
	return n
}

// Stats are the vault's counters.
type Stats struct {
	Entries, Issued, Revealed, Unknown, Fallback int64
}

// Stats returns a snapshot of the counters.
func (v *Vault) Stats() Stats {
	return Stats{Entries: v.total.Load(), Issued: v.issued.Load(), Revealed: v.revealed.Load(), Unknown: v.unknown.Load(), Fallback: v.fallback.Load()}
}

// Find returns every token in s as [start,end) offsets. A token is Prefix, two letters, '_', then 12
// lower-case letters, and must not be glued to a letter or digit on either side.
func Find(s []byte) [][2]int {
	var out [][2]int
	const n = len(Prefix) + 2 + 1 + idLen
	for i := 0; i+n <= len(s); i++ {
		if s[i] != 't' || string(s[i:i+len(Prefix)]) != Prefix {
			continue
		}
		if i > 0 && isWordByte(s[i-1]) {
			continue
		}
		j := i + len(Prefix)
		if !isLower(s[j]) || !isLower(s[j+1]) || s[j+2] != '_' {
			continue
		}
		ok := true
		for k := j + 3; k < i+n; k++ {
			if !isLower(s[k]) {
				ok = false
				break
			}
		}
		if !ok || i+n < len(s) && isWordByte(s[i+n]) {
			continue
		}
		out = append(out, [2]int{i, i + n})
		i += n - 1
	}
	return out
}

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isWordByte(c byte) bool {
	return isLower(c) || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// IsToken reports whether s is exactly one token.
func IsToken(s string) bool {
	f := Find([]byte(s))
	return len(f) == 1 && f[0][0] == 0 && f[0][1] == len(s) && strings.HasPrefix(s, Prefix)
}
