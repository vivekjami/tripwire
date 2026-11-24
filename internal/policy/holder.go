package policy

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
)

// Holder publishes the current Snapshot. Readers never lock; a request calls
// Load once and uses that Snapshot for its whole life, so a reload never
// changes decisions mid-stream.
type Holder struct {
	p   atomic.Pointer[Snapshot]
	mu  sync.Mutex // serializes publishers
	ver uint32
}

// Load returns the current snapshot (nil before the first Publish).
func (h *Holder) Load() *Snapshot { return h.p.Load() }

// Publish stamps the snapshot with the next monotonically increasing version and
// makes it current.
func (h *Holder) Publish(s *Snapshot) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ver++
	s.Version = h.ver
	h.p.Store(s)
}

// ErrBadSignature means the policy bytes do not match their signature.
var ErrBadSignature = errors.New("policy: signature verification failed")

// VerifySignature checks an ed25519 signature over the policy bytes. A nil
// public key means signature checking is not configured (a documented stub
// until a signing workflow exists): it accepts, and callers should log that.
func VerifySignature(raw, sig []byte, pub ed25519.PublicKey) error {
	if pub == nil {
		return nil
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, raw, sig) {
		return ErrBadSignature
	}
	return nil
}

// Reload reads path (and, when pub is set, path+".sig"), verifies, compiles and
// publishes. On any failure the previous snapshot stays current ("keep
// last-good", ARCHITECTURE §7.4) and the error says why.
func (h *Holder) Reload(path string, tax *Taxonomy, pub ed25519.PublicKey) (Problems, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return nil, err
	}
	if pub != nil {
		sig, err := os.ReadFile(path + ".sig") //nolint:gosec // operator-supplied path
		if err != nil {
			return nil, fmt.Errorf("policy: signature file: %w", err)
		}
		if err := VerifySignature(raw, sig, pub); err != nil {
			return nil, err
		}
	}
	snap, ps := Parse(raw, tax)
	if snap == nil {
		return ps, ps
	}
	h.Publish(snap)
	return ps, nil
}
