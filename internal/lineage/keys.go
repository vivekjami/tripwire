package lineage

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Keyring holds the fingerprint keys (WP4.2, ADR-21). A key for (tenant, epoch) is HKDF-SHA256 over the master
// secret with a random per-(tenant, epoch) salt kept in the keyring file as salt. Retiring an epoch deletes
// its salt: the key can no longer be derived even by someone holding the master secret, so every tag
// fingerprinted under it becomes unlinkable and unverifiable. That is the cryptographic erasure: the stored
// fingerprints stay, and mean nothing.
type Keyring struct {
	master []byte
	path   string

	mu      sync.Mutex
	Salts   map[string]map[uint16][]byte `json:"salts"`   // tenant -> epoch -> salt
	Current map[string]uint16            `json:"current"` // tenant -> epoch used for new tags
}

// Errors.
var (
	ErrRetired = errors.New("lineage: key epoch retired")
	ErrNoKey   = errors.New("lineage: no key for tenant")
)

// OpenKeyring loads (or creates) the keyring file. master must be at least 32 bytes.
func OpenKeyring(master []byte, path string) (*Keyring, error) {
	if len(master) < 32 {
		return nil, errors.New("lineage: master secret must be at least 32 bytes")
	}
	k := &Keyring{master: append([]byte(nil), master...), path: path, Salts: map[string]map[uint16][]byte{}, Current: map[string]uint16{}}
	if path == "" {
		return k, nil
	}
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	switch {
	case err == nil:
		if err := json.Unmarshal(b, k); err != nil {
			return nil, fmt.Errorf("lineage keyring %s: %w", path, err)
		}
		if k.Salts == nil {
			k.Salts = map[string]map[uint16][]byte{}
		}
		if k.Current == nil {
			k.Current = map[string]uint16{}
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	return k, nil
}

func (k *Keyring) saveLocked() error {
	if k.path == "" {
		return nil
	}
	b, err := json.Marshal(struct {
		Salts   map[string]map[uint16][]byte `json:"salts"`
		Current map[string]uint16            `json:"current"`
	}{k.Salts, k.Current})
	if err != nil {
		return err
	}
	tmp := k.path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(k.path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, k.path)
}

// CurrentEpoch returns the epoch new tags of a tenant use, creating epoch 1 on first use.
func (k *Keyring) CurrentEpoch(tenant string) (uint16, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if e, ok := k.Current[tenant]; ok {
		return e, nil
	}
	return k.newEpochLocked(tenant, 1)
}

func (k *Keyring) newEpochLocked(tenant string, epoch uint16) (uint16, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return 0, err
	}
	if k.Salts[tenant] == nil {
		k.Salts[tenant] = map[uint16][]byte{}
	}
	k.Salts[tenant][epoch] = salt
	k.Current[tenant] = epoch
	return epoch, k.saveLocked()
}

// Rotate starts a new epoch for a tenant; old tags keep their epoch and stay matchable until it is retired.
func (k *Keyring) Rotate(tenant string) (uint16, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	cur := k.Current[tenant]
	if cur == 0xFFFF {
		return 0, errors.New("lineage: epoch counter exhausted")
	}
	return k.newEpochLocked(tenant, cur+1)
}

// Retire destroys the salt of an epoch (cryptographic erasure). A retired current epoch is replaced.
func (k *Keyring) Retire(tenant string, epoch uint16) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.Salts[tenant][epoch]; !ok {
		return ErrRetired
	}
	for i := range k.Salts[tenant][epoch] { // best effort zeroisation of the in-memory copy
		k.Salts[tenant][epoch][i] = 0
	}
	delete(k.Salts[tenant], epoch)
	if k.Current[tenant] == epoch {
		if _, err := k.newEpochLocked(tenant, epoch+1); err != nil {
			return err
		}
		return nil
	}
	return k.saveLocked()
}

// Key derives the fingerprint key of (tenant, epoch).
func (k *Keyring) Key(tenant string, epoch uint16) ([]byte, error) {
	k.mu.Lock()
	salt, ok := k.Salts[tenant][epoch]
	k.mu.Unlock()
	if !ok {
		return nil, ErrRetired
	}
	return hkdf.Key(sha256.New, k.master, salt, fmt.Sprintf("tripwire lineage v1 tenant=%s epoch=%d", tenant, epoch), 32)
}

// Epochs lists the live epochs of a tenant.
func (k *Keyring) Epochs(tenant string) []uint16 {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []uint16
	for e := range k.Salts[tenant] {
		out = append(out, e)
	}
	return out
}
