// Package vault encrypts secrets at rest. A random data key (DEK) encrypts
// every secret; the DEK itself is wrapped by a key derived from the master
// passphrase with Argon2id. The DEK only ever exists in memory while unlocked.
package vault

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"cotta/internal/store"
)

var (
	ErrLocked          = errors.New("vault is locked")
	ErrWrongPassphrase = errors.New("wrong passphrase")
	ErrAlreadySetUp    = errors.New("vault already set up")
	ErrNotSetUp        = errors.New("vault not set up")
	ErrWeakPassphrase  = errors.New("passphrase must be at least 8 characters")
)

const settingKey = "vault"

type header struct {
	V       int    `json:"v"`
	Salt    []byte `json:"salt"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"` // KiB
	Threads uint8  `json:"threads"`
	Wrapped []byte `json:"wrapped"` // nonce || AEAD(DEK)
}

type Vault struct {
	st   *store.Store
	opMu sync.Mutex   // serializes Setup, Unlock, Lock and ChangePassphrase
	mu   sync.RWMutex // protects dek for Encrypt, Decrypt and Unlocked
	dek  []byte
}

func New(st *store.Store) *Vault { return &Vault{st: st} }

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (v *Vault) Initialized() (bool, error) {
	_, err := v.st.GetSetting(settingKey)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func (v *Vault) Unlocked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.dek != nil
}

func kek(pass string, h *header) []byte {
	return argon2.IDKey([]byte(pass), h.Salt, h.Time, h.Memory, h.Threads, chacha20poly1305.KeySize)
}

func wrapDEK(pass string, dek []byte) ([]byte, error) {
	h := &header{V: 1, Salt: make([]byte, 16), Time: 3, Memory: 64 * 1024, Threads: 4}
	if _, err := rand.Read(h.Salt); err != nil {
		return nil, err
	}
	k := kek(pass, h)
	defer zero(k)
	wrapped, err := seal(k, "cotta/dek", dek)
	if err != nil {
		return nil, err
	}
	h.Wrapped = wrapped
	return json.Marshal(h)
}

func unwrapDEK(pass string, raw []byte) ([]byte, error) {
	var h header
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, err
	}
	k := kek(pass, &h)
	defer zero(k)
	dek, err := open(k, "cotta/dek", h.Wrapped)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	return dek, nil
}

// Setup creates the vault with a fresh data key and leaves it unlocked.
func (v *Vault) Setup(pass string) error {
	if len(pass) < 8 {
		return ErrWeakPassphrase
	}
	v.opMu.Lock()
	defer v.opMu.Unlock()
	if _, err := v.st.GetSetting(settingKey); err == nil {
		return ErrAlreadySetUp
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	dek := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(dek); err != nil {
		return err
	}
	raw, err := wrapDEK(pass, dek)
	if err != nil {
		zero(dek)
		return err
	}
	if err := v.st.SetSetting(settingKey, raw); err != nil {
		zero(dek)
		return err
	}
	v.mu.Lock()
	v.dek = dek
	v.mu.Unlock()
	return nil
}

// Unlock verifies the passphrase and loads the data key into memory. It is
// also the passphrase check for signing in while already unlocked.
func (v *Vault) Unlock(pass string) error {
	v.opMu.Lock()
	defer v.opMu.Unlock()
	raw, err := v.st.GetSetting(settingKey)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotSetUp
	}
	if err != nil {
		return err
	}
	dek, err := unwrapDEK(pass, raw)
	if err != nil {
		return err
	}
	v.mu.Lock()
	zero(v.dek)
	v.dek = dek
	v.mu.Unlock()
	return nil
}

// ChangePassphrase re-wraps the existing data key under next with a fresh salt
// and nonce, without re-encrypting stored secrets or changing in-memory state.
// If anything fails, the stored header and memory are left untouched.
func (v *Vault) ChangePassphrase(current, next string) error {
	if len(next) < 8 {
		return ErrWeakPassphrase
	}
	v.opMu.Lock()
	defer v.opMu.Unlock()
	raw, err := v.st.GetSetting(settingKey)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotSetUp
	}
	if err != nil {
		return err
	}
	dek, err := unwrapDEK(current, raw)
	if err != nil {
		return err
	}
	defer zero(dek)
	newRaw, err := wrapDEK(next, dek)
	if err != nil {
		return err
	}
	return v.st.SetSetting(settingKey, newRaw)
}

// Lock drops the data key from memory.
func (v *Vault) Lock() {
	v.opMu.Lock()
	defer v.opMu.Unlock()
	v.mu.Lock()
	zero(v.dek)
	v.dek = nil
	v.mu.Unlock()
}

// Encrypt seals plaintext. purpose is bound as associated data so a blob
// cannot be swapped between columns.
func (v *Vault) Encrypt(purpose string, plain []byte) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.dek == nil {
		return nil, ErrLocked
	}
	return seal(v.dek, purpose, plain)
}

func (v *Vault) Decrypt(purpose string, blob []byte) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.dek == nil {
		return nil, ErrLocked
	}
	return open(v.dek, purpose, blob)
}

func seal(key []byte, aad string, plain []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plain)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plain, []byte(aad)), nil
}

func open(key []byte, aad string, blob []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < aead.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	return aead.Open(nil, blob[:aead.NonceSize()], blob[aead.NonceSize():], []byte(aad))
}
