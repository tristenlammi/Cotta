package vault

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	_ "modernc.org/sqlite"

	"cotta/internal/store"
)

func TestVaultLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	v := New(st)
	if _, err := v.Encrypt("p", []byte("x")); !errors.Is(err, ErrLocked) {
		t.Fatalf("encrypt before setup: %v", err)
	}
	if err := v.Setup("hunter2hunter2"); err != nil {
		t.Fatal(err)
	}
	if err := v.Setup("another-passphrase"); !errors.Is(err, ErrAlreadySetUp) {
		t.Fatalf("second setup: %v", err)
	}
	blob, err := v.Encrypt("host-password", []byte("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("s3cret")) {
		t.Fatal("ciphertext contains the plaintext")
	}
	if _, err := v.Decrypt("key-private", blob); err == nil {
		t.Fatal("a blob decrypted under the wrong purpose")
	}

	// Reopen as after a container restart: locked until the passphrase returns.
	st.Close()
	st, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v = New(st)
	if v.Unlocked() {
		t.Fatal("vault unlocked after restart")
	}
	if err := v.Unlock("wrong passphrase"); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if err := v.Unlock("hunter2hunter2"); err != nil {
		t.Fatal(err)
	}
	plain, err := v.Decrypt("host-password", blob)
	if err != nil || string(plain) != "s3cret" {
		t.Fatalf("decrypt after restart: %q %v", plain, err)
	}
	v.Lock()
	if _, err := v.Decrypt("host-password", blob); !errors.Is(err, ErrLocked) {
		t.Fatalf("decrypt while locked: %v", err)
	}
}

func TestChangePassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v := New(st)

	if err := v.ChangePassphrase("old-passphrase", "new-passphrase"); !errors.Is(err, ErrNotSetUp) {
		t.Fatalf("before setup: got %v, want ErrNotSetUp", err)
	}
	if err := v.Setup("old-passphrase"); err != nil {
		t.Fatal(err)
	}

	pwBlob, err := v.Encrypt("host-password", []byte("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	keyBlob, err := v.Encrypt("key-private", []byte("PRIVATE KEY"))
	if err != nil {
		t.Fatal(err)
	}
	beforeRaw, err := st.GetSetting(settingKey)
	if err != nil {
		t.Fatal(err)
	}
	var beforeH header
	if err := json.Unmarshal(beforeRaw, &beforeH); err != nil {
		t.Fatal(err)
	}

	if err := v.ChangePassphrase("old-passphrase", "short"); !errors.Is(err, ErrWeakPassphrase) {
		t.Fatalf("too short: got %v, want ErrWeakPassphrase", err)
	}
	if err := v.ChangePassphrase("wrong-passphrase", "new-passphrase"); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong current: got %v, want ErrWrongPassphrase", err)
	}
	if err := v.ChangePassphrase("old-passphrase", "new-passphrase"); err != nil {
		t.Fatalf("change passphrase: %v", err)
	}

	afterRaw, err := st.GetSetting(settingKey)
	if err != nil {
		t.Fatal(err)
	}
	var afterH header
	if err := json.Unmarshal(afterRaw, &afterH); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(beforeH.Salt, afterH.Salt) {
		t.Error("salt was reused when wrapping DEK under new passphrase")
	}
	if bytes.Equal(beforeH.Wrapped[:24], afterH.Wrapped[:24]) {
		t.Error("nonce was reused when wrapping DEK under new passphrase")
	}

	// Secrets still decrypt in memory without re-encryption.
	if plain, err := v.Decrypt("host-password", pwBlob); err != nil || string(plain) != "s3cret" {
		t.Fatalf("decrypt after change: %q %v", plain, err)
	}

	// After a restart (a fresh Vault on the same store), only the new passphrase works.
	v2 := New(st)
	if err := v2.Unlock("old-passphrase"); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("old passphrase after change: got %v, want ErrWrongPassphrase", err)
	}
	if err := v2.Unlock("new-passphrase"); err != nil {
		t.Fatalf("new passphrase after restart: %v", err)
	}
	if plain, err := v2.Decrypt("host-password", pwBlob); err != nil || string(plain) != "s3cret" {
		t.Fatalf("decrypt password after restart: %q %v", plain, err)
	}
	if plain, err := v2.Decrypt("key-private", keyBlob); err != nil || string(plain) != "PRIVATE KEY" {
		t.Fatalf("decrypt key after restart: %q %v", plain, err)
	}
}

func TestChangePassphraseFailedStoreWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v := New(st)
	if err := v.Setup("old-passphrase"); err != nil {
		t.Fatal(err)
	}
	blob, err := v.Encrypt("host-password", []byte("keep-working"))
	if err != nil {
		t.Fatal(err)
	}

	// Cause SetSetting's ON CONFLICT DO UPDATE to fail while GetSetting still works.
	rawDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`CREATE TRIGGER fail_vault_update BEFORE UPDATE ON settings BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}

	if err := v.ChangePassphrase("old-passphrase", "new-passphrase"); err == nil {
		t.Fatal("expected ChangePassphrase to fail when store write fails")
	}

	// Memory is unchanged and secrets still decrypt.
	if !v.Unlocked() {
		t.Fatal("vault was locked after failed ChangePassphrase")
	}
	if plain, err := v.Decrypt("host-password", blob); err != nil || string(plain) != "keep-working" {
		t.Fatalf("decrypt after failed write: %q %v", plain, err)
	}

	// Stored header still belongs to the old passphrase.
	v2 := New(st)
	if err := v2.Unlock("new-passphrase"); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("new passphrase after failed write: got %v, want ErrWrongPassphrase", err)
	}
	if err := v2.Unlock("old-passphrase"); err != nil {
		t.Fatalf("old passphrase after failed write: %v", err)
	}
	if plain, err := v2.Decrypt("host-password", blob); err != nil || string(plain) != "keep-working" {
		t.Fatalf("decrypt with reopened vault: %q %v", plain, err)
	}
}

func TestChangePassphraseConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v := New(st)
	if err := v.Setup("pass-initial-1"); err != nil {
		t.Fatal(err)
	}
	blob, err := v.Encrypt("host-password", []byte("still-here"))
	if err != nil {
		t.Fatal(err)
	}

	// Compete two changes from pass-initial-1 alongside concurrent unlocks.
	var winsA, winsB atomic.Int32
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		if err := v.ChangePassphrase("pass-initial-1", "pass-winner-A"); err == nil {
			winsA.Add(1)
		} else if !errors.Is(err, ErrWrongPassphrase) {
			t.Errorf("change A unexpected error: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := v.ChangePassphrase("pass-initial-1", "pass-winner-B"); err == nil {
			winsB.Add(1)
		} else if !errors.Is(err, ErrWrongPassphrase) {
			t.Errorf("change B unexpected error: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		for range 3 {
			if err := v.Unlock("pass-initial-1"); err != nil && !errors.Is(err, ErrWrongPassphrase) {
				t.Errorf("unlock old unexpected error: %v", err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 3 {
			if err := v.Unlock("pass-winner-A"); err != nil && !errors.Is(err, ErrWrongPassphrase) {
				t.Errorf("unlock A unexpected error: %v", err)
			}
		}
	}()
	wg.Wait()

	if winsA.Load()+winsB.Load() != 1 {
		t.Fatalf("competing changes: winsA=%d winsB=%d, want exactly 1 winner", winsA.Load(), winsB.Load())
	}
	winner, loser := "pass-winner-A", "pass-winner-B"
	if winsB.Load() == 1 {
		winner, loser = "pass-winner-B", "pass-winner-A"
	}

	fresh := New(st)
	if err := fresh.Unlock("pass-initial-1"); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("initial passphrase still works: %v", err)
	}
	if err := fresh.Unlock(loser); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("losing passphrase works: %v", err)
	}
	if err := fresh.Unlock(winner); err != nil {
		t.Fatalf("winning passphrase failed: %v", err)
	}
	if plain, err := fresh.Decrypt("host-password", blob); err != nil || string(plain) != "still-here" {
		t.Fatalf("decrypt after concurrent changes: %q %v", plain, err)
	}
}
