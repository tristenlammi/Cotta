package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ErrWrongSetupCode is returned when a setup attempt does not present the
// current one-time setup code.
var ErrWrongSetupCode = errors.New("wrong setup code")

const (
	// setupAlphabet omits 0, 1, I, L and O so characters are not easily confused.
	// 16 characters from 31 choices gives ~79 bits of entropy (well over 60).
	setupAlphabet   = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
	setupCodeGroups = 4
	setupGroupLen   = 4
	setupCodeChars  = setupCodeGroups * setupGroupLen
	setupCodeFile   = "setup-code"
)

// SetupCode holds the one-time code required to initialise a new vault.
// Once consumed, it is cleared from memory and deleted from disk.
type SetupCode struct {
	mu        sync.Mutex
	path      string
	formatted string
	norm      string
}

// SetupCodePath returns the path to the setup-code file inside dataDir.
func SetupCodePath(dataDir string) string {
	return filepath.Join(dataDir, setupCodeFile)
}

// EnsureSetupCode loads an existing valid setup code from dataDir, or creates
// and writes a new one atomically with mode 0600. If the file exists but is
// empty or damaged, it is replaced with a fresh code and logf is called.
func EnsureSetupCode(dataDir string, logf func(string, ...any)) (*SetupCode, error) {
	path := SetupCodePath(dataDir)
	raw, err := os.ReadFile(path)
	if err == nil {
		if formatted, norm, ok := parseSetupCodeFile(raw); ok {
			return &SetupCode{path: path, formatted: formatted, norm: norm}, nil
		}
		if logf != nil {
			logf("setup code file %s was empty or damaged; creating a new setup code", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	formatted, norm, err := generateSetupCode()
	if err != nil {
		return nil, fmt.Errorf("generating setup code: %w", err)
	}
	if err := writeSetupCodeAtomic(dataDir, path, formatted); err != nil {
		return nil, fmt.Errorf("writing %s: %w", path, err)
	}
	return &SetupCode{path: path, formatted: formatted, norm: norm}, nil
}

// ReadSetupCode reads and validates the setup code from dataDir without
// creating or modifying any files.
func ReadSetupCode(dataDir string) (string, error) {
	raw, err := os.ReadFile(SetupCodePath(dataDir))
	if err != nil {
		return "", err
	}
	formatted, _, ok := parseSetupCodeFile(raw)
	if !ok {
		return "", errors.New("setup code file is empty or damaged")
	}
	return formatted, nil
}

// RemoveSetupCode deletes any leftover setup-code file in dataDir.
// A missing file is not an error.
func RemoveSetupCode(dataDir string) error {
	err := os.Remove(SetupCodePath(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Code returns the formatted setup code (XXXX-XXXX-XXXX-XXXX), or "" once
// consumed.
func (s *SetupCode) Code() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.formatted
}

// Verify checks candidate against the active setup code in constant time,
// ignoring letter case, dashes, and whitespace.
func (s *SetupCode) Verify(candidate string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	want := s.norm
	s.mu.Unlock()
	if want == "" {
		return false
	}
	got := normalizeSetupCode(candidate)
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// Consume invalidates the setup code in memory and deletes its file from disk.
// Even if deleting the file fails, the code can no longer be used.
func (s *SetupCode) Consume() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	path := s.path
	s.formatted = ""
	s.norm = ""
	s.mu.Unlock()
	if path == "" {
		return nil
	}
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func generateSetupCode() (formatted, norm string, err error) {
	// Rejection-sample bytes below maxByte (largest multiple of len(setupAlphabet)
	// <= 256) so every character in the alphabet is equally likely.
	const n = len(setupAlphabet)
	const maxByte = byte((256 / n) * n)

	chars := make([]byte, setupCodeChars)
	buf := make([]byte, 32)
	filled := 0
	for filled < setupCodeChars {
		if _, err := rand.Read(buf); err != nil {
			return "", "", err
		}
		for _, b := range buf {
			if b >= maxByte {
				continue
			}
			chars[filled] = setupAlphabet[int(b)%n]
			filled++
			if filled == setupCodeChars {
				break
			}
		}
	}
	norm = string(chars)
	var b strings.Builder
	b.Grow(setupCodeChars + setupCodeGroups - 1)
	for i := range setupCodeGroups {
		if i > 0 {
			b.WriteByte('-')
		}
		b.Write(chars[i*setupGroupLen : (i+1)*setupGroupLen])
	}
	return b.String(), norm, nil
}

func parseSetupCodeFile(raw []byte) (formatted, norm string, ok bool) {
	s := strings.TrimSpace(string(raw))
	wantLen := setupCodeChars + setupCodeGroups - 1
	if len(s) != wantLen {
		return "", "", false
	}
	var chars strings.Builder
	chars.Grow(setupCodeChars)
	for i := range len(s) {
		c := s[i]
		if (i+1)%(setupGroupLen+1) == 0 {
			if c != '-' {
				return "", "", false
			}
			continue
		}
		if strings.IndexByte(setupAlphabet, c) < 0 {
			return "", "", false
		}
		chars.WriteByte(c)
	}
	return s, chars.String(), true
}

func normalizeSetupCode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		switch c {
		case ' ', '\t', '\r', '\n', '-':
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func writeSetupCodeAtomic(dataDir, path, formatted string) error {
	f, err := os.CreateTemp(dataDir, ".setup-code-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() {
		f.Close()
		os.Remove(tmp)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := f.WriteString(formatted + "\n"); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
