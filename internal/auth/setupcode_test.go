package auth

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSetupCodeFormatAndEntropy(t *testing.T) {
	if bits := float64(setupCodeChars) * math.Log2(float64(len(setupAlphabet))); bits < 60 {
		t.Fatalf("entropy = %.2f bits, want >= 60", bits)
	}
	for _, bad := range []byte{'0', '1', 'I', 'L', 'O'} {
		if strings.IndexByte(setupAlphabet, bad) >= 0 {
			t.Errorf("look-alike character %q present in alphabet", bad)
		}
	}

	dir := t.TempDir()
	sc, err := EnsureSetupCode(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	code := sc.Code()
	parts := strings.Split(code, "-")
	if len(parts) != setupCodeGroups {
		t.Fatalf("code %q: got %d groups, want %d", code, len(parts), setupCodeGroups)
	}
	for _, p := range parts {
		if len(p) != setupGroupLen {
			t.Errorf("group %q in %q: len %d, want %d", p, code, len(p), setupGroupLen)
		}
	}

	// File permissions are 0600 on Unix.
	info, err := os.Stat(SetupCodePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %04o, want 0600", info.Mode().Perm())
	}

	// Another directory generates a different code.
	sc2, err := EnsureSetupCode(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if sc2.Code() == code {
		t.Fatalf("two generated codes collided: %q", code)
	}
}

func TestSetupCodeVerifyNormalization(t *testing.T) {
	sc, err := EnsureSetupCode(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	code := sc.Code()
	plain := strings.ReplaceAll(code, "-", "")

	valid := []string{
		code,
		strings.ToLower(code),
		plain,
		strings.ToLower(plain),
		"  " + strings.ReplaceAll(code, "-", " ") + " \n",
		strings.ReplaceAll(code, "-", " - "),
	}
	for _, cand := range valid {
		if !sc.Verify(cand) {
			t.Errorf("Verify(%q) = false, want true (code %q)", cand, code)
		}
	}

	invalid := []string{
		"",
		"   ",
		"----",
		code[:len(code)-1],
		code + "A",
		"2222-2222-2222-2222",
	}
	for _, cand := range invalid {
		if cand == code {
			continue
		}
		if sc.Verify(cand) {
			t.Errorf("Verify(%q) = true, want false (code %q)", cand, code)
		}
	}

	var nilSC *SetupCode
	if nilSC.Verify(code) {
		t.Error("nil SetupCode.Verify returned true")
	}
}

func TestSetupCodeSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	first, err := EnsureSetupCode(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	var logged []string
	second, err := EnsureSetupCode(dir, func(f string, args ...any) {
		logged = append(logged, fmt.Sprintf(f, args...))
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Code() != first.Code() {
		t.Fatalf("code changed across restart: %q -> %q", first.Code(), second.Code())
	}
	if len(logged) != 0 {
		t.Errorf("unexpected log on valid existing code: %v", logged)
	}
	got, err := ReadSetupCode(dir)
	if err != nil || got != first.Code() {
		t.Fatalf("ReadSetupCode = %q, %v; want %q", got, err, first.Code())
	}
}

func TestSetupCodeDamagedOrEmptyFile(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"empty", ""},
		{"whitespace", "   \n\t"},
		{"truncated", "ABCD-EFGH"},
		{"invalid_char", "0000-1111-IIII-OOOO\n"},
		{"no_dashes", "AAAAAAAAAAAAAAAA\n"},
		{"garbage", "not a setup code at all\x00\xff"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(SetupCodePath(dir), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			// ReadSetupCode must reject it without modifying the file.
			if _, err := ReadSetupCode(dir); err == nil {
				t.Fatal("ReadSetupCode accepted damaged file")
			}

			var logged []string
			sc, err := EnsureSetupCode(dir, func(f string, args ...any) {
				logged = append(logged, fmt.Sprintf(f, args...))
			})
			if err != nil {
				t.Fatalf("EnsureSetupCode: %v", err)
			}
			if len(logged) == 0 {
				t.Error("expected a log message when replacing damaged file")
			}
			got, err := ReadSetupCode(dir)
			if err != nil || got != sc.Code() {
				t.Fatalf("after repair: ReadSetupCode = %q, %v; want %q", got, err, sc.Code())
			}
		})
	}
}

func TestSetupCodeUnwritableFails(t *testing.T) {
	dir := t.TempDir()
	// Make setup-code path a directory so reading/renaming over it fails cleanly
	// on every OS (including Windows and root in containers).
	if err := os.Mkdir(SetupCodePath(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureSetupCode(dir, nil); err == nil {
		t.Fatal("expected error when setup-code path is a directory")
	}
	// Missing parent directory also fails.
	if _, err := EnsureSetupCode(filepath.Join(dir, "no-such-dir"), nil); err == nil {
		t.Fatal("expected error when data dir does not exist")
	}
}

func TestSetupCodeConsumeAndRemove(t *testing.T) {
	dir := t.TempDir()
	sc, err := EnsureSetupCode(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	code := sc.Code()
	if err := sc.Consume(); err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if sc.Code() != "" {
		t.Errorf("Code() after Consume = %q, want empty", sc.Code())
	}
	if sc.Verify(code) {
		t.Error("Verify succeeded after Consume")
	}
	if _, err := os.Stat(SetupCodePath(dir)); !os.IsNotExist(err) {
		t.Errorf("file still exists after Consume: %v", err)
	}
	if err := RemoveSetupCode(dir); err != nil {
		t.Errorf("RemoveSetupCode on missing file: %v", err)
	}
}
