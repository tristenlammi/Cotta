package store

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func hasBackupTemps(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), backupTempPrefix) {
			found = append(found, e.Name())
		}
	}
	return found
}

func TestBackupCreatesConsistentCopyAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "cotta.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.SetSetting("k", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	h1 := &Host{Name: "before", User: "alice", Host: "10.0.0.1", Port: 22, AuthType: "ask"}
	if err := st.CreateHost(h1); err != nil {
		t.Fatal(err)
	}

	bak, err := st.Backup(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// While the backup file is open (as during a slow download), the store's
	// single SQLite connection is free for other reads and writes.
	h2 := &Host{Name: "after", User: "bob", Host: "10.0.0.2", Port: 22, AuthType: "ask"}
	if err := st.CreateHost(h2); err != nil {
		bak.Close()
		t.Fatalf("write while backup open: %v", err)
	}
	hosts, err := st.ListHosts()
	if err != nil || len(hosts) != 2 {
		bak.Close()
		t.Fatalf("read while backup open: %v %v", hosts, err)
	}

	// Verify private permissions on Unix while the temp file exists.
	if runtime.GOOS != "windows" {
		fi, err := bak.f.Stat()
		if err != nil {
			bak.Close()
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			bak.Close()
			t.Fatalf("backup temp file mode = %o, want 0600", fi.Mode().Perm())
		}
	}

	raw, err := io.ReadAll(bak)
	if err != nil {
		bak.Close()
		t.Fatal(err)
	}
	if int64(len(raw)) != bak.Size() || len(raw) == 0 {
		bak.Close()
		t.Fatalf("read %d bytes, Size() = %d", len(raw), bak.Size())
	}
	if err := bak.Close(); err != nil {
		t.Fatal(err)
	}
	if leftovers := hasBackupTemps(t, dir); len(leftovers) != 0 {
		t.Fatalf("temporary backup files left behind: %v", leftovers)
	}

	// Opening the backup in a new folder sees the snapshot before h2 was added.
	restorePath := filepath.Join(t.TempDir(), "cotta.db")
	if err := os.WriteFile(restorePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(restorePath)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	rHosts, err := restored.ListHosts()
	if err != nil {
		t.Fatal(err)
	}
	if len(rHosts) != 1 || rHosts[0].Name != "before" {
		t.Fatalf("restored hosts = %+v, want only 'before'", rHosts)
	}
	if val, err := restored.GetSetting("k"); err != nil || string(val) != "v1" {
		t.Fatalf("restored setting = %q %v", val, err)
	}
}

func TestBackupStartupCleanup(t *testing.T) {
	dir := t.TempDir()
	leftDir := filepath.Join(dir, backupTempPrefix+"crash-dir")
	if err := os.MkdirAll(leftDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leftDir, "cotta.db"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, backupTempPrefix+"crash-file"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := Open(filepath.Join(dir, "cotta.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if leftovers := hasBackupTemps(t, dir); len(leftovers) != 0 {
		t.Fatalf("leftovers not removed at startup: %v", leftovers)
	}
}

func TestBackupCancelledContextCleansUp(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "cotta.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if bak, err := st.Backup(ctx); err == nil {
		bak.Close()
		t.Fatal("expected error for cancelled context")
	}
	if leftovers := hasBackupTemps(t, dir); len(leftovers) != 0 {
		t.Fatalf("leftovers after cancelled backup: %v", leftovers)
	}
}
