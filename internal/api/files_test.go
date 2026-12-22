package api_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/pkg/sftp"
)

// startSession sets up a vault, a trusted password host and a running
// session, returning the session's API prefix.
func startSession(t *testing.T, h *harness) string {
	t.Helper()
	h.do("POST", "/api/setup", map[string]any{"code": h.setupCode, "passphrase": "correct horse battery"})
	host, port := h.sshHostPort()
	_, probe := h.do("POST", "/api/probe", map[string]any{"host": host, "port": port})
	_, saved := h.do("POST", "/api/hosts", map[string]any{"user": "demo", "host": host, "port": port, "authType": "password", "password": "s3cret-pw", "hostKey": probe["hostKey"]})
	code, sess := h.do("POST", "/api/sessions", map[string]any{"hostId": saved["id"]})
	if code != http.StatusCreated {
		t.Fatalf("create session: %d %v", code, sess)
	}
	return "/api/sessions/" + sess["id"].(string)
}

// upload sends one chunk the way the frontend does.
func (h *harness) upload(prefix, dir, name string, offset int64, final, overwrite bool, data []byte) (int, map[string]any) {
	h.t.Helper()
	q := url.Values{"dir": {dir}, "name": {name}, "offset": {strconv.FormatInt(offset, 10)}}
	if final {
		q.Set("final", "1")
	}
	if overwrite {
		q.Set("overwrite", "1")
	}
	req, _ := http.NewRequest("POST", h.srv.URL+prefix+"/files/upload?"+q.Encode(), bytes.NewReader(data))
	req.Header.Set("X-Cotta", "1")
	res, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	decodeInto(res.Body, &out)
	return res.StatusCode, out
}

func (h *harness) names(prefix, dir string) []string {
	h.t.Helper()
	code, out := h.do("GET", prefix+"/files?path="+url.QueryEscape(dir), nil)
	if code != http.StatusOK {
		h.t.Fatalf("list %s: %d %v", dir, code, out)
	}
	var names []string
	for _, e := range out["entries"].([]any) {
		names = append(names, e.(map[string]any)["name"].(string))
	}
	return names
}

func TestFiles(t *testing.T) {
	h := newHarness(t)
	prefix := startSession(t, h)

	// The login directory resolves to an absolute path.
	code, home := h.do("GET", prefix+"/files", nil)
	if code != http.StatusOK || home["path"] != "/" {
		t.Fatalf("home listing: %d %v", code, home)
	}

	if code, out := h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "site"}); code != http.StatusOK {
		t.Fatalf("mkdir: %d %v", code, out)
	}
	if code, out := h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "site"}); code != http.StatusConflict {
		t.Fatalf("mkdir twice: got %d %v, want 409", code, out)
	}
	if code, _ := h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "a/b"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("mkdir with slash: got %d, want 422", code)
	}

	// A file sent in three chunks arrives intact, and is invisible under
	// its real name until the last chunk lands.
	payload := make([]byte, 300_000)
	rand.Read(payload)
	if code, out := h.upload(prefix, "/site", "build.zip", 0, false, false, payload[:100_000]); code != http.StatusOK {
		t.Fatalf("chunk 1: %d %v", code, out)
	}
	if got := h.names(prefix, "/site"); len(got) != 1 || got[0] != ".build.zip.cotta-upload" {
		t.Fatalf("mid-upload listing: %v", got)
	}
	if code, out := h.upload(prefix, "/site", "build.zip", 50_000, false, false, payload[100_000:200_000]); code != http.StatusConflict || out["code"] != "out_of_sync" {
		t.Fatalf("chunk at the wrong offset: %d %v", code, out)
	}
	h.upload(prefix, "/site", "build.zip", 100_000, false, false, payload[100_000:200_000])
	if code, out := h.upload(prefix, "/site", "build.zip", 200_000, true, false, payload[200_000:]); code != http.StatusOK || out["received"] != float64(300_000) {
		t.Fatalf("final chunk: %d %v", code, out)
	}
	if got := h.names(prefix, "/site"); len(got) != 1 || got[0] != "build.zip" {
		t.Fatalf("listing after upload: %v", got)
	}

	res, err := h.client.Get(h.srv.URL + prefix + "/files/download?path=" + url.QueryEscape("/site/build.zip"))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Equal(got, payload) {
		t.Fatalf("download: status %d, %d bytes, equal=%v", res.StatusCode, len(got), bytes.Equal(got, payload))
	}
	if cd := res.Header.Get("Content-Disposition"); cd != `attachment; filename=build.zip` {
		t.Errorf("Content-Disposition = %q", cd)
	}

	// An existing file is only replaced when asked.
	if code, out := h.upload(prefix, "/site", "build.zip", 0, true, false, []byte("new")); code != http.StatusConflict || out["code"] != "exists" {
		t.Fatalf("upload over existing: %d %v", code, out)
	}
	if code, out := h.upload(prefix, "/site", "build.zip", 0, true, true, []byte("new")); code != http.StatusOK {
		t.Fatalf("upload with overwrite: %d %v", code, out)
	}
	res, _ = h.client.Get(h.srv.URL + prefix + "/files/download?path=" + url.QueryEscape("/site/build.zip"))
	got, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if string(got) != "new" {
		t.Fatalf("after overwrite the file holds %q", got)
	}

	// Rename, then delete a folder with its contents.
	h.upload(prefix, "/site", "index.html", 0, true, false, []byte("<h1>hi</h1>"))
	if code, out := h.do("POST", prefix+"/files/rename", map[string]any{"dir": "/site", "from": "index.html", "to": "build.zip"}); code != http.StatusConflict {
		t.Fatalf("rename onto existing: got %d %v, want 409", code, out)
	}
	if code, out := h.do("POST", prefix+"/files/rename", map[string]any{"dir": "/site", "from": "index.html", "to": "home.html"}); code != http.StatusOK {
		t.Fatalf("rename: %d %v", code, out)
	}
	if got := h.names(prefix, "/site"); len(got) != 2 || got[0] != "build.zip" || got[1] != "home.html" {
		t.Fatalf("listing after rename: %v", got)
	}
	if code, out := h.do("POST", prefix+"/files/delete", map[string]any{"dir": "/", "names": []string{"site"}}); code != http.StatusOK {
		t.Fatalf("delete folder: %d %v", code, out)
	}
	if got := h.names(prefix, "/"); len(got) != 0 {
		t.Fatalf("listing after delete: %v", got)
	}

	if code, out := h.do("GET", prefix+"/files?path=/nope", nil); code != http.StatusNotFound || out["code"] != "not_found" {
		t.Fatalf("missing folder: %d %v", code, out)
	}
	if code, out := h.do("GET", "/api/sessions/doesnotexist/files", nil); code != http.StatusNotFound || out["code"] != "session_ended" {
		t.Fatalf("missing session: %d %v", code, out)
	}
}

func TestFilesUnavailable(t *testing.T) {
	h := newHarness(t)
	h.ssh.NoSFTP = true
	prefix := startSession(t, h)
	if code, out := h.do("GET", prefix+"/files", nil); code != http.StatusBadGateway || out["code"] != "sftp_unavailable" {
		t.Fatalf("expected sftp_unavailable, got %d %v", code, out)
	}
}

func (h *harness) download(prefix, p string) string {
	h.t.Helper()
	res, err := h.client.Get(h.srv.URL + prefix + "/files/download?path=" + url.QueryEscape(p))
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	got, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		h.t.Fatalf("download %s: status %d (%s)", p, res.StatusCode, got)
	}
	return string(got)
}

func TestUploadOverwriteFallback(t *testing.T) {
	t.Run("posix rename unavailable succeeds cleanly", func(t *testing.T) {
		h := newHarness(t)
		prefix := startSession(t, h)
		h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "app"})
		if code, out := h.upload(prefix, "/app", "config.txt", 0, true, false, []byte("old-v1")); code != http.StatusOK {
			t.Fatalf("initial upload: %d %v", code, out)
		}

		h.ssh.SetNoPosixRename(true)
		if code, out := h.upload(prefix, "/app", "config.txt", 0, true, true, []byte("new-v2")); code != http.StatusOK {
			t.Fatalf("fallback overwrite: %d %v", code, out)
		}
		if got := h.download(prefix, "/app/config.txt"); got != "new-v2" {
			t.Fatalf("content = %q, want new-v2", got)
		}
		if got := h.names(prefix, "/app"); len(got) != 1 || got[0] != "config.txt" {
			t.Fatalf("leftover files after fallback: %v", got)
		}
	})

	t.Run("swap fails and restores old file", func(t *testing.T) {
		h := newHarness(t)
		prefix := startSession(t, h)
		h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "app"})
		h.upload(prefix, "/app", "config.txt", 0, true, false, []byte("precious-old"))

		h.ssh.SetNoPosixRename(true)
		// Fail only the second rename (tmp -> target); allow backup and restore.
		h.ssh.SetRenameHook(func(oldpath, newpath string) error {
			if strings.HasSuffix(oldpath, ".cotta-upload") && newpath == "/app/config.txt" {
				return errors.New("disk full")
			}
			return nil
		})

		code, out := h.upload(prefix, "/app", "config.txt", 0, true, true, []byte("new-data"))
		if code != http.StatusBadGateway || out["code"] != "file_error" {
			t.Fatalf("expected file_error, got %d %v", code, out)
		}
		if got := h.download(prefix, "/app/config.txt"); got != "precious-old" {
			t.Fatalf("old file content = %q, want precious-old", got)
		}
		if got := h.names(prefix, "/app"); len(got) != 1 || got[0] != "config.txt" {
			t.Fatalf("unexpected files after restore: %v", got)
		}
	})

	t.Run("swap and restore both fail keeps both files and names backup", func(t *testing.T) {
		h := newHarness(t)
		prefix := startSession(t, h)
		h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "app"})
		h.upload(prefix, "/app", "config.txt", 0, true, false, []byte("precious-old"))

		h.ssh.SetNoPosixRename(true)
		// Allow moving target to backup, then fail both tmp->target and backup->target.
		h.ssh.SetRenameHook(func(oldpath, newpath string) error {
			if newpath == "/app/config.txt" {
				return errors.New("i/o error")
			}
			return nil
		})

		code, out := h.upload(prefix, "/app", "config.txt", 0, true, true, []byte("new-data"))
		if code != http.StatusBadGateway || out["code"] != "file_error" {
			t.Fatalf("expected file_error, got %d %v", code, out)
		}
		msg, _ := out["error"].(string)
		names := h.names(prefix, "/app")
		if len(names) != 2 {
			t.Fatalf("expected backup and temp files to remain, got %v", names)
		}
		var backupName string
		hasTmp := false
		for _, n := range names {
			if n == ".config.txt.cotta-upload" {
				hasTmp = true
			} else if strings.HasPrefix(n, ".config.txt.cotta-backup-") {
				backupName = n
			}
		}
		if !hasTmp || backupName == "" {
			t.Fatalf("expected temp and backup files, got %v", names)
		}
		if !strings.Contains(msg, backupName) {
			t.Fatalf("error message %q does not mention backup name %q", msg, backupName)
		}
		if got := h.download(prefix, "/app/"+backupName); got != "precious-old" {
			t.Fatalf("backup content = %q, want precious-old", got)
		}
	})

	t.Run("setting old file aside fails leaves old file untouched", func(t *testing.T) {
		h := newHarness(t)
		prefix := startSession(t, h)
		h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "app"})
		h.upload(prefix, "/app", "config.txt", 0, true, false, []byte("keep-me"))

		h.ssh.SetNoPosixRename(true)
		h.ssh.SetRenameHook(func(oldpath, newpath string) error {
			return sftp.ErrSSHFxPermissionDenied
		})

		code, out := h.upload(prefix, "/app", "config.txt", 0, true, true, []byte("replacement"))
		if code != http.StatusForbidden || out["code"] != "denied" {
			t.Fatalf("expected denied, got %d %v", code, out)
		}
		if got := h.download(prefix, "/app/config.txt"); got != "keep-me" {
			t.Fatalf("old file content = %q, want keep-me", got)
		}
		if got := h.names(prefix, "/app"); len(got) != 1 || got[0] != "config.txt" {
			t.Fatalf("unexpected files: %v", got)
		}
	})

	t.Run("removing backup fails still succeeds", func(t *testing.T) {
		h := newHarness(t)
		prefix := startSession(t, h)
		h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "app"})
		h.upload(prefix, "/app", "config.txt", 0, true, false, []byte("old"))

		h.ssh.SetNoPosixRename(true)
		h.ssh.SetRemoveHook(func(p string) error {
			if strings.Contains(p, ".cotta-backup-") {
				return os.ErrPermission
			}
			return nil
		})

		if code, out := h.upload(prefix, "/app", "config.txt", 0, true, true, []byte("new")); code != http.StatusOK {
			t.Fatalf("expected upload to succeed despite backup removal error, got %d %v", code, out)
		}
		if got := h.download(prefix, "/app/config.txt"); got != "new" {
			t.Fatalf("content = %q, want new", got)
		}
	})

	t.Run("new file without posix rename uses plain rename", func(t *testing.T) {
		h := newHarness(t)
		prefix := startSession(t, h)
		h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "app"})
		h.ssh.SetNoPosixRename(true)

		if code, out := h.upload(prefix, "/app", "fresh.txt", 0, true, false, []byte("hello")); code != http.StatusOK {
			t.Fatalf("upload new file: %d %v", code, out)
		}
		if got := h.download(prefix, "/app/fresh.txt"); got != "hello" {
			t.Fatalf("content = %q, want hello", got)
		}
		if _, custom := h.ssh.Mode("/app/fresh.txt"); custom {
			t.Fatalf("new file should not have been chmodded")
		}
	})

	t.Run("directory target is not replaced", func(t *testing.T) {
		h := newHarness(t)
		prefix := startSession(t, h)
		h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "dir"})
		h.upload(prefix, "/dir", "inside.txt", 0, true, false, []byte("safe"))

		code, out := h.upload(prefix, "/", "dir", 0, true, true, []byte("not-a-dir"))
		if code != http.StatusConflict || out["code"] != "is_folder" {
			t.Fatalf("expected is_folder conflict, got %d %v", code, out)
		}
		if got := h.download(prefix, "/dir/inside.txt"); got != "safe" {
			t.Fatalf("directory contents altered: %q", got)
		}
	})
}

func TestUploadPermissions(t *testing.T) {
	t.Run("preserves executable and special bits on overwrite", func(t *testing.T) {
		h := newHarness(t)
		prefix := startSession(t, h)
		h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "bin"})
		h.upload(prefix, "/bin", "deploy.sh", 0, true, false, []byte("#!/bin/sh\necho v1"))
		wantMode := os.FileMode(0755) | os.ModeSetgid
		h.ssh.SetMode("/bin/deploy.sh", wantMode)

		if code, out := h.upload(prefix, "/bin", "deploy.sh", 0, true, true, []byte("#!/bin/sh\necho v2")); code != http.StatusOK {
			t.Fatalf("overwrite: %d %v", code, out)
		}
		got, ok := h.ssh.Mode("/bin/deploy.sh")
		if !ok || got != wantMode {
			t.Fatalf("mode after overwrite = %v (ok=%v), want %v", got, ok, wantMode)
		}
		if content := h.download(prefix, "/bin/deploy.sh"); content != "#!/bin/sh\necho v2" {
			t.Fatalf("content = %q", content)
		}
	})

	t.Run("preserves 0000 mode on overwrite", func(t *testing.T) {
		h := newHarness(t)
		prefix := startSession(t, h)
		h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "etc"})
		h.upload(prefix, "/etc", "shadow", 0, true, false, []byte("old-secret"))
		h.ssh.SetMode("/etc/shadow", 0)

		if code, out := h.upload(prefix, "/etc", "shadow", 0, true, true, []byte("new-secret")); code != http.StatusOK {
			t.Fatalf("overwrite: %d %v", code, out)
		}
		got, ok := h.ssh.Mode("/etc/shadow")
		if !ok || got != 0 {
			t.Fatalf("mode after overwrite = %04o (ok=%v), want 0000", got, ok)
		}
		if content := h.download(prefix, "/etc/shadow"); content != "new-secret" {
			t.Fatalf("content = %q, want new-secret", content)
		}
	})

	t.Run("chmod refused does not fail upload", func(t *testing.T) {
		h := newHarness(t)
		prefix := startSession(t, h)
		h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "bin"})
		h.upload(prefix, "/bin", "run.sh", 0, true, false, []byte("v1"))
		h.ssh.SetMode("/bin/run.sh", 0755)
		h.ssh.SetFailChmod(true)

		if code, out := h.upload(prefix, "/bin", "run.sh", 0, true, true, []byte("v2")); code != http.StatusOK {
			t.Fatalf("upload should succeed when chmod is refused, got %d %v", code, out)
		}
		if content := h.download(prefix, "/bin/run.sh"); content != "v2" {
			t.Fatalf("content = %q, want v2", content)
		}
	})

	t.Run("symlink replaced itself with linked file permissions", func(t *testing.T) {
		h := newHarness(t)
		prefix := startSession(t, h)
		h.do("POST", prefix+"/files/mkdir", map[string]any{"dir": "/", "name": "bin"})
		h.upload(prefix, "/bin", "real.sh", 0, true, false, []byte("original-target"))
		h.ssh.SetMode("/bin/real.sh", 0750)
		if err := h.ssh.Symlink("/bin/real.sh", "/bin/link.sh"); err != nil {
			t.Fatalf("symlink: %v", err)
		}

		if code, out := h.upload(prefix, "/bin", "link.sh", 0, true, true, []byte("replaced-link")); code != http.StatusOK {
			t.Fatalf("overwrite symlink: %d %v", code, out)
		}
		// The linked file itself was not overwritten.
		if content := h.download(prefix, "/bin/real.sh"); content != "original-target" {
			t.Fatalf("linked file changed to %q", content)
		}
		// The symlink was replaced with a regular file holding the new content
		// and the linked file's permissions.
		if content := h.download(prefix, "/bin/link.sh"); content != "replaced-link" {
			t.Fatalf("link path content = %q", content)
		}
		got, ok := h.ssh.Mode("/bin/link.sh")
		if !ok || got != 0750 {
			t.Fatalf("mode on replaced symlink = %v (ok=%v), want 0750", got, ok)
		}
		// Verify link.sh is no longer reported as a symlink in directory listing.
		_, list := h.do("GET", prefix+"/files?path=/bin", nil)
		for _, e := range list["entries"].([]any) {
			m := e.(map[string]any)
			if m["name"] == "link.sh" && m["isLink"].(bool) {
				t.Fatalf("link.sh should now be a regular file, not a symlink")
			}
		}
	})
}
