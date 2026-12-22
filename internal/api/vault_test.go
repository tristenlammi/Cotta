package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"cotta/internal/sshx"
	"cotta/internal/store"
	"cotta/internal/vault"
)

func (h *harness) newBrowser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func doWith(t *testing.T, client *http.Client, baseURL, method, path string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, baseURL+path, &buf)
	req.Header.Set("X-Cotta", "1")
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	var raw any
	json.NewDecoder(res.Body).Decode(&raw)
	switch v := raw.(type) {
	case map[string]any:
		out = v
	case []any:
		out["list"] = v
	}
	return res, out
}

func attachWith(t *testing.T, client *http.Client, baseURL, id string) (*websocket.Conn, func(want string) string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/api/sessions/" + id + "/ws"
	c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	var seen strings.Builder
	return c, func(want string) string {
		t.Helper()
		for !strings.Contains(seen.String(), want) {
			typ, data, err := c.Read(ctx)
			if err != nil {
				t.Fatalf("waiting for %q, got so far %q: %v", want, seen.String(), err)
			}
			if typ == websocket.MessageBinary {
				seen.Write(data)
			}
		}
		return seen.String()
	}
}

func TestChangePassphraseAPI(t *testing.T) {
	h := newHarness(t)

	// Unauthenticated request is refused with 401.
	if code, _ := h.do("POST", "/api/passphrase", map[string]any{"current": "old-passphrase", "new": "new-passphrase"}); code != http.StatusUnauthorized {
		t.Fatalf("before setup: got %d, want 401", code)
	}

	if code, body := h.do("POST", "/api/setup", map[string]any{"passphrase": "old-passphrase"}); code != http.StatusOK {
		t.Fatalf("setup: %d %v", code, body)
	}

	// Store a key, a host with a password, and a saved command.
	host, port := h.sshHostPort()
	_, probe := h.do("POST", "/api/probe", map[string]any{"host": host, "port": port})
	code, key := h.do("POST", "/api/keys", map[string]any{"name": "deploy", "generate": true})
	if code != http.StatusCreated {
		t.Fatalf("create key: %d %v", code, key)
	}
	code, savedHost := h.do("POST", "/api/hosts", map[string]any{
		"name": "demo", "user": "demo", "host": host, "port": port,
		"authType": "password", "password": "s3cret-pw", "hostKey": probe["hostKey"],
	})
	if code != http.StatusCreated {
		t.Fatalf("create host: %d %v", code, savedHost)
	}
	code, savedCmd := h.do("POST", "/api/commands", map[string]any{
		"hostId": savedHost["id"], "label": "Status", "command": "uptime",
	})
	if code != http.StatusCreated {
		t.Fatalf("create command: %d %v", code, savedCmd)
	}

	// Wrong current passphrase answers 403 (never 401) and keeps the browser signed in.
	if code, body := h.do("POST", "/api/passphrase", map[string]any{"current": "not-the-right-one", "new": "new-passphrase"}); code != http.StatusForbidden || body["code"] != "wrong_passphrase" {
		t.Fatalf("wrong current: got %d %v, want 403 wrong_passphrase", code, body)
	}
	if code, _ := h.do("GET", "/api/hosts", nil); code != http.StatusOK {
		t.Fatalf("signed out after wrong current passphrase: got %d", code)
	}

	// Too-short new passphrase answers 400 weak_passphrase.
	if code, body := h.do("POST", "/api/passphrase", map[string]any{"current": "old-passphrase", "new": "short"}); code != http.StatusBadRequest || body["code"] != "weak_passphrase" {
		t.Fatalf("too short: got %d %v, want 400 weak_passphrase", code, body)
	}

	// Right change succeeds.
	if code, body := h.do("POST", "/api/passphrase", map[string]any{"current": "old-passphrase", "new": "new-passphrase"}); code != http.StatusOK {
		t.Fatalf("change passphrase: got %d %v", code, body)
	}

	// Secrets still decrypt through the API right away.
	code, cmds := h.do("GET", "/api/commands?hostId="+jsonID(savedHost["id"]), nil)
	if code != http.StatusOK || len(cmds["list"].([]any)) != 1 || cmds["list"].([]any)[0].(map[string]any)["command"] != "uptime" {
		t.Fatalf("commands after change: %d %v", code, cmds)
	}
	if code, sess := h.do("POST", "/api/sessions", map[string]any{"hostId": savedHost["id"]}); code != http.StatusCreated {
		t.Fatalf("connect with stored password after change: %d %v", code, sess)
	}

	// After a restart (fresh Vault on the same store), old fails and new works.
	restarted := vault.New(h.api.Store)
	if err := restarted.Unlock("old-passphrase"); !errors.Is(err, vault.ErrWrongPassphrase) {
		t.Fatalf("old passphrase after restart: %v", err)
	}
	if err := restarted.Unlock("new-passphrase"); err != nil {
		t.Fatalf("new passphrase after restart: %v", err)
	}
	if h.do("POST", "/api/lock", nil); true {
		if code, _ := h.do("POST", "/api/unlock", map[string]any{"passphrase": "old-passphrase"}); code != http.StatusForbidden {
			t.Fatalf("unlock with old passphrase: got %d, want 403", code)
		}
		if code, _ := h.do("POST", "/api/unlock", map[string]any{"passphrase": "new-passphrase"}); code != http.StatusOK {
			t.Fatalf("unlock with new passphrase: got %d, want 200", code)
		}
	}
}

func TestChangePassphraseSharesThrottlingWithUnlock(t *testing.T) {
	h := newHarness(t)
	h.do("POST", "/api/setup", map[string]any{"passphrase": "old-passphrase"})
	u, _ := url.Parse(h.srv.URL)
	cookie := h.client.Jar.Cookies(u)[0]

	send := func(path, remote, body string, withCookie bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.RemoteAddr = remote
		r.Header.Set("X-Cotta", "1")
		if withCookie {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.api.Handler().ServeHTTP(w, r)
		return w
	}

	// 3 wrong unlock attempts + 2 wrong passphrase-change attempts from the same IP = limit (5).
	for range 3 {
		if w := send("/api/unlock", "192.0.2.50:1000", `{"passphrase":"nope"}`, false); w.Code != http.StatusForbidden {
			t.Fatalf("unlock wrong: got %d, want 403", w.Code)
		}
	}
	for range 2 {
		if w := send("/api/passphrase", "192.0.2.50:1001", `{"current":"nope","new":"new-passphrase"}`, true); w.Code != http.StatusForbidden {
			t.Fatalf("passphrase wrong: got %d, want 403", w.Code)
		}
	}

	// Now both /api/passphrase and /api/unlock are throttled for that address.
	w := send("/api/passphrase", "192.0.2.50:1002", `{"current":"old-passphrase","new":"new-passphrase"}`, true)
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), `"throttled"`) {
		t.Fatalf("throttled passphrase: got %d %s", w.Code, w.Body)
	}
	if s, err := strconv.Atoi(w.Header().Get("Retry-After")); err != nil || s < 1 || s > 301 {
		t.Errorf("Retry-After: %q", w.Header().Get("Retry-After"))
	}
	if w := send("/api/unlock", "192.0.2.50:1003", `{"passphrase":"old-passphrase"}`, false); w.Code != http.StatusTooManyRequests {
		t.Fatalf("throttled unlock: got %d, want 429", w.Code)
	}

	// Another address is unaffected.
	if w := send("/api/passphrase", "192.0.2.51:1000", `{"current":"old-passphrase","new":"new-passphrase"}`, true); w.Code != http.StatusOK {
		t.Fatalf("other address passphrase change: got %d %s", w.Code, w.Body)
	}
}

func TestChangePassphraseSignsOutOtherBrowsersOnly(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	// Browser A sets up the vault.
	if code, _ := h.do("POST", "/api/setup", map[string]any{"passphrase": "old-passphrase"}); code != http.StatusOK {
		t.Fatalf("setup: %d", code)
	}

	// Browser B signs in separately.
	browserB := h.newBrowser()
	if res, body := doWith(t, browserB, h.srv.URL, "POST", "/api/unlock", map[string]any{"passphrase": "old-passphrase"}); res.StatusCode != http.StatusOK {
		t.Fatalf("browser B unlock: %d %v", res.StatusCode, body)
	}

	// Start one SSH session and attach both browsers to it.
	host, port := h.sshHostPort()
	_, probe := h.do("POST", "/api/probe", map[string]any{"host": host, "port": port})
	_, savedHost := h.do("POST", "/api/hosts", map[string]any{
		"name": "demo", "user": "demo", "host": host, "port": port,
		"authType": "password", "password": "s3cret-pw", "hostKey": probe["hostKey"],
	})
	code, sess := h.do("POST", "/api/sessions", map[string]any{"hostId": savedHost["id"], "cols": 80, "rows": 24})
	if code != http.StatusCreated {
		t.Fatalf("create session: %d %v", code, sess)
	}
	id := sess["id"].(string)

	wsA, waitA := attachWith(t, h.client, h.srv.URL, id)
	defer wsA.CloseNow()
	waitA("$ ")
	wsB, waitB := attachWith(t, browserB, h.srv.URL, id)
	defer wsB.CloseNow()
	waitB("$ ")

	// Capture Browser A's cookie before changing the passphrase.
	u, _ := url.Parse(h.srv.URL)
	oldCookieA := h.client.Jar.Cookies(u)[0]

	// Browser A changes the master passphrase.
	if code, body := h.do("POST", "/api/passphrase", map[string]any{"current": "old-passphrase", "new": "new-passphrase"}); code != http.StatusOK {
		t.Fatalf("change passphrase: %d %v", code, body)
	}

	// Browser A received a fresh session cookie and stays signed in; its old cookie no longer works.
	newCookieA := h.client.Jar.Cookies(u)[0]
	if newCookieA.Value == oldCookieA.Value {
		t.Error("expected a fresh session cookie after passphrase change")
	}
	staleReq, _ := http.NewRequest("GET", h.srv.URL+"/api/sessions", nil)
	staleReq.AddCookie(oldCookieA)
	staleRes, err := (&http.Client{}).Do(staleReq)
	if err != nil {
		t.Fatal(err)
	}
	staleRes.Body.Close()
	if staleRes.StatusCode != http.StatusUnauthorized {
		t.Errorf("old cookie from browser A: got %d, want 401", staleRes.StatusCode)
	}
	if code, _ := h.do("GET", "/api/sessions", nil); code != http.StatusOK {
		t.Fatalf("browser A after change: got %d, want 200", code)
	}

	// Browser B is signed out and its terminal WebSocket is detached with code 4001.
	if res, _ := doWith(t, browserB, h.srv.URL, "GET", "/api/sessions", nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("browser B after change: got %d, want 401", res.StatusCode)
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		if _, _, err := wsB.Read(rctx); err != nil {
			if websocket.CloseStatus(err) != 4001 {
				t.Fatalf("browser B socket closed with %v, want 4001", err)
			}
			break
		}
	}

	// Browser A's WebSocket is still attached and answers pings, and the SSH shell is still running.
	if err := wsA.Write(rctx, websocket.MessageText, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("browser A ping write: %v", err)
	}
	for {
		typ, data, err := wsA.Read(rctx)
		if err != nil {
			t.Fatalf("browser A socket died unexpectedly: %v", err)
		}
		if typ == websocket.MessageText && strings.Contains(string(data), `"pong"`) {
			break
		}
	}
	if n := len(h.mgr.List()); n != 1 {
		t.Fatalf("running shells = %d, want 1", n)
	}
}

func TestBackupDownloadAndRestore(t *testing.T) {
	h := newHarness(t)

	// Backup requires sign-in.
	req, _ := http.NewRequest("POST", h.srv.URL+"/api/backup", nil)
	req.Header.Set("X-Cotta", "1")
	res, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("backup before sign-in: got %d, want 401", res.StatusCode)
	}

	// Setup and store a key, a password host, and a saved command.
	if code, _ := h.do("POST", "/api/setup", map[string]any{"passphrase": "backup-pass-1"}); code != http.StatusOK {
		t.Fatalf("setup: %d", code)
	}

	// Cross-site and GET requests are refused.
	for _, tc := range []struct {
		name   string
		method string
		header map[string]string
		want   int
	}{
		{"missing X-Cotta", "POST", nil, http.StatusForbidden},
		{"foreign Origin", "POST", map[string]string{"X-Cotta": "1", "Origin": "https://evil.example"}, http.StatusForbidden},
		{"GET not allowed", "GET", map[string]string{"X-Cotta": "1"}, http.StatusNotFound},
	} {
		r, _ := http.NewRequest(tc.method, h.srv.URL+"/api/backup", nil)
		for k, v := range tc.header {
			r.Header.Set(k, v)
		}
		resp, err := h.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}

	code, key := h.do("POST", "/api/keys", map[string]any{"name": "prod-key", "generate": true})
	if code != http.StatusCreated {
		t.Fatalf("create key: %d %v", code, key)
	}
	code, host := h.do("POST", "/api/hosts", map[string]any{
		"name": "prod", "user": "deploy", "host": "192.0.2.10", "port": 2222,
		"authType": "password", "password": "top-secret-password",
	})
	if code != http.StatusCreated {
		t.Fatalf("create host: %d %v", code, host)
	}
	code, cmd := h.do("POST", "/api/commands", map[string]any{
		"hostId": host["id"], "label": "Restart", "command": "sudo systemctl restart app",
	})
	if code != http.StatusCreated {
		t.Fatalf("create command: %d %v", code, cmd)
	}

	// Download the backup.
	dlReq, _ := http.NewRequest("POST", h.srv.URL+"/api/backup", nil)
	dlReq.Header.Set("X-Cotta", "1")
	dlRes, err := h.client.Do(dlReq)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(dlRes.Body)
	dlRes.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if dlRes.StatusCode != http.StatusOK {
		t.Fatalf("backup download: got %d %s", dlRes.StatusCode, raw)
	}
	if got := dlRes.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	disp, params, err := mime.ParseMediaType(dlRes.Header.Get("Content-Disposition"))
	if err != nil || disp != "attachment" || !strings.HasPrefix(params["filename"], "cotta-backup-") || !strings.HasSuffix(params["filename"], ".db") {
		t.Fatalf("Content-Disposition = %q", dlRes.Header.Get("Content-Disposition"))
	}

	// No temporary files left behind in the data folder.
	assertNoBackupTemps(t, h.dataDir)

	// Changing the passphrase on the live server does not change the backup already downloaded.
	if code, _ := h.do("POST", "/api/passphrase", map[string]any{"current": "backup-pass-1", "new": "later-pass-2"}); code != http.StatusOK {
		t.Fatalf("change passphrase after backup: %d", code)
	}

	// Restore the backup into a brand-new folder, unlock it, and decrypt key, password, and saved command.
	restorePath := filepath.Join(t.TempDir(), "cotta.db")
	if err := os.WriteFile(restorePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(restorePath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v := vault.New(st)
	if err := v.Unlock("later-pass-2"); !errors.Is(err, vault.ErrWrongPassphrase) {
		t.Fatalf("backup unlocked with later passphrase: %v", err)
	}
	if err := v.Unlock("backup-pass-1"); err != nil {
		t.Fatalf("unlock backup: %v", err)
	}

	keys, err := st.ListKeys()
	if err != nil || len(keys) != 1 {
		t.Fatalf("restored keys: %v %v", keys, err)
	}
	privPEM, err := v.Decrypt("key-private", keys[0].PrivateEnc)
	if err != nil {
		t.Fatalf("decrypt restored key: %v", err)
	}
	if _, err := sshx.KeyAuth(privPEM); err != nil {
		t.Fatalf("parse restored private key: %v", err)
	}

	hosts, err := st.ListHosts()
	if err != nil || len(hosts) != 1 {
		t.Fatalf("restored hosts: %v %v", hosts, err)
	}
	pw, err := v.Decrypt("host-password", hosts[0].PasswordEnc)
	if err != nil || string(pw) != "top-secret-password" {
		t.Fatalf("decrypt restored password: %q %v", pw, err)
	}

	cmds, err := st.ListCommands(hosts[0].ID)
	if err != nil || len(cmds) != 1 {
		t.Fatalf("restored commands: %v %v", cmds, err)
	}
	cmdRaw, err := v.Decrypt("saved-command", cmds[0].DataEnc)
	if err != nil {
		t.Fatalf("decrypt restored command: %v", err)
	}
	var cmdData struct {
		Label   string `json:"label"`
		Command string `json:"command"`
	}
	if err := json.Unmarshal(cmdRaw, &cmdData); err != nil {
		t.Fatal(err)
	}
	if cmdData.Label != "Restart" || cmdData.Command != "sudo systemctl restart app" {
		t.Fatalf("restored command data = %+v", cmdData)
	}
}

type failingWriter struct {
	hdr    http.Header
	cancel context.CancelFunc
}

func (f *failingWriter) Header() http.Header { return f.hdr }
func (f *failingWriter) WriteHeader(int)     {}
func (f *failingWriter) Write([]byte) (int, error) {
	f.cancel()
	return 0, errors.New("client disconnected")
}

func TestBackupCancelledDownloadRemovesTempFile(t *testing.T) {
	h := newHarness(t)
	h.do("POST", "/api/setup", map[string]any{"passphrase": "backup-pass-1"})
	u, _ := url.Parse(h.srv.URL)
	cookie := h.client.Jar.Cookies(u)[0]

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest("POST", "/api/backup", nil).WithContext(ctx)
	r.Header.Set("X-Cotta", "1")
	r.AddCookie(cookie)
	w := &failingWriter{hdr: http.Header{}, cancel: cancel}
	h.api.Handler().ServeHTTP(w, r)

	assertNoBackupTemps(t, h.dataDir)
}

func assertNoBackupTemps(t *testing.T, dir string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var leftover string
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".cotta-backup-") {
				leftover = e.Name()
				break
			}
		}
		if leftover == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("temporary backup entry left behind: %s", leftover)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
