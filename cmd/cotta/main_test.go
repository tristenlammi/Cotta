package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coder/websocket"

	"cotta/internal/api"
	"cotta/internal/auth"
	"cotta/internal/session"
	"cotta/internal/store"
	"cotta/internal/testssh"
	"cotta/internal/vault"
)

const passphrase = "correct horse battery"

type running struct {
	t             *testing.T
	dir           string
	setupCode     string
	public, plain string // host:port
	ca            []byte
	client        *http.Client // trusts only Cotta's authority; keeps cookies
}

// start runs the whole app on two loopback ports, the way main does.
func start(t *testing.T, env map[string]string, access func(http.Handler) http.Handler) *running {
	t.Helper()
	for _, k := range []string{"COTTA_HTTPS", "COTTA_HTTPS_NAMES", "COTTA_HTTPS_DETECTED", "COTTA_TLS_CERT", "COTTA_TLS_KEY"} {
		t.Setenv(k, env[k])
	}
	dir := t.TempDir()
	door, err := openEntrance(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "cotta.db"))
	if err != nil {
		t.Fatal(err)
	}
	v, mgr := vault.New(st), session.NewManager()
	sc, err := prepareSetupCode(dir, v, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &api.API{Store: st, Vault: v, Auth: auth.New(v, time.Hour), SetupCode: sc, Sessions: mgr, Static: fstest.MapFS{"index.html": {Data: []byte("page")}}}
	public, plain := door.handlers(a.Handler(), access)
	r := &running{t: t, dir: dir, setupCode: sc.Code()}
	serve := func(h http.Handler, wrap bool) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		if wrap {
			ln = door.wrap(ln)
		}
		srv := &http.Server{Handler: h}
		go srv.Serve(ln)
		t.Cleanup(func() { srv.Close() })
		return addr
	}
	t.Cleanup(func() { mgr.CloseAll(); st.Close() })
	r.public, r.plain = serve(public, true), serve(plain, false)

	roots := x509.NewCertPool()
	if door.local != nil {
		res, err := http.Get("http://" + r.plain + "/cotta-ca.crt")
		if err != nil {
			t.Fatal(err)
		}
		r.ca, _ = io.ReadAll(res.Body)
		res.Body.Close()
		if access == nil && !roots.AppendCertsFromPEM(r.ca) {
			t.Fatalf("no certificate at /cotta-ca.crt: %s", r.ca)
		}
	}
	jar, _ := cookiejar.New(nil)
	r.client = &http.Client{
		Jar: jar,
		// HTTP/2 is on offer from this side; the server must not take it.
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return r
}

func (r *running) post(url, host string, header map[string]string, body any) (*http.Response, map[string]any) {
	r.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(raw))
	if host != "" {
		req.Host = host
	}
	req.Header.Set("X-Cotta", "1")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := r.client.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res, out
}

func TestHTTPSEndToEnd(t *testing.T) {
	r := start(t, map[string]string{"COTTA_HTTPS_DETECTED": "192.168.1.20,tower"}, nil)
	base := "https://" + r.public
	origin := map[string]string{"Origin": base}

	if bytes.Contains(r.ca, []byte("PRIVATE")) || bytes.Count(r.ca, []byte("BEGIN")) != 1 {
		t.Fatal("the download holds more than the certificate")
	}

	// Over plain HTTP the passphrase isn't even looked at.
	res, _ := r.post("http://"+r.public+"/api/setup", "192.168.1.20:8230", nil, map[string]any{"passphrase": passphrase})
	if res.StatusCode != http.StatusTemporaryRedirect || res.Header.Get("Location") != "https://192.168.1.20:8230/api/setup" {
		t.Fatalf("plain setup: %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	res, body := r.post(base+"/api/setup", "", origin, map[string]any{"code": r.setupCode, "passphrase": passphrase})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("setup over HTTPS: %d %v", res.StatusCode, body)
	}
	if res.ProtoMajor != 1 || res.TLS == nil || res.Header.Get("Strict-Transport-Security") != "" {
		t.Errorf("proto %s, HSTS %q", res.Proto, res.Header.Get("Strict-Transport-Security"))
	}
	if c := res.Cookies(); len(c) != 1 || !c[0].Secure || !c[0].HttpOnly {
		t.Errorf("cookie: %v", c)
	}
	if res, _ := r.post(base+"/api/active", "", map[string]string{"Origin": "https://evil.example"}, nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site request: %d", res.StatusCode)
	}
	res, _ = r.post("http://"+r.public+"/api/unlock", "tower:8230", nil, map[string]any{"passphrase": passphrase})
	if res.StatusCode != http.StatusTemporaryRedirect || len(res.Cookies()) != 0 {
		t.Errorf("plain unlock: %d", res.StatusCode)
	}

	// A terminal over wss, and an upload.
	sshd, err := testssh.Start("127.0.0.1:0", "demo", "s3cret-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer sshd.Close()
	_, port, _ := net.SplitHostPort(sshd.Addr)
	var portNo json.Number = json.Number(port)
	_, host := r.post(base+"/api/hosts", "", origin, map[string]any{"name": "d", "user": "demo", "host": "127.0.0.1", "port": portNo, "authType": "password", "password": "s3cret-pw"})
	open := map[string]any{"hostId": host["id"], "cols": 80, "rows": 24}
	_, hk := r.post(base+"/api/sessions", "", origin, open)
	id, _ := json.Marshal(host["id"])
	r.post(base+"/api/hosts/"+string(id)+"/trust", "", origin, map[string]any{"hostKey": hk["hostKey"]})
	res, sess := r.post(base+"/api/sessions", "", origin, open)
	if res.StatusCode >= 300 {
		t.Fatalf("session: %d %v (host key reply %v)", res.StatusCode, sess, hk)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "wss://"+r.public+"/api/sessions/"+sess["id"].(string)+"/ws",
		&websocket.DialOptions{HTTPClient: r.client, HTTPHeader: http.Header{"Origin": {base}}})
	if err != nil {
		t.Fatalf("wss: %v", err)
	}
	defer c.CloseNow()
	c.Write(ctx, websocket.MessageBinary, []byte("hello over tls\r"))
	var seen strings.Builder
	for !strings.Contains(seen.String(), "hello over tls") {
		_, data, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("terminal: %v, saw %q", err, seen.String())
		}
		seen.Write(data)
	}
}

func TestPlainExceptions(t *testing.T) {
	r := start(t, nil, nil)
	pass := map[string]any{"passphrase": passphrase}
	// Setup code is required on localhost and on the plain tunnel port too.
	res, body := r.post("http://"+r.public+"/api/setup", "localhost:8230", nil, pass)
	if res.StatusCode != http.StatusForbidden || body["code"] != "wrong_setup_code" {
		t.Fatalf("localhost setup without code: %d %v", res.StatusCode, body)
	}
	res, body = r.post("http://"+r.plain+"/api/setup", "cotta.example.com", nil, pass)
	if res.StatusCode != http.StatusForbidden || body["code"] != "wrong_setup_code" {
		t.Fatalf("plain port setup without code: %d %v", res.StatusCode, body)
	}
	res, _ = r.post("http://"+r.public+"/api/setup", "localhost:8230", nil, map[string]any{"code": r.setupCode, "passphrase": passphrase})
	if res.StatusCode != http.StatusOK || res.Cookies()[0].Secure {
		t.Errorf("localhost: %d %v", res.StatusCode, res.Cookies())
	}
	for _, proto := range []string{"https", "https, http", "HTTPS", "wss"} {
		res, _ = r.post("http://"+r.public+"/api/unlock", "cotta.example.com", map[string]string{"X-Forwarded-Proto": proto, "Origin": "https://cotta.example.com"}, pass)
		if res.StatusCode != http.StatusOK || len(res.Cookies()) != 1 || !res.Cookies()[0].Secure || res.Cookies()[0].Name != "cotta_session_https" {
			t.Errorf("behind a proxy saying %q: %d %v", proto, res.StatusCode, res.Cookies())
		}
	}
	res, _ = r.post("http://"+r.plain+"/api/unlock", "cotta.example.com", nil, pass)
	if res.StatusCode != http.StatusOK {
		t.Errorf("internal port: %d", res.StatusCode)
	}
}

func TestHTTPSOff(t *testing.T) {
	r := start(t, map[string]string{"COTTA_HTTPS": "off"}, nil)
	res, _ := r.post("http://"+r.public+"/api/setup", "192.168.1.20:8230", nil, map[string]any{"code": r.setupCode, "passphrase": passphrase})
	if res.StatusCode != http.StatusOK || res.Cookies()[0].Secure || res.Cookies()[0].Name != "cotta_session" {
		t.Errorf("got %d %v", res.StatusCode, res.Cookies())
	}
	if get, err := http.Get("http://" + r.public + "/cotta-ca.crt"); err != nil || get.StatusCode != http.StatusNotFound {
		t.Errorf("certificate download with HTTPS off: %v %v", get, err)
	}
}

func TestAccessGuardsEveryPort(t *testing.T) {
	r := start(t, nil, auth.NewCFAccess("team", "aud").Middleware)
	r.client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true // the download is guarded too
	for _, url := range []string{"https://" + r.public, "http://" + r.public, "http://" + r.plain} {
		for _, path := range []string{"/", "/api/state", "/cotta-ca.crt"} {
			res, err := r.client.Get(url + path)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("%s%s: %d", url, path, res.StatusCode)
			}
		}
	}
}

func TestBadSettings(t *testing.T) {
	for k, v := range map[string]string{"COTTA_HTTPS": "maybe", "COTTA_TLS_CERT": "only-one.crt", "COTTA_TLS_KEY": "only-one.key"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := openEntrance(t.TempDir()); err == nil || !strings.Contains(err.Error(), "COTTA_") {
				t.Errorf("got %v", err)
			}
		})
	}
}

func TestSetupCodeStartupAndSubcommand(t *testing.T) {
	// Build the binary once so we can test the real `setup-code` subcommand
	// exit codes and stdout without disturbing a running server.
	bin := filepath.Join(t.TempDir(), "cotta.exe")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	runSub := func(dataDir string) (string, int) {
		cmd := exec.Command(bin, "setup-code")
		cmd.Env = append(os.Environ(), "COTTA_DATA="+dataDir)
		out, err := cmd.Output()
		if err == nil {
			return string(out), 0
		}
		if ee, ok := err.(*exec.ExitError); ok {
			return string(out), ee.ExitCode()
		}
		t.Fatalf("exec setup-code: %v", err)
		return "", -1
	}

	// Empty data dir: subcommand exits 1, prints nothing, creates nothing.
	emptyDir := t.TempDir()
	if out, exit := runSub(emptyDir); exit != 1 || out != "" {
		t.Fatalf("empty dir: exit=%d out=%q, want 1 and empty", exit, out)
	}
	if entries, err := os.ReadDir(emptyDir); err != nil || len(entries) != 0 {
		t.Fatalf("subcommand modified empty dir: %v %v", entries, err)
	}

	// New install: prepareSetupCode creates the code; subcommand prints only it.
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "cotta.db"))
	if err != nil {
		t.Fatal(err)
	}
	v := vault.New(st)
	sc, err := prepareSetupCode(dir, v, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out, exit := runSub(dir); exit != 0 || out != sc.Code()+"\n" {
		t.Fatalf("pending setup: exit=%d out=%q, want 0 and %q", exit, out, sc.Code()+"\n")
	}

	// Restart before setup keeps the same code.
	sc2, err := prepareSetupCode(dir, v, nil)
	if err != nil || sc2.Code() != sc.Code() {
		t.Fatalf("restart before setup: got %v %v, want %q", sc2, err, sc.Code())
	}

	// Once the vault is initialized (even if a leftover file still exists),
	// the subcommand exits 1 printing nothing.
	if err := v.Setup(passphrase); err != nil {
		t.Fatal(err)
	}
	if out, exit := runSub(dir); exit != 1 || out != "" {
		t.Fatalf("initialized vault with leftover file: exit=%d out=%q, want 1 and empty", exit, out)
	}

	// Startup on an initialized vault removes the leftover file and returns nil.
	sc3, err := prepareSetupCode(dir, v, nil)
	if err != nil || sc3 != nil {
		t.Fatalf("startup on initialized vault: got %v %v, want nil, nil", sc3, err)
	}
	if _, err := os.Stat(auth.SetupCodePath(dir)); !os.IsNotExist(err) {
		t.Fatalf("leftover setup code file was not removed: %v", err)
	}
	st.Close()
}
