package tlsx

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type logbook struct{ lines []string }

func (l *logbook) logf(format string, args ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}
func (l *logbook) has(s string) bool { return strings.Contains(strings.Join(l.lines, "\n"), s) }

func mustNames(t *testing.T, s string) Names {
	t.Helper()
	n, problems := ParseNames(s)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	return n
}

func open(t *testing.T, dir, names string, now func() time.Time) (*Local, *logbook) {
	t.Helper()
	book := &logbook{}
	l, err := OpenLocal(dir, mustNames(t, names), now, book.logf)
	if err != nil {
		t.Fatal(err)
	}
	return l, book
}

func verify(l *Local, leaf *x509.Certificate, name string, at time.Time) error {
	roots := x509.NewCertPool()
	roots.AddCert(l.ca)
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name, CurrentTime: at})
	return err
}

func TestLocalCertificate(t *testing.T) {
	dir := t.TempDir()
	l, _ := open(t, dir, "tower, tower.local 192.168.1.20 fd00::5 srv.example.com 203.0.113.9", time.Now)
	leaf := l.cert.Leaf
	for _, name := range []string{"localhost", "127.0.0.1", "[::1]", "tower", "tower.local", "192.168.1.20", "[fd00::5]", "srv.example.com", "203.0.113.9"} {
		if err := verify(l, leaf, name, time.Now()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if d := leaf.NotAfter.Sub(leaf.NotBefore); d > 397*24*time.Hour {
		t.Errorf("server certificate lasts %v", d)
	}
	if runtime.GOOS != "windows" {
		for _, f := range []string{"ca.key", "server.pem"} {
			st, err := os.Stat(filepath.Join(dir, "tls", f))
			if err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v %v", f, st.Mode(), err)
			}
		}
	}
	if fp, err := SavedFingerprint(dir); err != nil || fp != l.Fingerprint() || len(fp) != 95 {
		t.Errorf("fingerprint %q %v", fp, err)
	}
}

// A leaked authority key must not be good for other websites, whatever the
// person holding it signs.
func TestConstraintsHold(t *testing.T) {
	l, _ := open(t, t.TempDir(), "tower,192.168.1.20", time.Now)
	ext := false
	for _, e := range l.ca.Extensions {
		ext = ext || (e.Id.String() == "2.5.29.30" && e.Critical)
	}
	if !ext {
		t.Fatal("no critical name constraints")
	}
	forge := func(n Names) *x509.Certificate {
		l.names = n
		tpl := &x509.Certificate{
			SerialNumber: l.ca.SerialNumber, Subject: pkix.Name{CommonName: "x"}, DNSNames: n.DNS,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		for _, ip := range n.IPs {
			tpl.IPAddresses = append(tpl.IPAddresses, ip.AsSlice())
		}
		der, err := x509.CreateCertificate(nil, tpl, l.ca, l.caKey.Public(), l.caKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	if err := verify(l, forge(Names{DNS: []string{"other.lan"}}), "other.lan", time.Now()); err != nil {
		t.Errorf("the forging itself is broken: %v", err)
	}
	for _, name := range []string{"google.com", "tower.com", "nottower", "local.example.org"} {
		if verify(l, forge(Names{DNS: []string{name}}), name, time.Now()) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, ip := range []string{"8.8.8.8", "2001:4860:4860::8888", "172.32.0.1"} {
		if verify(l, forge(Names{IPs: []netip.Addr{netip.MustParseAddr(ip)}}), ip, time.Now()) == nil {
			t.Errorf("%s was accepted", ip)
		}
	}
}

func TestRestartKeepsBoth(t *testing.T) {
	dir := t.TempDir()
	a, _ := open(t, dir, "tower,192.168.1.20", time.Now)
	b, book := open(t, dir, "192.168.1.20 TOWER", time.Now)
	if a.Fingerprint() != b.Fingerprint() || !a.cert.Leaf.Equal(b.cert.Leaf) {
		t.Fatal("certificates changed on restart")
	}
	if len(book.lines) != 0 {
		t.Errorf("unexpected messages: %v", book.lines)
	}
}

func TestChangedNames(t *testing.T) {
	dir := t.TempDir()
	a, _ := open(t, dir, "tower,192.168.1.20", time.Now)
	b, book := open(t, dir, "tower,nas.local,10.0.0.7", time.Now)
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("the authority changed")
	}
	if len(book.lines) != 1 || verify(a, b.cert.Leaf, "nas.local", time.Now()) != nil || verify(a, b.cert.Leaf, "10.0.0.7", time.Now()) != nil {
		t.Fatalf("new names not covered: %v", book.lines)
	}
	if verify(a, b.cert.Leaf, "192.168.1.20", time.Now()) == nil {
		t.Error("the old address is still covered")
	}
	// Outside what the authority may vouch for: left out, said so, the rest works.
	c, book := open(t, dir, "tower,cotta.example.com,8.8.8.8", time.Now)
	if a.Fingerprint() != c.Fingerprint() || !book.has("does not cover cotta.example.com, 8.8.8.8") {
		t.Fatalf("got %v", book.lines)
	}
	if err := verify(a, c.cert.Leaf, "tower", time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestRenewWhileRunning(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	l, _ := open(t, dir, "tower", func() time.Time { return now })
	first, _ := l.GetCertificate(nil)
	now = first.Leaf.NotAfter.Add(-renewBefore - time.Hour)
	if c, _ := l.GetCertificate(nil); c != first {
		t.Fatal("renewed too early")
	}
	now = now.Add(2 * time.Hour)
	second, _ := l.GetCertificate(nil)
	if second == first {
		t.Fatal("not renewed")
	}
	if err := verify(l, second.Leaf, "tower", first.Leaf.NotAfter.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Saved, so a restart uses it.
	again, _ := open(t, dir, "tower", func() time.Time { return now })
	if !again.cert.Leaf.Equal(second.Leaf) {
		t.Error("the renewed certificate wasn't saved")
	}
	// A restart after it ran out renews too.
	now = second.Leaf.NotAfter.Add(time.Hour)
	late, _ := open(t, dir, "tower", func() time.Time { return now })
	if late.Fingerprint() != l.Fingerprint() || verify(l, late.cert.Leaf, "tower", now) != nil {
		t.Error("not renewed at start")
	}
	// Near the authority's own end nothing outlives it, and handshakes don't
	// each make a new certificate.
	now = l.ca.NotAfter.Add(-24 * time.Hour)
	x, _ := late.GetCertificate(nil)
	y, _ := late.GetCertificate(nil)
	if x != y || x.Leaf.NotAfter.After(l.ca.NotAfter) {
		t.Error("wrong at the end of the authority's life")
	}
}

func TestDamagedAuthorityIsKept(t *testing.T) {
	for name, harm := range map[string]func(dir string) error{
		"damaged cert": func(d string) error { return os.WriteFile(filepath.Join(d, "ca.crt"), []byte("junk"), 0o600) },
		"damaged key":  func(d string) error { return os.WriteFile(filepath.Join(d, "ca.key"), nil, 0o600) },
		"missing cert": func(d string) error { return os.Remove(filepath.Join(d, "ca.crt")) },
		"missing key":  func(d string) error { return os.Remove(filepath.Join(d, "ca.key")) },
		"both missing": func(d string) error {
			os.Remove(filepath.Join(d, "ca.crt"))
			return os.Remove(filepath.Join(d, "ca.key"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			open(t, dir, "tower", time.Now)
			tlsDir := filepath.Join(dir, "tls")
			if err := harm(tlsDir); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadDir(tlsDir)
			_, err := OpenLocal(dir, mustNames(t, "tower"), time.Now, t.Logf)
			if err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
				t.Fatalf("got %v", err)
			}
			if after, _ := os.ReadDir(tlsDir); len(after) != len(before) {
				t.Error("files changed")
			}
		})
	}
	t.Run("server certificate", func(t *testing.T) {
		dir := t.TempDir()
		a, _ := open(t, dir, "tower", time.Now)
		os.WriteFile(filepath.Join(dir, "tls", "server.pem"), []byte("junk"), 0o600)
		b, book := open(t, dir, "tower", time.Now)
		if a.Fingerprint() != b.Fingerprint() || !book.has("damaged") {
			t.Fatalf("got %v", book.lines)
		}
	})
	t.Run("clock", func(t *testing.T) {
		dir := t.TempDir()
		open(t, dir, "tower", time.Now)
		_, err := OpenLocal(dir, mustNames(t, "tower"), func() time.Time { return time.Unix(0, 0) }, t.Logf)
		if err == nil || !strings.Contains(err.Error(), "clock") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("nowhere to write", func(t *testing.T) {
		_, err := OpenLocal(filepath.Join(t.TempDir(), "missing"), mustNames(t, "tower"), time.Now, t.Logf)
		if err == nil || !strings.Contains(err.Error(), "writable") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestParseNames(t *testing.T) {
	n, problems := ParseNames("NAS.local., 192.168.1.5;::ffff:10.0.0.1", "", "nas.local dev https://x my_box 0.0.0.0")
	if got := n.String(); got != "localhost, nas.local, 10.0.0.1, 127.0.0.1, 192.168.1.5, ::1" {
		t.Errorf("got %s", got)
	}
	if len(problems) != 3 {
		t.Errorf("problems: %v", problems)
	}
}

func TestOwnCertificate(t *testing.T) {
	dir := t.TempDir()
	pair := func(name string) (string, string) {
		l, _ := open(t, t.TempDir(), name, time.Now)
		raw, _ := os.ReadFile(l.path("server.pem"))
		cert, rest := pem.Decode(raw)
		_, rest = pem.Decode(rest)
		c, k := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		os.WriteFile(c, pem.EncodeToMemory(cert), 0o600)
		os.WriteFile(k, rest, 0o600)
		return c, k
	}
	c1, k1 := pair("one.lan")
	c2, k2 := pair("two.lan")
	for _, bad := range []struct{ cert, key, want string }{
		{c1, "", "both"}, {"", k1, "both"},
		{c1, k2, "does not match"},
		{filepath.Join(dir, "no.crt"), k1, "no.crt"},
		{k1, k1, "certificate"},
	} {
		if _, err := OpenOwn(bad.cert, bad.key, time.Now, t.Logf); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%v: got %v", bad, err)
		}
	}

	now := time.Now()
	book := &logbook{}
	o, err := OpenOwn(c1, k1, func() time.Time { return now }, book.logf)
	if err != nil {
		t.Fatal(err)
	}
	served := func() string { c, _ := o.GetCertificate(nil); return c.Leaf.DNSNames[len(c.Leaf.DNSNames)-1] }
	// Half replaced: keep the old one. Fully replaced: use the new one.
	copyFile := func(from, to string) { b, _ := os.ReadFile(from); os.WriteFile(to, b, 0o600) }
	copyFile(c2, c1)
	now = now.Add(2 * time.Minute)
	if got := served(); got != "one.lan" || !book.has("keeping") {
		t.Errorf("half replaced: %s %v", got, book.lines)
	}
	copyFile(k2, k1)
	now = now.Add(2 * time.Minute)
	if got := served(); got != "two.lan" {
		t.Errorf("replaced: %s", got)
	}
}

func TestRequireHTTPS(t *testing.T) {
	h := RequireHTTPS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	for _, c := range []struct {
		host, target string
		header       [2]string
		tls          bool
		code         int
		location     string
	}{
		{host: "192.168.1.20:8230", target: "/a/b?c=d%20e", code: 307, location: "https://192.168.1.20:8230/a/b?c=d%20e"},
		{host: "[fd00::5]:8230", target: "/", code: 307, location: "https://[fd00::5]:8230/"},
		{host: "tower", target: "/", code: 307, location: "https://tower:80/"},
		{host: "tower:8230", target: "//evil.example/x", code: 307, location: "https://tower:8230//evil.example/x"},
		{host: "localhost.evil.example", target: "/", code: 307, location: "https://localhost.evil.example:80/"},
		{host: "127.0.0.1.evil.example:1", target: "/", code: 307, location: "https://127.0.0.1.evil.example:1/"},
		{host: "cotta.example.com", target: "/", header: [2]string{"X-Forwarded-Proto", "http"}, code: 307, location: "https://cotta.example.com/"},
		{host: "cotta.example.com", target: "/", header: [2]string{"X-Forwarded-For", "1.2.3.4"}, code: 400},
		{host: "", target: "/", code: 400},
		{host: "tower:8230", target: "/", tls: true, code: 418},
		{host: "localhost:8230", target: "/", code: 418},
		{host: "LOCALHOST", target: "/", code: 418},
		{host: "127.0.0.1:8230", target: "/", code: 418},
		{host: "[::1]:8230", target: "/", code: 418},
		{host: "cotta.example.com", target: "/", header: [2]string{"X-Forwarded-Proto", "https"}, code: 418},
		{host: "cotta.example.com", target: "/", header: [2]string{"X-Forwarded-Proto", "HTTPS, http"}, code: 418},
		{host: "cotta.example.com", target: "/", header: [2]string{"X-Forwarded-Proto", "wss"}, code: 418},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.URL.Path, r.URL.RawQuery, _ = strings.Cut(c.target, "?")
		r.Host = c.host
		if c.header[0] != "" {
			r.Header.Set(c.header[0], c.header[1])
		}
		if c.tls {
			r.TLS = &tls.ConnectionState{}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code || w.Header().Get("Location") != c.location {
			t.Errorf("%+v: got %d %q", c, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestSilentClientsDontBlock(t *testing.T) {
	l, _ := open(t, t.TempDir(), "tower", time.Now)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := listen(inner, Config(l.GetCertificate), 700*time.Millisecond)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hi") }), ErrorLog: QuietLog()}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()

	var silent []net.Conn
	for range 20 {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		silent = append(silent, c)
	}
	start := time.Now()
	res, err := http.Get("http://" + inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("waited %v behind silent clients", d)
	}
	for _, c := range silent {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err != io.EOF && !strings.Contains(fmt.Sprint(err), "reset") && !strings.Contains(fmt.Sprint(err), "forcibly") {
			t.Fatalf("silent client was not dropped: %v", err)
		}
	}

	// Closing drops clients that are still silent, at once.
	last, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer last.Close()
	srv.Close()
	if err := <-served; err != http.ErrServerClosed {
		t.Errorf("Serve: %v", err)
	}
	if c, err := net.Dial("tcp", inner.Addr().String()); err == nil {
		c.Close()
		t.Error("still accepting after close")
	}
}
