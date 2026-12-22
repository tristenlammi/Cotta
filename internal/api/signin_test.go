package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestUnlockLimit(t *testing.T) {
	h := newHarness(t)
	h.do("POST", "/api/setup", map[string]any{"code": h.setupCode, "passphrase": "correct horse battery"})
	unlock := func(remote, cf, pass string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/unlock", strings.NewReader(`{"passphrase":"`+pass+`"}`))
		r.RemoteAddr = remote
		r.Header.Set("X-Cotta", "1")
		r.Header.Set("Cf-Connecting-Ip", cf)
		w := httptest.NewRecorder()
		h.api.Handler().ServeHTTP(w, r)
		return w
	}

	// With Cloudflare off, a new made-up header each time doesn't help.
	for i := range 5 {
		if w := unlock("192.0.2.7:1000", "198.51.100."+strconv.Itoa(i), "wrong"); w.Code != http.StatusForbidden {
			t.Fatalf("wrong passphrase: got %d, want 403", w.Code)
		}
	}
	w := unlock("192.0.2.7:1001", "198.51.100.99", "correct horse battery")
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), `"throttled"`) {
		t.Fatalf("over the limit: got %d %s", w.Code, w.Body)
	}
	if s, err := strconv.Atoi(w.Header().Get("Retry-After")); err != nil || s < 1 || s > 301 {
		t.Errorf("Retry-After: %q", w.Header().Get("Retry-After"))
	}
	if w := unlock("192.0.2.8:1000", "", "correct horse battery"); w.Code != http.StatusOK {
		t.Errorf("the owner's address: got %d %s", w.Code, w.Body)
	}

	// With it on, everyone arrives from the tunnel and the header tells them apart.
	h.api.Cloudflare = true
	for range 5 {
		unlock("192.0.2.9:1000", "198.51.100.1", "wrong")
	}
	if w := unlock("192.0.2.9:1000", "198.51.100.1", "correct horse battery"); w.Code != http.StatusTooManyRequests {
		t.Errorf("over the limit through Cloudflare: got %d, want 429", w.Code)
	}
	if w := unlock("192.0.2.9:1000", "198.51.100.2", "correct horse battery"); w.Code != http.StatusOK {
		t.Errorf("another visitor through Cloudflare: got %d %s", w.Code, w.Body)
	}
}

func TestIdleLock(t *testing.T) {
	var offset atomic.Int64
	start := time.Now()
	h := newHarnessAt(t, func() time.Time { return start.Add(time.Duration(offset.Load())) })
	advance := func(d time.Duration) { offset.Add(int64(d)) }
	poll := func() int { code, _ := h.do("GET", "/api/sessions", nil); return code }

	if code, _ := h.do("POST", "/api/active", nil); code != http.StatusUnauthorized {
		t.Fatalf("active before signing in: got %d, want 401", code)
	}
	h.do("POST", "/api/setup", map[string]any{"code": h.setupCode, "passphrase": "correct horse battery"})
	host, port := h.sshHostPort()
	_, probe := h.do("POST", "/api/probe", map[string]any{"host": host, "port": port})
	_, saved := h.do("POST", "/api/hosts", map[string]any{"user": "demo", "host": host, "port": port, "authType": "password", "password": "s3cret-pw", "hostKey": probe["hostKey"]})
	code, sess := h.do("POST", "/api/sessions", map[string]any{"hostId": saved["id"]})
	if code != http.StatusCreated {
		t.Fatalf("create session: %d %v", code, sess)
	}
	c, wait := h.attach(sess["id"].(string))
	wait("$ ")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// ping returns nil once the server answers, or the error that closed the socket.
	ping := func() error {
		c.Write(ctx, websocket.MessageText, []byte(`{"type":"ping"}`))
		for {
			typ, data, err := c.Read(ctx)
			if err != nil {
				return err
			}
			if typ == websocket.MessageText && strings.Contains(string(data), `"pong"`) {
				return nil
			}
		}
	}

	// Real use restarts the hour.
	advance(40 * time.Minute)
	if code, _ := h.do("POST", "/api/active", nil); code != http.StatusOK {
		t.Fatalf("active: got %d, want 200", code)
	}
	advance(40 * time.Minute)
	if code := poll(); code != http.StatusOK {
		t.Fatalf("40 minutes after the last use: got %d, want 200", code)
	}
	if err := ping(); err != nil {
		t.Fatalf("ping while signed in: %v", err)
	}

	// Neither that poll nor that ping did.
	advance(21 * time.Minute)
	if err := ping(); websocket.CloseStatus(err) != 4001 {
		t.Errorf("ping after expiry: got %v, want close code 4001", err)
	}
	if code := poll(); code != http.StatusUnauthorized {
		t.Errorf("poll after expiry: got %d, want 401", code)
	}
	if code, _ := h.do("POST", "/api/active", nil); code != http.StatusUnauthorized {
		t.Errorf("active after expiry: got %d, want 401", code)
	}
	if n := len(h.mgr.List()); n != 1 {
		t.Errorf("%d shells running after expiry, want 1", n)
	}
}
