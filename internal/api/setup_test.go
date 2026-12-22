package api_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"cotta/internal/auth"
)

func TestSetupCodeRequiredAndNormalized(t *testing.T) {
	h := newHarness(t)

	// Missing code -> 403 wrong_setup_code.
	if code, body := h.do("POST", "/api/setup", map[string]any{"passphrase": "correct horse battery"}); code != http.StatusForbidden || body["code"] != "wrong_setup_code" {
		t.Fatalf("missing code: got %d %v, want 403 wrong_setup_code", code, body)
	}
	// Wrong code -> 403 wrong_setup_code.
	if code, body := h.do("POST", "/api/setup", map[string]any{"code": "2222-2222-2222-2222", "passphrase": "correct horse battery"}); code != http.StatusForbidden || body["code"] != "wrong_setup_code" {
		t.Fatalf("wrong code: got %d %v, want 403 wrong_setup_code", code, body)
	}
	// Vault must still be uninitialized and file still present.
	if init, _ := h.api.Vault.Initialized(); init {
		t.Fatal("vault initialized after wrong setup code")
	}
	if _, err := os.Stat(auth.SetupCodePath(h.dataDir)); err != nil {
		t.Fatalf("setup code file missing before setup: %v", err)
	}

	// Right code in lowercase without dashes and with spaces -> 200 OK.
	mangled := "  " + strings.ToLower(strings.ReplaceAll(h.setupCode, "-", " ")) + "  "
	if code, body := h.do("POST", "/api/setup", map[string]any{"code": mangled, "passphrase": "correct horse battery"}); code != http.StatusOK {
		t.Fatalf("valid mangled code: got %d %v", code, body)
	}

	// Setup code file is removed after setup.
	if _, err := os.Stat(auth.SetupCodePath(h.dataDir)); !os.IsNotExist(err) {
		t.Fatalf("setup code file still exists after setup: %v", err)
	}

	// Already initialised vault answers already_set_up whatever code is sent.
	for _, c := range []string{"", "wrong-code", h.setupCode} {
		if code, body := h.do("POST", "/api/setup", map[string]any{"code": c, "passphrase": "another passphrase"}); code != http.StatusConflict || body["code"] != "already_set_up" {
			t.Fatalf("already set up with code %q: got %d %v, want 409 already_set_up", c, code, body)
		}
	}
}

func TestSetupCodeThrottleAndWeakPassphrase(t *testing.T) {
	h := newHarness(t)
	send := func(remote, cf, code, pass string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/setup", strings.NewReader(`{"code":"`+code+`","passphrase":"`+pass+`"}`))
		r.RemoteAddr = remote
		r.Header.Set("X-Cotta", "1")
		r.Header.Set("Cf-Connecting-Ip", cf)
		w := httptest.NewRecorder()
		h.api.Handler().ServeHTTP(w, r)
		return w
	}

	// Weak passphrases must not use up setup code attempts.
	for range 10 {
		if w := send("192.0.2.10:1000", "", "wrong-code", "short"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"weak_passphrase"`) {
			t.Fatalf("weak passphrase: got %d %s, want 400 weak_passphrase", w.Code, w.Body)
		}
	}

	// 5 wrong/missing setup codes hit the per-address limit.
	for i := range 5 {
		c := "wrong"
		if i == 0 {
			c = ""
		}
		if w := send("192.0.2.10:1000", "198.51.100."+strconv.Itoa(i), c, "correct horse battery"); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"wrong_setup_code"`) {
			t.Fatalf("attempt %d: got %d %s, want 403 wrong_setup_code", i, w.Code, w.Body)
		}
	}
	// 6th attempt from the same address is throttled even with the right code.
	w := send("192.0.2.10:1001", "198.51.100.99", h.setupCode, "correct horse battery")
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), `"throttled"`) {
		t.Fatalf("over the limit: got %d %s, want 429 throttled", w.Code, w.Body)
	}
	if s, err := strconv.Atoi(w.Header().Get("Retry-After")); err != nil || s < 1 || s > 301 {
		t.Errorf("Retry-After: %q", w.Header().Get("Retry-After"))
	}

	// Another address can still set up the vault.
	if w := send("192.0.2.11:1000", "", h.setupCode, "correct horse battery"); w.Code != http.StatusOK {
		t.Fatalf("other address setup: got %d %s, want 200", w.Code, w.Body)
	}
}

func TestSetupCodeConcurrentRace(t *testing.T) {
	h := newHarness(t)
	const n = 8
	start := make(chan struct{})
	codes := make([]int, n)
	errCodes := make([]string, n)

	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			r := httptest.NewRequest("POST", "/api/setup", strings.NewReader(`{"code":"`+h.setupCode+`","passphrase":"correct horse battery"}`))
			r.RemoteAddr = "192.0.2." + strconv.Itoa(20+idx) + ":1000"
			r.Header.Set("X-Cotta", "1")
			w := httptest.NewRecorder()
			h.api.Handler().ServeHTTP(w, r)
			codes[idx] = w.Code
			if strings.Contains(w.Body.String(), `"already_set_up"`) {
				errCodes[idx] = "already_set_up"
			}
		}(i)
	}
	close(start)
	wg.Wait()

	wins, conflicts := 0, 0
	for i := range n {
		switch codes[i] {
		case http.StatusOK:
			wins++
		case http.StatusConflict:
			if errCodes[i] != "already_set_up" {
				t.Errorf("goroutine %d got 409 without already_set_up", i)
			}
			conflicts++
		default:
			t.Errorf("goroutine %d got unexpected status %d", i, codes[i])
		}
	}
	if wins != 1 || conflicts != n-1 {
		t.Fatalf("wins=%d conflicts=%d, want 1 and %d", wins, conflicts, n-1)
	}
}
