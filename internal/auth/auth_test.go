package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cotta/internal/store"
	"cotta/internal/vault"
)

// clock is a time source tests move by hand.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

const idle = time.Hour

// newAuth returns an Auth over a freshly set up, unlocked vault.
func newAuth(t *testing.T) (*Auth, *clock) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "cotta.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	v := vault.New(st)
	if err := v.Setup("correct horse battery"); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	return NewWithClock(v, idle, c.now), c
}

func wrong() error { return vault.ErrWrongPassphrase }
func right() error { return nil }

func (a *Auth) try(addr string, check func() error) error {
	return a.TryPassphrase(context.Background(), addr, check)
}

func isThrottled(err error) bool {
	var t *ThrottledError
	return errors.As(err, &t)
}

func TestLimitIsPerAddress(t *testing.T) {
	a, c := newAuth(t)
	for i := range maxFailures {
		if err := a.try("a", wrong); !errors.Is(err, vault.ErrWrongPassphrase) {
			t.Fatalf("attempt %d: %v", i, err)
		}
		c.advance(time.Second)
	}
	err := a.try("a", func() error { t.Error("a throttled attempt was checked"); return nil })
	var throttled *ThrottledError
	if !errors.As(err, &throttled) {
		t.Fatalf("over the limit: got %v, want throttled", err)
	}
	if want := failureWindow - maxFailures*time.Second; throttled.Wait != want {
		t.Errorf("wait: got %v, want %v", throttled.Wait, want)
	}
	if err := a.try("b", right); err != nil {
		t.Errorf("another address: %v", err)
	}

	// The wait it was told is enough.
	c.advance(throttled.Wait)
	if err := a.try("a", right); err != nil {
		t.Errorf("after the wait: %v", err)
	}
}

func TestSuccessClearsOnlyItsOwnAddress(t *testing.T) {
	a, _ := newAuth(t)
	for range maxFailures - 1 {
		a.try("a", wrong)
		a.try("b", wrong)
	}
	if err := a.try("a", right); err != nil {
		t.Fatal(err)
	}
	for range maxFailures {
		if err := a.try("a", wrong); isThrottled(err) {
			t.Fatal("a success should have cleared a's failures")
		}
	}
	a.try("b", wrong)
	if err := a.try("b", right); !isThrottled(err) {
		t.Fatalf("a's success cleared b's failures: %v", err)
	}
}

func TestSimultaneousGuesses(t *testing.T) {
	a, _ := newAuth(t)
	var checked, running atomic.Int32
	var wg sync.WaitGroup
	guess := func(addr string) {
		defer wg.Done()
		a.try(addr, func() error {
			if running.Add(1) > 1 {
				t.Error("two checks ran at once")
			}
			time.Sleep(time.Millisecond)
			running.Add(-1)
			checked.Add(1)
			return vault.ErrWrongPassphrase
		})
	}
	for range 40 {
		wg.Add(2)
		go guess("a")
		go guess("b")
	}
	wg.Wait()
	if n := checked.Load(); n != 2*maxFailures {
		t.Errorf("checked %d guesses from two addresses, want %d", n, 2*maxFailures)
	}
}

func TestAttemptsInProgressCount(t *testing.T) {
	a, _ := newAuth(t)
	release := make(chan struct{})
	started := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() { a.try("a", func() error { close(started); <-release; return nil }) })
	<-started

	// Four more wait their turn behind the first, filling the limit.
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, maxFailures-1)
	for range maxFailures - 1 {
		go func() {
			errs <- a.TryPassphrase(ctx, "a", func() error { t.Error("a cancelled attempt was checked"); return nil })
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for pending := 0; pending < maxFailures; {
		if time.Now().After(deadline) {
			t.Fatalf("only %d attempts reserved", pending)
		}
		time.Sleep(time.Millisecond)
		a.mu.Lock()
		pending = a.attempts["a"].pending
		a.mu.Unlock()
	}
	if err := a.try("a", right); !isThrottled(err) {
		t.Errorf("with the limit in progress: got %v, want throttled", err)
	}

	// Giving up while waiting returns at once and hands the attempt back.
	cancel()
	for range maxFailures - 1 {
		if err := <-errs; !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled attempt: %v", err)
		}
	}
	close(release)
	wg.Wait()
	if n := len(a.attempts); n != 0 {
		t.Errorf("%d addresses left behind", n)
	}
}

func TestErrorsGiveTheAttemptBack(t *testing.T) {
	a, _ := newAuth(t)
	broken := errors.New("disk on fire")
	for range 2 * maxFailures {
		if err := a.try("a", func() error { return broken }); !errors.Is(err, broken) {
			t.Fatalf("got %v, want the internal error", err)
		}
	}
	func() {
		defer func() { recover() }()
		a.try("a", func() error { panic("boom") })
	}()
	if len(a.attempts) != 0 || len(a.checking) != 0 {
		t.Errorf("left behind: %d addresses, %d running checks", len(a.attempts), len(a.checking))
	}
}

func TestSweepForgetsOldFailures(t *testing.T) {
	a, c := newAuth(t)
	a.try("a", wrong)
	c.advance(failureWindow / 2)
	a.try("b", wrong)
	c.advance(failureWindow / 2)
	a.sweep()
	if a.attempts["a"] != nil || a.attempts["b"] == nil {
		t.Errorf("after the sweep: %v, want only b", a.attempts)
	}
}

func TestClientAddr(t *testing.T) {
	for _, tc := range []struct {
		name, remote, cf string
		viaCloudflare    bool
		want             string
	}{
		{"IPv4", "192.0.2.7:1234", "", false, "192.0.2.7"},
		{"IPv4-mapped", "[::ffff:192.0.2.7]:1234", "", false, "192.0.2.7"},
		{"IPv6 is grouped", "[2001:db8:1:2:3:4:5:6]:1234", "", false, "2001:db8:1:2::/64"},
		{"IPv6 with a zone", "[fe80::1%eth0]:1234", "", false, "fe80::/64"},
		{"header ignored without Cloudflare", "192.0.2.7:1234", "198.51.100.1", false, "192.0.2.7"},
		{"header used with Cloudflare", "192.0.2.7:1234", "198.51.100.1", true, "198.51.100.1"},
		{"IPv6 header is grouped", "192.0.2.7:1234", "2001:db8::9", true, "2001:db8::/64"},
		{"unreadable header", "192.0.2.7:1234", "nonsense", true, "192.0.2.7"},
		{"missing header", "192.0.2.7:1234", "", true, "192.0.2.7"},
	} {
		r := httptest.NewRequest("POST", "/api/unlock", nil)
		r.RemoteAddr = tc.remote
		r.Header.Set("X-Forwarded-For", "203.0.113.5")
		if tc.cf != "" {
			r.Header.Set("Cf-Connecting-Ip", tc.cf)
		}
		if got := ClientAddr(r, tc.viaCloudflare); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// signIn logs a browser in and returns its cookie and a request carrying it.
func signIn(t *testing.T, a *Auth) (*http.Cookie, *http.Request) {
	t.Helper()
	w := httptest.NewRecorder()
	login := httptest.NewRequest("POST", "/api/unlock", nil)
	login.Header.Set("X-Forwarded-Proto", "https")
	if err := a.Login(w, login); err != nil {
		t.Fatal(err)
	}
	c := w.Result().Cookies()[0]
	r := httptest.NewRequest("GET", "/api/sessions", nil)
	r.AddCookie(c)
	return c, r
}

func TestOnlyRenewRestartsTheIdleTimer(t *testing.T) {
	a, c := newAuth(t)
	_, r := signIn(t, a)
	c.advance(40 * time.Minute)
	if !a.Renew(r) {
		t.Fatal("renewing a live session failed")
	}
	for range 6 { // polling, up to exactly the idle time
		c.advance(10 * time.Minute)
		if !a.Authenticated(r) {
			t.Fatal("signed out before the idle time was over")
		}
	}
	c.advance(time.Second)
	if a.Renew(r) {
		t.Error("an expired session was renewed")
	}
	if a.Authenticated(r) {
		t.Error("an expired session was accepted")
	}
}

func TestCookieOutlivesTheIdleTimer(t *testing.T) {
	a, _ := newAuth(t)
	c, _ := signIn(t, a)
	if time.Duration(c.MaxAge)*time.Second != cookieAge {
		t.Errorf("cookie MaxAge: got %ds, want %v", c.MaxAge, cookieAge)
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie lost a protection: %v", c)
	}
}

func TestVaultLocksWhenNobodyIsSignedIn(t *testing.T) {
	a, c := newAuth(t)
	signIn(t, a)
	c.advance(idle)
	a.sweep()
	a.sweep()
	if !a.vault.Unlocked() {
		t.Fatal("locked while someone was signed in")
	}
	c.advance(time.Second)
	a.sweep()
	a.sweep()
	if a.vault.Unlocked() {
		t.Error("still unlocked after the last session expired")
	}
}

func signInProto(t *testing.T, a *Auth, https bool) (*http.Cookie, *http.Request) {
	t.Helper()
	w := httptest.NewRecorder()
	login := httptest.NewRequest("POST", "/api/unlock", nil)
	if https {
		login.Header.Set("X-Forwarded-Proto", "https")
	}
	if err := a.Login(w, login); err != nil {
		t.Fatal(err)
	}
	c := w.Result().Cookies()[0]
	r := httptest.NewRequest("GET", "/api/sessions", nil)
	r.AddCookie(c)
	return c, r
}

func TestKeepOnlyHTTPSAndMixedCookieNames(t *testing.T) {
	t.Run("HTTPS stays HTTPS", func(t *testing.T) {
		a, _ := newAuth(t)
		oldA, reqA := signInProto(t, a, true)
		_, reqB := signInProto(t, a, true)
		sessA := a.Session(reqA)
		sessB := a.Session(reqB)
		if oldA.Name != cookieNameHTTPS || !oldA.Secure {
			t.Fatalf("login cookie = %+v, want Secure %s", oldA, cookieNameHTTPS)
		}

		w := httptest.NewRecorder()
		changeReq := httptest.NewRequest("POST", "/api/passphrase", nil)
		changeReq.Header.Set("X-Forwarded-Proto", "https")
		changeReq.AddCookie(oldA)
		kept, err := a.KeepOnly(w, changeReq)
		if err != nil || kept != sessA {
			t.Fatalf("KeepOnly: got (%v, %v), want (%v, nil)", kept, err, sessA)
		}
		newA := w.Result().Cookies()[0]
		if newA.Name != cookieNameHTTPS || !newA.Secure || newA.Value == oldA.Value {
			t.Fatalf("rotated cookie = %+v, want fresh Secure %s", newA, cookieNameHTTPS)
		}
		if a.Authenticated(reqA) {
			t.Error("old HTTPS token still accepted")
		}
		if a.Authenticated(reqB) || a.SessionAlive(sessB) {
			t.Error("other browser still signed in")
		}
		nextReq := httptest.NewRequest("GET", "/api/sessions", nil)
		nextReq.AddCookie(newA)
		if !a.Authenticated(nextReq) || !a.SessionAlive(sessA) {
			t.Error("caller not signed in with rotated HTTPS cookie")
		}
	})

	t.Run("HTTPS sign-in rotated on plain HTTP request", func(t *testing.T) {
		a, _ := newAuth(t)
		oldA, reqOldOnly := signInProto(t, a, true)
		_, reqB := signInProto(t, a, false)
		sessA := a.Session(reqOldOnly)

		w := httptest.NewRecorder()
		changeReq := httptest.NewRequest("POST", "/api/passphrase", nil)
		changeReq.AddCookie(oldA)
		kept, err := a.KeepOnly(w, changeReq)
		if err != nil || kept != sessA {
			t.Fatalf("KeepOnly: got (%v, %v), want (%v, nil)", kept, err, sessA)
		}
		newA := w.Result().Cookies()[0]
		if newA.Name != cookieName || newA.Secure || newA.Value == oldA.Value {
			t.Fatalf("rotated cookie = %+v, want fresh non-Secure %s", newA, cookieName)
		}
		if a.Authenticated(reqOldOnly) {
			t.Error("old HTTPS token still accepted")
		}
		if a.Authenticated(reqB) {
			t.Error("other browser still signed in")
		}
		// Browser still sends the stale Secure cookie alongside the new plain cookie.
		both := httptest.NewRequest("GET", "/api/sessions", nil)
		both.AddCookie(oldA)
		both.AddCookie(newA)
		if !a.Authenticated(both) {
			t.Error("browser sending stale HTTPS cookie plus new HTTP cookie was rejected")
		}
	})

	t.Run("plain HTTP sign-in rotated on HTTPS request", func(t *testing.T) {
		a, _ := newAuth(t)
		oldA, reqOldOnly := signInProto(t, a, false)
		_, reqB := signInProto(t, a, true)
		sessA := a.Session(reqOldOnly)

		w := httptest.NewRecorder()
		changeReq := httptest.NewRequest("POST", "/api/passphrase", nil)
		changeReq.Header.Set("X-Forwarded-Proto", "https")
		changeReq.AddCookie(oldA)
		kept, err := a.KeepOnly(w, changeReq)
		if err != nil || kept != sessA {
			t.Fatalf("KeepOnly: got (%v, %v), want (%v, nil)", kept, err, sessA)
		}
		newA := w.Result().Cookies()[0]
		if newA.Name != cookieNameHTTPS || !newA.Secure || newA.Value == oldA.Value {
			t.Fatalf("rotated cookie = %+v, want fresh Secure %s", newA, cookieNameHTTPS)
		}
		if a.Authenticated(reqOldOnly) {
			t.Error("old plain HTTP token still accepted")
		}
		if a.Authenticated(reqB) {
			t.Error("other browser still signed in")
		}
		both := httptest.NewRequest("GET", "/api/sessions", nil)
		both.AddCookie(oldA)
		both.AddCookie(newA)
		if !a.Authenticated(both) {
			t.Error("browser sending stale HTTP cookie plus new HTTPS cookie was rejected")
		}
	})
}

func TestKeepOnlyExpiredCallerStillSignsOutOthers(t *testing.T) {
	a, c := newAuth(t)
	oldA, reqA := signInProto(t, a, true)
	sessA := a.Session(reqA)
	c.advance(40 * time.Minute)
	_, reqB := signInProto(t, a, true)
	sessB := a.Session(reqB)
	c.advance(25 * time.Minute) // A is now expired (65m > 1h); B is still live (25m)

	w := httptest.NewRecorder()
	changeReq := httptest.NewRequest("POST", "/api/passphrase", nil)
	changeReq.Header.Set("X-Forwarded-Proto", "https")
	changeReq.AddCookie(oldA)
	kept, err := a.KeepOnly(w, changeReq)
	if err != nil || kept != nil {
		t.Fatalf("KeepOnly with expired caller: got (%v, %v), want (nil, nil)", kept, err)
	}
	if a.Authenticated(reqA) || a.SessionAlive(sessA) {
		t.Error("expired caller still signed in")
	}
	if a.Authenticated(reqB) || a.SessionAlive(sessB) {
		t.Error("other browser was not signed out when caller expired during passphrase change")
	}
}
