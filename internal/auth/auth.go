// Package auth is Cotta's built-in sign-in: browser sessions tied to the
// vault being unlocked, login throttling, and same-origin enforcement.
package auth

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/url"
	"sync"
	"time"

	"cotta/internal/tlsx"
	"cotta/internal/vault"
)

// The session cookie has another name over HTTPS. Browsers don't let a plain
// HTTP page replace a Secure cookie, so with one name, turning HTTPS off
// would leave people unable to sign in.
const (
	cookieName      = "cotta_session"
	cookieNameHTTPS = "cotta_session_https"
)

// cookieAge only has to outlast the idle lock: the server decides when a
// session ends, and after that its cookie is worthless. 400 days is the most
// browsers accept.
const cookieAge = 400 * 24 * time.Hour

type Auth struct {
	vault *vault.Vault
	idle  time.Duration
	now   func() time.Time

	checking chan struct{} // holds one item while a passphrase is being checked

	mu         sync.Mutex
	sessions   map[string]time.Time // token -> last real use
	attempts   map[string]*attempts // client address -> its passphrase attempts
	emptyTicks int
}

// New starts the janitor that expires idle browser sessions and locks the
// vault once nobody is signed in any more.
func New(v *vault.Vault, idle time.Duration) *Auth {
	return NewWithClock(v, idle, time.Now)
}

// NewWithClock is New with a replaceable clock, for tests.
func NewWithClock(v *vault.Vault, idle time.Duration, now func() time.Time) *Auth {
	a := &Auth{
		vault: v, idle: idle, now: now,
		checking: make(chan struct{}, 1),
		sessions: map[string]time.Time{}, attempts: map[string]*attempts{},
	}
	go a.janitor()
	return a
}

func (a *Auth) janitor() {
	for range time.Tick(30 * time.Second) {
		a.sweep()
	}
}

// sweep is one round of the janitor.
func (a *Auth) sweep() {
	a.mu.Lock()
	now := a.now()
	for tok, used := range a.sessions {
		if now.Sub(used) > a.idle {
			delete(a.sessions, tok)
		}
	}
	for addr, t := range a.attempts {
		if t.prune(now); t.unused() {
			delete(a.attempts, addr)
		}
	}
	if len(a.sessions) == 0 {
		a.emptyTicks++
	} else {
		a.emptyTicks = 0
	}
	lock := a.emptyTicks >= 2 && a.vault.Unlocked()
	a.mu.Unlock()
	if lock {
		a.vault.Lock()
	}
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || tlsx.ForwardedHTTPS(r)
}

// Login issues a browser session cookie. Call only after the passphrase has
// been verified.
func (a *Auth) Login(w http.ResponseWriter, r *http.Request) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	a.mu.Lock()
	a.sessions[tok] = a.now()
	a.emptyTicks = 0
	a.mu.Unlock()
	name := cookieName
	if isHTTPS(r) {
		name = cookieNameHTTPS
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: tok, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r),
		MaxAge: int(cookieAge.Seconds()),
	})
	return nil
}

// Authenticated reports whether the request carries a live session and the
// vault is unlocked. It leaves the idle timer alone, so background polling
// can't keep a session alive; see Renew.
func (a *Auth) Authenticated(r *http.Request) bool { return a.check(r, false) }

// Renew restarts the idle timer of the request's session. Call it only when
// a person is using the browser. It can't revive an expired session, and
// reports false for one.
func (a *Auth) Renew(r *http.Request) bool { return a.check(r, true) }

func (a *Auth) check(r *http.Request, renew bool) bool {
	if !a.vault.Unlocked() {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	// Either name will do: some proxies announce WebSockets differently from
	// the page that signed in.
	for _, name := range []string{cookieNameHTTPS, cookieName} {
		c, err := r.Cookie(name)
		if err != nil {
			continue
		}
		used, ok := a.sessions[c.Value]
		if !ok || now.Sub(used) > a.idle {
			delete(a.sessions, c.Value)
			continue
		}
		if renew {
			a.sessions[c.Value] = now
		}
		return true
	}
	return false
}

// LockAll signs every browser out and drops the vault key from memory.
// Running SSH sessions are left alone.
func (a *Auth) LockAll(w http.ResponseWriter) {
	a.mu.Lock()
	a.sessions = map[string]time.Time{}
	a.mu.Unlock()
	a.vault.Lock()
	for _, name := range []string{cookieNameHTTPS, cookieName} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
}

// Require rejects unauthenticated requests.
func (a *Auth) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.Authenticated(r) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"Locked. Sign in again.","code":"locked"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SameOrigin blocks cross-site state changes: every mutating request must
// carry the X-Cotta header (which a cross-site form cannot set) and, when the
// browser sends an Origin, it must match the host being addressed.
func SameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if r.Header.Get("X-Cotta") == "" || !originMatches(r) {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func originMatches(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}
