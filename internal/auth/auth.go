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

// Session represents one signed-in browser. Rotating its cookie keeps the same
// Session pointer so open terminals from that browser stay attached while
// every other browser is signed out and detached.
type Session struct {
	token string
	used  time.Time
	dead  bool
}

type Auth struct {
	vault *vault.Vault
	idle  time.Duration
	now   func() time.Time

	checking chan struct{} // holds one item while a passphrase is being checked

	mu         sync.Mutex
	sessions   map[string]*Session  // token -> browser session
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
		sessions: map[string]*Session{}, attempts: map[string]*attempts{},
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
	for tok, s := range a.sessions {
		if now.Sub(s.used) > a.idle {
			s.dead = true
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

func newToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, tok string) {
	name := cookieName
	https := isHTTPS(r)
	if https {
		name = cookieNameHTTPS
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: tok, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: https,
		MaxAge: int(cookieAge.Seconds()),
	})
}

func clearSessionCookies(w http.ResponseWriter) {
	for _, name := range []string{cookieNameHTTPS, cookieName} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
}

// Login issues a browser session cookie. Call only after the passphrase has
// been verified.
func (a *Auth) Login(w http.ResponseWriter, r *http.Request) error {
	tok, err := newToken()
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.sessions[tok] = &Session{token: tok, used: a.now()}
	a.emptyTicks = 0
	a.mu.Unlock()
	setSessionCookie(w, r, tok)
	return nil
}

// KeepOnly signs every other browser out and issues a fresh session cookie to
// the browser that made r. It returns that browser's Session so its open
// terminals can be kept while every other browser's are detached. If r's own
// session is already gone or expired, or the vault is locked, every browser is
// signed out (including the caller) and nil is returned without issuing a
// cookie.
func (a *Auth) KeepOnly(w http.ResponseWriter, r *http.Request) (*Session, error) {
	tok, err := newToken()
	a.mu.Lock()
	now := a.now()
	var cur *Session
	if err == nil && a.vault.Unlocked() {
		cur = a.lookupLocked(r, now, false)
	}
	if cur == nil {
		for _, s := range a.sessions {
			s.dead = true
		}
		a.sessions = map[string]*Session{}
		a.mu.Unlock()
		clearSessionCookies(w)
		return nil, err
	}
	for _, s := range a.sessions {
		if s != cur {
			s.dead = true
		}
	}
	cur.token = tok
	cur.used = now
	a.sessions = map[string]*Session{tok: cur}
	a.emptyTicks = 0
	a.mu.Unlock()
	setSessionCookie(w, r, tok)
	return cur, nil
}

// Session returns the live browser session carried by r, or nil.
func (a *Auth) Session(r *http.Request) *Session { return a.lookup(r, false) }

// SessionAlive reports whether s is still signed in and the vault is unlocked.
// Like Authenticated, it does not restart the idle timer.
func (a *Auth) SessionAlive(s *Session) bool {
	if s == nil || !a.vault.Unlocked() {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.dead {
		return false
	}
	if a.now().Sub(s.used) > a.idle {
		s.dead = true
		delete(a.sessions, s.token)
		return false
	}
	return true
}

// Authenticated reports whether the request carries a live session and the
// vault is unlocked. It leaves the idle timer alone, so background polling
// can't keep a session alive; see Renew.
func (a *Auth) Authenticated(r *http.Request) bool { return a.lookup(r, false) != nil }

// Renew restarts the idle timer of the request's session. Call it only when
// a person is using the browser. It can't revive an expired session, and
// reports false for one.
func (a *Auth) Renew(r *http.Request) bool { return a.lookup(r, true) != nil }

func (a *Auth) lookup(r *http.Request, renew bool) *Session {
	if !a.vault.Unlocked() {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lookupLocked(r, a.now(), renew)
}

func (a *Auth) lookupLocked(r *http.Request, now time.Time, renew bool) *Session {
	// Either name will do: some proxies announce requests differently from the
	// page that signed in.
	for _, name := range []string{cookieNameHTTPS, cookieName} {
		c, err := r.Cookie(name)
		if err != nil {
			continue
		}
		s, ok := a.sessions[c.Value]
		if !ok || now.Sub(s.used) > a.idle {
			if ok {
				s.dead = true
				delete(a.sessions, c.Value)
			}
			continue
		}
		if renew {
			s.used = now
		}
		return s
	}
	return nil
}

// LockAll signs every browser out and drops the vault key from memory.
// Running SSH sessions are left alone.
func (a *Auth) LockAll(w http.ResponseWriter) {
	a.mu.Lock()
	for _, s := range a.sessions {
		s.dead = true
	}
	a.sessions = map[string]*Session{}
	a.mu.Unlock()
	a.vault.Lock()
	clearSessionCookies(w)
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
