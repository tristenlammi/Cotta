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

	"cotta/internal/vault"
)

const cookieName = "cotta_session"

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
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

func newToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: tok, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r),
		MaxAge: int(cookieAge.Seconds()),
	})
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
// terminals can be kept while every other browser's are detached. If r's
// session is already gone or the vault is locked, it returns nil without
// issuing a cookie.
func (a *Auth) KeepOnly(w http.ResponseWriter, r *http.Request) (*Session, error) {
	c, err := r.Cookie(cookieName)
	if err != nil || !a.vault.Unlocked() {
		return nil, nil
	}
	tok, err := newToken()
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	now := a.now()
	cur, ok := a.sessions[c.Value]
	if !ok || now.Sub(cur.used) > a.idle || !a.vault.Unlocked() {
		if ok {
			cur.dead = true
			delete(a.sessions, c.Value)
		}
		a.mu.Unlock()
		return nil, nil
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
	c, err := r.Cookie(cookieName)
	if err != nil || !a.vault.Unlocked() {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	s, ok := a.sessions[c.Value]
	if !ok || now.Sub(s.used) > a.idle {
		if ok {
			s.dead = true
			delete(a.sessions, c.Value)
		}
		return nil
	}
	if renew {
		s.used = now
	}
	return s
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
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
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
