package auth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"cotta/internal/vault"
)

const (
	maxFailures   = 5
	failureWindow = 5 * time.Minute
)

// attempts is what one client address has used of its limit.
type attempts struct {
	failures []time.Time // oldest first
	pending  int         // reserved, outcome not known yet
}

func (t *attempts) prune(now time.Time) {
	for len(t.failures) > 0 && now.Sub(t.failures[0]) >= failureWindow {
		t.failures = t.failures[1:]
	}
}

func (t *attempts) unused() bool { return len(t.failures) == 0 && t.pending == 0 }

// ThrottledError means the address has used up its attempts for now.
type ThrottledError struct{ Wait time.Duration }

func (e *ThrottledError) Error() string { return "too many passphrase attempts" }

// TryPassphrase runs check for a client address (see ClientAddr) within that
// address's limit, and only one check at a time across the whole server,
// since each one costs a lot of memory. It returns a *ThrottledError when the
// limit is reached, ctx's error when ctx ends while waiting for a turn, and
// otherwise whatever check returned.
//
// The attempt is reserved before the wait, so guesses in progress count
// towards the limit. Only vault.ErrWrongPassphrase and ErrWrongSetupCode use
// the attempt up; any other error gives it back.
func (a *Auth) TryPassphrase(ctx context.Context, addr string, check func() error) error {
	if ok, wait := a.reserve(addr); !ok {
		return &ThrottledError{Wait: wait}
	}
	err := errors.New("passphrase check did not finish") // what settle sees if check panics
	defer func() { a.settle(addr, err) }()

	select {
	case a.checking <- struct{}{}:
		defer func() { <-a.checking }()
	case <-ctx.Done():
		err = ctx.Err()
		return err
	}
	if err = ctx.Err(); err != nil { // both were ready; don't work for nobody
		return err
	}
	err = check()
	return err
}

// reserve claims an attempt for addr, or reports how long to wait.
func (a *Auth) reserve(addr string) (bool, time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	t := a.attempts[addr]
	if t == nil {
		t = &attempts{}
		a.attempts[addr] = t
	}
	t.prune(now)
	switch {
	case len(t.failures) >= maxFailures:
		return false, t.failures[0].Add(failureWindow).Sub(now)
	case len(t.failures)+t.pending >= maxFailures:
		return false, time.Second // the ones in progress are about to be decided
	}
	t.pending++
	return true, 0
}

// settle turns a reservation into its outcome.
func (a *Auth) settle(addr string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t := a.attempts[addr] // never swept while an attempt is pending
	t.pending--
	switch {
	case err == nil:
		t.failures = nil
	case errors.Is(err, vault.ErrWrongPassphrase), errors.Is(err, ErrWrongSetupCode):
		t.failures = append(t.failures, a.now())
	}
	if t.unused() {
		delete(a.attempts, addr)
	}
}

// ClientAddr is the address passphrase attempts are counted under. An IPv6
// client usually controls a whole /64, so that counts as one address.
//
// viaCloudflare says that every request has been checked to come through
// Cloudflare Access; only then can Cf-Connecting-Ip be believed.
// X-Forwarded-For never is, because anyone can send it.
func ClientAddr(r *http.Request, viaCloudflare bool) string {
	if viaCloudflare {
		if ip, err := netip.ParseAddr(r.Header.Get("Cf-Connecting-Ip")); err == nil {
			return groupAddr(ip)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	return groupAddr(ip)
}

func groupAddr(ip netip.Addr) string {
	ip = ip.Unmap().WithZone("")
	if ip.Is4() {
		return ip.String()
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}
