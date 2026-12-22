package sshx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"cotta/internal/testssh"
)

// jump starts a fake jump host that connects to to, whatever it is asked for,
// and signs in to it.
func jump(t *testing.T, to string) (*testssh.Server, *ssh.Client) {
	t.Helper()
	s, p := server(t, nil)
	s.SetForward(func(string) (string, error) { return to, nil })
	p.Password = "s3cret-pw"
	c, err := Dial(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return s, c
}

func allClosed(t *testing.T, servers ...*testssh.Server) {
	t.Helper()
	for _, s := range servers {
		for end := time.Now().Add(5 * time.Second); s.Connections() > 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d connections left open", s.Connections())
			}
		}
	}
}

// The time limits work through a jump host too, where connections have no
// deadlines of their own.
func TestSilenceThroughJumpHost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() // accepts by itself and never says a word
	js, via := jump(t, ln.Addr().String())
	conn, err := connect(context.Background(), Params{Addr: "silent:22", Via: via})
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(time.Hour))
	conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
	var netErr net.Error
	if _, err := conn.Read(make([]byte, 1)); !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("got %v, want a timeout", err)
	}
	allClosed(t, js)

	// Never approved.
	release := make(chan struct{})
	defer close(release)
	s, p := server(t, &testssh.SignIn{First: "password", Silence: func() { <-release }})
	js, p.Via = jump(t, s.Addr)
	p.Password, p.AnswerLimit = "s3cret-pw", 300*time.Millisecond
	if _, err := Dial(context.Background(), p); !errors.Is(err, ErrStalled) {
		t.Fatalf("never approved: got %v", err)
	}
	allClosed(t, js)
}

func TestDialClosesJumpHost(t *testing.T) {
	s, p := server(t, nil)
	p.Password = "s3cret-pw"
	good := p.PinnedKey
	for name, change := range map[string]func(p *Params){
		"unreadable pinned key": func(p *Params) { p.PinnedKey = "nonsense" },
		"unknown key":           func(p *Params) { p.PinnedKey = "" },
		"refused":               func(p *Params) { p.Password = "wrong" },
	} {
		q := p
		change(&q)
		var js *testssh.Server
		js, q.Via = jump(t, s.Addr)
		if _, err := Dial(context.Background(), q); err == nil {
			t.Fatalf("%s: signed in", name)
		}
		allClosed(t, js, s)
	}
	p.PinnedKey = good
	var js *testssh.Server
	js, p.Via = jump(t, s.Addr)
	c, err := Dial(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	allClosed(t, js, s)
}

// A server that has no key of the pinned type any more is a changed one, also
// through a jump host.
func TestPinnedKeyTypeGone(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	s, p := server(t, nil) // has an ed25519 key
	p.PinnedKey, p.Password = string(ssh.MarshalAuthorizedKey(old)), "s3cret-pw"
	for range 2 {
		var hk *HostKeyError
		if _, err := Dial(context.Background(), p); !errors.As(err, &hk) || !hk.Changed || hk.Fingerprint != ssh.FingerprintSHA256(s.HostKey.PublicKey()) {
			t.Fatalf("got %v", err)
		}
		_, p.Via = jump(t, s.Addr)
	}
	if s.Passwords() != 0 {
		t.Error("the password was sent")
	}
}
