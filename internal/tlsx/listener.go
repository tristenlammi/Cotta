// Package tlsx puts HTTPS on the port people open: it makes or loads the
// certificate, tells HTTPS from plain HTTP on one port, and sends plain HTTP
// visitors to https://.
package tlsx

import (
	"crypto/tls"
	"errors"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// firstByteTimeout is how long a new connection may stay silent. Browsers
// open spare connections ahead of time; dropping an idle one is harmless.
const firstByteTimeout = 10 * time.Second

// tlsHandshake is the first byte of every TLS connection. No HTTP request
// starts with it.
const tlsHandshake = 0x16

// Config is the TLS setup for the port people open. Only HTTP/1.1 is
// offered: WebSockets start as an HTTP/1.1 upgrade.
func Config(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"http/1.1"},
		GetCertificate: get,
	}
}

type accepted struct {
	conn net.Conn
	err  error
}

// listener hands out *tls.Conn for connections that start with TLS and plain
// ones for the rest. http.Server sets Request.TLS for the former.
type listener struct {
	net.Listener
	cfg     *tls.Config
	timeout time.Duration
	ready   chan accepted
	done    chan struct{}

	mu      sync.Mutex
	closed  bool
	waiting map[net.Conn]struct{} // connections that haven't said anything yet
}

// Listen wraps inner so that it takes both HTTPS and plain HTTP.
func Listen(inner net.Listener, cfg *tls.Config) net.Listener {
	return listen(inner, cfg, firstByteTimeout)
}

func listen(inner net.Listener, cfg *tls.Config, timeout time.Duration) net.Listener {
	l := &listener{
		Listener: inner, cfg: cfg, timeout: timeout,
		ready: make(chan accepted), done: make(chan struct{}), waiting: map[net.Conn]struct{}{},
	}
	go l.run()
	return l
}

func (l *listener) run() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			// The server decides whether to go on; it pauses after errors
			// like running out of file handles.
			if !l.hand(accepted{err: err}) || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go l.sniff(c)
	}
}

func (l *listener) hand(a accepted) bool {
	select {
	case l.ready <- a:
		return true
	case <-l.done:
		return false
	}
}

func (l *listener) sniff(c net.Conn) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		c.Close()
		return
	}
	l.waiting[c] = struct{}{}
	l.mu.Unlock()

	var first [1]byte
	c.SetReadDeadline(time.Now().Add(l.timeout))
	n, _ := c.Read(first[:])
	c.SetReadDeadline(time.Time{})

	l.mu.Lock()
	delete(l.waiting, c)
	l.mu.Unlock()
	if n == 0 {
		c.Close()
		return
	}
	var out net.Conn = &startedConn{Conn: c, first: first[0]}
	if first[0] == tlsHandshake {
		out = tls.Server(out, l.cfg)
	}
	if !l.hand(accepted{conn: out}) {
		c.Close()
	}
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case a := <-l.ready:
		return a.conn, a.err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	close(l.done)
	for c := range l.waiting {
		c.Close()
	}
	return l.Listener.Close()
}

// startedConn is a connection whose first byte has already been read.
type startedConn struct {
	net.Conn
	first byte
	given bool
}

func (c *startedConn) Read(p []byte) (int, error) {
	if c.given || len(p) == 0 {
		return c.Conn.Read(p)
	}
	c.given = true
	p[0] = c.first
	return 1, nil
}

// QuietLog is an http.Server error log without failed TLS handshakes: every
// browser that doesn't trust the certificate yet causes a stream of them.
func QuietLog() *log.Logger { return log.New(quiet{}, "", 0) }

type quiet struct{}

func (quiet) Write(p []byte) (int, error) {
	if !strings.Contains(string(p), "TLS handshake error") {
		log.Print(string(p))
	}
	return len(p), nil
}
