package sshx

import (
	"context"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// connect opens the connection to p.Addr, through p.Via if that is set.
func connect(ctx context.Context, p Params) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if p.Via == nil {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", p.Addr)
	}
	conn, err := p.Via.DialContext(ctx, "tcp", p.Addr)
	if err != nil {
		return nil, err
	}
	return &hop{Conn: conn, via: p.Via}, nil
}

// hop is a connection that another server makes for us. Closing it closes the
// connection to that server too, and so on down to Cotta's own. That needs no
// cooperation from any of them, so nothing can hold it up.
type hop struct {
	net.Conn
	via *ssh.Client

	late  atomic.Bool
	mu    sync.Mutex
	timer *time.Timer
}

func (c *hop) Close() error {
	c.SetDeadline(time.Time{})
	return c.via.Close()
}

// SetDeadline makes up for SSH channels having no deadlines. Unlike with other
// connections, one that has passed can't be extended: it closes the hop.
func (c *hop) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if !t.IsZero() {
		c.timer = time.AfterFunc(time.Until(t), func() {
			c.late.Store(true)
			c.via.Close()
		})
	}
	return nil
}

func (c *hop) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, c.explain(err)
}

func (c *hop) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, c.explain(err)
}

func (c *hop) explain(err error) error {
	if err != nil && c.late.Load() {
		return os.ErrDeadlineExceeded
	}
	return err
}
