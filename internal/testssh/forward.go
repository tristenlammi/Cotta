package testssh

import (
	"io"
	"net"
	"strconv"

	"golang.org/x/crypto/ssh"
)

// SetForward lets the server be a jump host. resolve gets each address
// (host:port) it is asked to connect to and returns the one to use instead, or
// an error if there is no way there. With nil, as at first, it refuses to
// forward at all.
func (s *Server) SetForward(resolve func(addr string) (string, error)) {
	s.mu.Lock()
	s.resolve = resolve
	s.mu.Unlock()
}

// forward makes the connection that nc asks for and passes data both ways.
func (s *Server) forward(nc ssh.NewChannel) {
	s.mu.Lock()
	resolve := s.resolve
	s.mu.Unlock()
	if resolve == nil {
		nc.Reject(ssh.Prohibited, "open failed")
		return
	}
	var to struct {
		Host       string
		Port       uint32
		Origin     string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &to); err != nil {
		nc.Reject(ssh.ConnectionFailed, "bad request")
		return
	}
	addr, err := resolve(net.JoinHostPort(to.Host, strconv.Itoa(int(to.Port))))
	var conn net.Conn
	if err == nil {
		conn, err = net.Dial("tcp", addr)
	}
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	defer conn.Close()
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		io.Copy(ch, conn)
		ch.Close()
	}()
	io.Copy(conn, ch)
}
