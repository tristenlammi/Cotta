// Package testssh is a tiny in-process SSH server with a fake line-echo
// shell. It backs the automated tests and the devsshd command, so Cotta can
// be exercised without a real machine to log in to. Never expose it.
package testssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type Server struct {
	Addr     string
	User     string
	Password string
	HostKey  ssh.Signer

	ln net.Listener
	mu sync.Mutex
	// Resizes records window-change requests as "colsxrows".
	Resizes []string
	// AuthorizedKey, in authorized_keys format, may sign in as User.
	AuthorizedKey string
	// NoSFTP makes the server refuse file access, like much network gear.
	NoSFTP bool

	resolve   func(addr string) (string, error) // see SetForward
	signIn    *SignIn                           // nil = password or key alone
	answers   []string
	passwords []string
	conns     map[net.Conn]bool

	sftp  *sftpWrapper  // wraps InMemHandler with chmod tracking and test hooks
	files sftp.Handlers // in-memory filesystem shared by all connections
}

// Authorize lets the given public key sign in.
func (s *Server) Authorize(authorizedKey string) {
	s.mu.Lock()
	s.AuthorizedKey = authorizedKey
	s.mu.Unlock()
}

// SetNoPosixRename makes SFTP PosixRename fail with ErrSSHFxOpUnsupported
// when disabled is true, simulating servers without posix-rename@openssh.com.
func (s *Server) SetNoPosixRename(disabled bool) {
	s.sftp.mu.Lock()
	s.sftp.noPosixRename = disabled
	s.sftp.mu.Unlock()
}

// SetFailChmod makes SFTP Setstat permission changes fail with ErrSSHFxPermissionDenied.
func (s *Server) SetFailChmod(fail bool) {
	s.sftp.mu.Lock()
	s.sftp.failChmod = fail
	s.sftp.mu.Unlock()
}

// SetRenameHook installs an optional callback run before each plain SFTP Rename
// (not PosixRename). A non-nil return value fails that rename.
func (s *Server) SetRenameHook(fn func(oldpath, newpath string) error) {
	s.sftp.mu.Lock()
	s.sftp.renameHook = fn
	s.sftp.mu.Unlock()
}

// SetRemoveHook installs an optional callback run before each SFTP Remove.
// A non-nil return value fails that remove.
func (s *Server) SetRemoveHook(fn func(path string) error) {
	s.sftp.mu.Lock()
	s.sftp.removeHook = fn
	s.sftp.mu.Unlock()
}

// SetMode records custom permission bits for an existing file in the
// in-memory filesystem.
func (s *Server) SetMode(p string, mode os.FileMode) {
	if fi, ok := s.sftp.statInfo(p); ok {
		s.sftp.mu.Lock()
		s.sftp.modes[fi] = mode & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
		s.sftp.mu.Unlock()
	}
}

// Mode returns the recorded permission bits for an existing file, if any were
// set via SetMode or SFTP Chmod.
func (s *Server) Mode(p string) (os.FileMode, bool) {
	fi, ok := s.sftp.statInfo(p)
	if !ok {
		return 0, false
	}
	return s.sftp.modeOf(fi)
}

// Symlink creates a symbolic link at linkpath pointing to target in the
// in-memory filesystem.
func (s *Server) Symlink(target, linkpath string) error {
	r := sftp.NewRequest("Symlink", target)
	r.Target = linkpath
	return s.sftp.Filecmd(r)
}

// Start listens on addr ("127.0.0.1:0" for a random port).
func Start(addr, user, password string) (*Server, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	wrap := newSFTPWrapper(sftp.InMemHandler())
	s := &Server{Addr: ln.Addr().String(), User: user, Password: password, HostKey: signer, ln: ln, conns: map[net.Conn]bool{}, sftp: wrap, files: wrap.handlers()}
	go s.serve()
	return s, nil
}

func (s *Server) Close() { s.ln.Close() }

// Rekey swaps the host key, simulating a reinstalled or impersonated host.
func (s *Server) Rekey() {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	s.mu.Lock()
	s.HostKey = signer
	s.mu.Unlock()
}

func (s *Server) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	s.mu.Lock()
	s.conns[conn] = true
	s.mu.Unlock()
	defer func() {
		conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			s.mu.Lock()
			s.passwords = append(s.passwords, string(pw))
			s.mu.Unlock()
			if c.User() == s.User && string(pw) == s.Password {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			allowed := s.AuthorizedKey
			s.mu.Unlock()
			if want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(allowed)); err == nil &&
				c.User() == s.User && string(want.Marshal()) == string(key.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	s.mu.Lock()
	cfg.AddHostKey(s.HostKey)
	in := s.signIn
	s.mu.Unlock()
	if in != nil {
		s.askQuestions(cfg, in)
	}
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go func() {
		for r := range reqs {
			if r.WantReply {
				r.Reply(r.Type == "keepalive@openssh.com", nil)
			}
		}
	}()
	for nc := range chans {
		if nc.ChannelType() == "direct-tcpip" {
			go s.forward(nc)
			continue
		}
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "sessions only")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go s.session(ch, creqs)
	}
}

func (s *Server) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	started := make(chan string, 1) // "shell" or "sftp"
	go func() {
		for r := range reqs {
			ok := false
			switch r.Type {
			case "pty-req":
				ok = true
			case "shell":
				ok = true
				started <- "shell"
			case "subsystem":
				var sub struct{ Name string }
				if ssh.Unmarshal(r.Payload, &sub) == nil && sub.Name == "sftp" && !s.NoSFTP {
					ok = true
					started <- "sftp"
				}
			case "window-change":
				var wc struct{ Cols, Rows, W, H uint32 }
				if ssh.Unmarshal(r.Payload, &wc) == nil {
					s.mu.Lock()
					s.Resizes = append(s.Resizes, fmt.Sprintf("%dx%d", wc.Cols, wc.Rows))
					s.mu.Unlock()
				}
				ok = true
			}
			if r.WantReply {
				r.Reply(ok, nil)
			}
		}
	}()
	if <-started == "sftp" {
		// File access is served from memory: nothing on the real disk is
		// read or written.
		sftp.NewRequestServer(ch, s.files).Serve()
		return
	}

	const prompt = "\x1b[38;5;209mdemo@testssh\x1b[0m:~$ "
	io.WriteString(ch, "Cotta test shell. Lines are echoed back; try: help, colors, flood, vim, exit\r\n"+prompt)
	var line []byte
	buf := make([]byte, 1024)
	for {
		n, err := ch.Read(buf)
		if err != nil {
			return
		}
		for _, b := range buf[:n] {
			switch b {
			case '\r', '\n':
				io.WriteString(ch, "\r\n")
				if !s.run(ch, strings.TrimSpace(string(line))) {
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					return
				}
				line = line[:0]
				io.WriteString(ch, prompt)
			case 0x7f, 0x08:
				if len(line) > 0 {
					line = line[:len(line)-1]
					io.WriteString(ch, "\b \b")
				}
			case 0x03: // Ctrl-C
				line = line[:0]
				io.WriteString(ch, "^C\r\n"+prompt)
			case 0x04: // Ctrl-D
				return
			default:
				if b >= 0x20 {
					line = append(line, b)
					ch.Write([]byte{b})
				}
			}
		}
	}
}

// run executes one fake command; false means the shell should exit.
func (s *Server) run(ch ssh.Channel, cmd string) bool {
	switch cmd {
	case "":
	case "exit", "logout":
		io.WriteString(ch, "logout\r\n")
		return false
	case "help":
		io.WriteString(ch, "help    this text\r\ncolors  print a colour test\r\nflood   print 2000 lines\r\nvim     enter a fake full-screen app (any key leaves)\r\nexit    end the session\r\n")
	case "colors":
		for i := 31; i <= 36; i++ {
			fmt.Fprintf(ch, "\x1b[%dmcolour %d\x1b[0m ", i, i)
		}
		io.WriteString(ch, "\r\n")
	case "flood":
		for i := 1; i <= 2000; i++ {
			fmt.Fprintf(ch, "line %04d  the quick brown fox jumps over the lazy dog\r\n", i)
		}
	case "vim":
		io.WriteString(ch, "\x1b[?1049h\x1b[2J\x1b[H~ fake full-screen app ~\r\n~ press any key to leave ~")
		one := make([]byte, 1)
		ch.Read(one)
		io.WriteString(ch, "\x1b[?1049l")
	default:
		io.WriteString(ch, "you said: "+cmd+"\r\n")
	}
	return true
}

// sftpWrapper wraps pkg/sftp's InMemHandler so tests can track chmod
// permissions (which InMemHandler ignores) and inject rename/remove/chmod
// failures. Modes are keyed by the underlying *memFile (os.FileInfo) returned
// by InMemHandler under its own lock, so renames and symlinks work without
// path tracking or calling Readlink. With no hooks set, default behaviour is
// unchanged.
type sftpWrapper struct {
	base sftp.Handlers

	mu            sync.Mutex
	noPosixRename bool
	failChmod     bool
	renameHook    func(oldpath, newpath string) error
	removeHook    func(path string) error
	modes         map[os.FileInfo]os.FileMode
}

func newSFTPWrapper(base sftp.Handlers) *sftpWrapper {
	return &sftpWrapper{base: base, modes: make(map[os.FileInfo]os.FileMode)}
}

func (w *sftpWrapper) handlers() sftp.Handlers {
	return sftp.Handlers{
		FileGet:  w.base.FileGet,
		FilePut:  w.base.FilePut,
		FileCmd:  w,
		FileList: w,
	}
}

func (w *sftpWrapper) modeOf(fi os.FileInfo) (os.FileMode, bool) {
	w.mu.Lock()
	m, ok := w.modes[fi]
	w.mu.Unlock()
	return m, ok
}

func (w *sftpWrapper) statInfo(p string) (os.FileInfo, bool) {
	la, err := w.base.FileList.Filelist(sftp.NewRequest("Stat", p))
	if err != nil {
		return nil, false
	}
	var buf [1]os.FileInfo
	n, _ := la.ListAt(buf[:], 0)
	if n == 0 {
		return nil, false
	}
	return buf[0], true
}

func (w *sftpWrapper) lstatInfo(p string) (os.FileInfo, bool) {
	ll, ok := w.base.FileList.(sftp.LstatFileLister)
	if !ok {
		return w.statInfo(p)
	}
	la, err := ll.Lstat(sftp.NewRequest("Lstat", p))
	if err != nil {
		return nil, false
	}
	var buf [1]os.FileInfo
	n, _ := la.ListAt(buf[:], 0)
	if n == 0 {
		return nil, false
	}
	return buf[0], true
}

func (w *sftpWrapper) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Setstat":
		if r.AttrFlags().Permissions {
			w.mu.Lock()
			fail := w.failChmod
			w.mu.Unlock()
			if fail {
				return sftp.ErrSSHFxPermissionDenied
			}
		}
		if err := w.base.FileCmd.Filecmd(r); err != nil {
			return err
		}
		if r.AttrFlags().Permissions {
			if fi, ok := w.statInfo(r.Filepath); ok {
				m := r.Attributes().FileMode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
				w.mu.Lock()
				w.modes[fi] = m
				w.mu.Unlock()
			}
		}
		return nil

	case "Rename":
		w.mu.Lock()
		hook := w.renameHook
		w.mu.Unlock()
		if hook != nil {
			if err := hook(r.Filepath, r.Target); err != nil {
				return err
			}
		}
		return w.base.FileCmd.Filecmd(r)

	case "Remove":
		w.mu.Lock()
		hook := w.removeHook
		w.mu.Unlock()
		if hook != nil {
			if err := hook(r.Filepath); err != nil {
				return err
			}
		}
		fi, had := w.lstatInfo(r.Filepath)
		if err := w.base.FileCmd.Filecmd(r); err != nil {
			return err
		}
		if had {
			w.mu.Lock()
			delete(w.modes, fi)
			w.mu.Unlock()
		}
		return nil

	case "Rmdir":
		fi, had := w.lstatInfo(r.Filepath)
		if err := w.base.FileCmd.Filecmd(r); err != nil {
			return err
		}
		if had {
			w.mu.Lock()
			delete(w.modes, fi)
			w.mu.Unlock()
		}
		return nil
	}
	return w.base.FileCmd.Filecmd(r)
}

func (w *sftpWrapper) PosixRename(r *sftp.Request) error {
	w.mu.Lock()
	disabled := w.noPosixRename
	w.mu.Unlock()
	if disabled {
		return sftp.ErrSSHFxOpUnsupported
	}
	pr, ok := w.base.FileCmd.(sftp.PosixRenameFileCmder)
	if !ok {
		return sftp.ErrSSHFxOpUnsupported
	}
	replaced, had := w.lstatInfo(r.Target)
	if err := pr.PosixRename(r); err != nil {
		return err
	}
	if had {
		if current, ok := w.lstatInfo(r.Target); !ok || current != replaced {
			w.mu.Lock()
			delete(w.modes, replaced)
			w.mu.Unlock()
		}
	}
	return nil
}

func (w *sftpWrapper) StatVFS(r *sftp.Request) (*sftp.StatVFS, error) {
	sv, ok := w.base.FileCmd.(sftp.StatVFSFileCmder)
	if !ok {
		return nil, sftp.ErrSSHFxOpUnsupported
	}
	return sv.StatVFS(r)
}

func (w *sftpWrapper) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	la, err := w.base.FileList.Filelist(r)
	if err != nil {
		return nil, err
	}
	return &modeLister{base: la, w: w}, nil
}

func (w *sftpWrapper) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	ll, ok := w.base.FileList.(sftp.LstatFileLister)
	if !ok {
		return w.Filelist(r)
	}
	la, err := ll.Lstat(r)
	if err != nil {
		return nil, err
	}
	return &modeLister{base: la, w: w}, nil
}

func (w *sftpWrapper) Readlink(pathname string) (string, error) {
	rl, ok := w.base.FileList.(sftp.ReadlinkFileLister)
	if !ok {
		return "", sftp.ErrSSHFxOpUnsupported
	}
	return rl.Readlink(pathname)
}

type modeLister struct {
	base sftp.ListerAt
	w    *sftpWrapper
}

func (l *modeLister) ListAt(ls []os.FileInfo, offset int64) (int, error) {
	n, err := l.base.ListAt(ls, offset)
	for i := range n {
		fi := ls[i]
		if fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() {
			continue
		}
		if m, ok := l.w.modeOf(fi); ok {
			ls[i] = modeFileInfo{FileInfo: fi, mode: (fi.Mode() & os.ModeType) | m}
		}
	}
	return n, err
}

type modeFileInfo struct {
	os.FileInfo
	mode os.FileMode
}

func (m modeFileInfo) Mode() os.FileMode { return m.mode }
