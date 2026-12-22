package sshx

import (
	"context"
	"errors"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

const (
	// handshakeLimit is how long a server may take over the handshake, not
	// counting the time a person spends answering its questions.
	handshakeLimit = 2 * dialTimeout
	// AnswerLimit is how long a person has for all of one server's questions
	// together. sshd usually hangs up 120 seconds after the connection opened.
	AnswerLimit = 2 * time.Minute
	// approvalLimit is how long a server may stay silent once a sign-in method
	// is under way: it may be waiting for someone to approve a request on a
	// phone, and some servers don't say so.
	approvalLimit = time.Minute
	// stallNotice is how long such a silence lasts before the person is told.
	stallNotice = 4 * time.Second

	maxRounds    = 20 // keyboard-interactive rounds in one handshake
	maxQuestions = 10 // questions in one round
	maxRefusals  = 3  // times a person may answer wrongly before giving up

	maxName = 300  // characters
	maxText = 2000 // of an instruction, a question, or the lines before one
)

var (
	ErrRejected         = errors.New("the server rejected the sign-in")
	ErrNoAnswer         = errors.New("nobody answered the server's question in time")
	ErrHungUp           = errors.New("the server hung up during sign-in")
	ErrTooManyQuestions = errors.New("the server asked too many questions")
	ErrStalled          = errors.New("the server went silent during sign-in")
)

// Question is one prompt. Servers often put a menu or a message in front of
// the question in the same prompt; Message is that part.
type Question struct {
	Message string // may have several lines
	Prompt  string // the question itself, one line
	Echo    bool   // the answer may be visible while typing
}

// Round is one set of questions from the server. Its text has been through
// CleanText but is still the server's own: show it as text only.
type Round struct {
	Name        string
	Instruction string
	Questions   []Question // empty: a message that needs no answer
	Again       bool       // the server didn't accept the previous answer
}

// Asker puts a round to a person and returns one answer per question. It must
// give up when ctx ends. For a round without questions it must return at once.
type Asker func(ctx context.Context, r Round) ([]string, error)

// handshake decides how to sign in to one server and what may be answered
// without a person. x/crypto calls its methods one at a time.
type handshake struct {
	ctx      context.Context
	p        Params
	conn     *watchedConn
	deadline time.Time   // when a silent server is given up on
	personBy time.Time   // when the person's time is up; zero until a method is under way
	stall    *time.Timer // reports a long silence

	last  string // method being tried
	tried int    // failed methods so far

	keyUsed      bool
	passwordUsed bool // the known password goes to the server only once
	passwordAsk  bool
	kbdOff       bool // keyboard-interactive has nothing more to offer
	refusals     int
	involved     bool // a person was shown something
	askedNow     bool // a person answered in the current keyboard-interactive exchange
	again        bool
	rounds       int
	prompts      []string // questions of the previous round
	notice       string   // message that came in a round of its own just before

	err error // ends the handshake
}

// next picks the authentication method to try. The library calls it before
// every attempt, once the host key has been checked.
func (hs *handshake) next(c *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
	if hs.err != nil {
		return nil, hs.err
	}
	if err := hs.conn.failure(); err != nil {
		return nil, err
	}
	failed := len(c.TriedMethods) > hs.tried
	hs.tried = len(c.TriedMethods)
	hs.prompts, hs.notice = nil, ""
	switch {
	case hs.last == "":
	case !failed: // partial success: the next step may use any method again
		hs.kbdOff = false
	case hs.last == "publickey":
		return nil, ErrRejected
	case hs.last == "keyboard-interactive":
		// Worth another go only if a person can answer differently.
		if hs.again = hs.askedNow; hs.askedNow {
			hs.refusals++
		}
		hs.kbdOff = !hs.askedNow || hs.refusals >= maxRefusals
	}
	hs.askedNow = false

	offered := func(m string) bool { return slices.Contains(c.AllowedMethods, m) }
	switch {
	case hs.p.Key != nil && !hs.keyUsed && offered("publickey"):
		hs.keyUsed = true
		hs.begin("publickey")
		return hs.p.Key, nil
	// Before "password": there, a server that also wants a code gets to ask
	// for it, instead of trying the password as the code.
	case !hs.kbdOff && offered("keyboard-interactive"):
		hs.begin("keyboard-interactive")
		return ssh.KeyboardInteractive(hs.challenge), nil
	case hs.p.Password != "" && !hs.passwordUsed && offered("password"):
		hs.passwordUsed = true
		hs.begin("password")
		return ssh.Password(hs.p.Password), nil
	// Another step was accepted and the server wants a password as well.
	case len(c.PartialSuccessMethods) > 0 && !hs.passwordAsk && offered("password"):
		hs.passwordAsk = true
		hs.begin("password")
		return ssh.PasswordCallback(func() (string, error) {
			got, err := hs.ask(Round{Questions: []Question{{Prompt: "Password"}}})
			if err != nil {
				return "", err
			}
			return got[0], nil
		}), nil
	}
	return nil, ErrRejected
}

// begin notes that a sign-in method is under way. From here on the server
// may be waiting for an approval, so it is allowed a longer silence.
func (hs *handshake) begin(method string) {
	hs.last = method
	left := time.Until(hs.deadline)
	if hs.personBy.IsZero() {
		limit := hs.p.AnswerLimit
		if limit <= 0 {
			limit = AnswerLimit
		}
		hs.personBy, left = time.Now().Add(limit), 0
	}
	hs.allowSilence(left)
}

// allowSilence restarts the server's clock: approvalLimit, as far as the
// person's time reaches, but no less than atLeast.
func (hs *handshake) allowSilence(atLeast time.Duration) {
	hs.deadline = time.Now().Add(max(atLeast, min(approvalLimit, time.Until(hs.personBy))))
	hs.conn.SetDeadline(hs.deadline)
	hs.quiet()
	if hs.p.Stalled != nil {
		hs.stall = time.AfterFunc(stallNotice, hs.p.Stalled)
	}
}

// quiet stops the report of a long silence.
func (hs *handshake) quiet() {
	if hs.stall != nil {
		hs.stall.Stop()
	}
}

// challenge answers one keyboard-interactive round.
func (hs *handshake) challenge(name, instruction string, prompts []string, echos []bool) ([]string, error) {
	if hs.rounds++; hs.rounds > maxRounds || len(prompts) > maxQuestions {
		hs.err = ErrTooManyQuestions
		return nil, hs.err
	}
	r := Round{Name: CleanText(name, maxName, false), Instruction: CleanText(instruction, maxText, true)}
	if len(prompts) == 0 {
		if r.Name != "" || r.Instruction != "" {
			hs.notice = r.Name + "\n" + r.Instruction
			if _, err := hs.ask(r); err != nil {
				return nil, err
			}
		}
		return []string{}, nil
	}

	messages, labels := make([]string, len(prompts)), make([]string, len(prompts))
	for i, raw := range prompts {
		messages[i], labels[i] = splitPrompt(raw)
	}
	around := strings.Join([]string{hs.notice, r.Name, r.Instruction}, "\n")
	hs.notice = ""

	answers := make([]string, len(prompts))
	var open []int // questions left for the person
	for i, label := range labels {
		if hs.p.Password != "" && !hs.passwordUsed && !echos[i] && asksForPassword(label, hs.p.User, hs.p.Addr) && !mentionsOther(around, messages[i], labels) {
			hs.passwordUsed = true
			answers[i] = hs.p.Password
			continue
		}
		open = append(open, i)
		r.Questions = append(r.Questions, Question{Message: messages[i], Prompt: label, Echo: echos[i]})
	}
	r.Again = hs.again || slices.Equal(labels, hs.prompts)
	hs.prompts = labels
	if len(open) == 0 {
		return answers, nil
	}
	got, err := hs.ask(r)
	if err != nil {
		return nil, err
	}
	for i, at := range open {
		answers[at] = got[i]
	}
	return answers, nil
}

// ask puts r to the person. The server's clock stands still meanwhile.
func (hs *handshake) ask(r Round) ([]string, error) {
	if hs.p.Ask == nil {
		if len(r.Questions) == 0 {
			return nil, nil
		}
		hs.err = ErrRejected
		return nil, hs.err
	}
	hs.involved = true
	hs.quiet()
	left := time.Until(hs.deadline)
	hs.conn.SetDeadline(time.Time{})

	ctx, stop := context.WithDeadlineCause(hs.ctx, hs.personBy, ErrNoAnswer)
	ctx, hungUp := context.WithCancelCause(ctx)
	watching := make(chan struct{})
	go func() {
		defer close(watching)
		hs.conn.watch(ctx, func() { hungUp(ErrHungUp) })
	}()
	got, err := hs.p.Ask(ctx, r)
	if ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	hungUp(nil)
	stop()
	<-watching

	if err == nil && len(got) != len(r.Questions) {
		err = errors.New("wrong number of answers")
	}
	if err != nil {
		hs.err = err
		return nil, err
	}
	if len(r.Questions) > 0 {
		hs.askedNow, hs.again = true, false
	}
	hs.allowSilence(left)
	return got, nil
}

// explain turns the library's error into ours where that says more.
func (hs *handshake) explain(err error) error {
	var netErr net.Error
	switch {
	case hs.err != nil:
		return hs.err
	case errors.Is(err, ErrRejected):
		return ErrRejected
	case hs.last != "" && errors.As(err, &netErr) && netErr.Timeout():
		return ErrStalled
	case !hs.involved:
		return err
	case strings.Contains(err.Error(), "ssh: disconnect, reason 2:"), strings.Contains(err.Error(), "ssh: disconnect, reason 14:"):
		return ErrRejected // how servers end it after too many wrong answers
	}
	if hs.conn.failure() != nil {
		return ErrHungUp
	}
	return err
}

// watchedConn notices when the server is gone while nobody is reading.
type watchedConn struct {
	net.Conn
	reading atomic.Bool

	once sync.Once
	gone chan struct{} // closed after err is set
	err  error
}

func watchConn(c net.Conn) *watchedConn {
	return &watchedConn{Conn: c, gone: make(chan struct{})}
}

func (c *watchedConn) Read(p []byte) (int, error) {
	c.reading.Store(true)
	n, err := c.Conn.Read(p)
	c.reading.Store(false)
	if err != nil {
		c.once.Do(func() { c.err = err; close(c.gone) })
	}
	return n, err
}

func (c *watchedConn) failure() error {
	select {
	case <-c.gone:
		return c.err
	default:
		return nil
	}
}

// watch calls hungUp if the server goes away before ctx ends. The library
// always has a read pending while it waits, except after the server said
// goodbye: then it stops reading and tells nobody until the next write.
func (c *watchedConn) watch(ctx context.Context, hungUp func()) {
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	idle := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.gone:
			hungUp()
			return
		case <-tick.C:
			if c.reading.Load() {
				idle = 0
			} else if idle++; idle >= 2 {
				hungUp()
				return
			}
		}
	}
}

// ---- which questions the known password answers ----

// Only these words may surround "password" in a question that Cotta answers
// by itself. Anything else ("new", "one-time", "RADIUS"…) goes to the person.
var plainWords = map[string]bool{
	"password": true, "enter": true, "type": true, "input": true, "please": true, "your": true, "the": true, "for": true,
	"user": true, "username": true, "account": true, "login": true, "log-in": true, "logon": true, "sign-in": true, "ssh": true,
	"unix": true, "linux": true, "windows": true, "domain": true, "system": true, "local": true, "network": true,
	"ldap": true, "ad": true, "active": true, "directory": true, "kerberos": true, "krb5": true,
}

// The whole question must be one of these.
var otherLanguages = []string{
	"passwort", "kennwort", "mot de passe", "contraseña", "senha", "palavra-passe", "wachtwoord", "parola",
	"lösenord", "adgangskode", "passord", "salasana", "hasło", "heslo", "jelszó", "parolă", "şifre",
	"пароль", "密码", "密碼", "パスワード", "암호", "비밀번호",
}

func asksForPassword(prompt, user, addr string) bool {
	text := strings.TrimSpace(strings.TrimRight(strings.ToLower(prompt), " :：>?."))
	if slices.Contains(otherLanguages, text) {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	user, host = strings.ToLower(user), strings.ToLower(host)
	found := 0
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("()[]:,\"", r) }) {
		w = strings.TrimSuffix(strings.TrimSuffix(w, "'s"), "’s")
		switch {
		case w == "password":
			found++
		case plainWords[w], w == user, w == host, strings.HasPrefix(w, user+"@"):
		default:
			return false
		}
	}
	return found == 1
}

var (
	aboutCode   = regexp.MustCompile(`(?i)one[- ]?time|\botp\b|passcode|verification|authenticator|\btoken\b|\bcode\b`)
	aboutChange = regexp.MustCompile(`(?i)new password|(change|choose|reset|update) (your|a|the) |expired`)
)

// mentionsOther reports that the text with a "Password:" question is about
// something other than the account's current password: a new one, or a code.
// message is what stands right before the question. around belongs to the whole
// round, so there a code is fine if another of its questions asks for it.
func mentionsOther(around, message string, questions []string) bool {
	return aboutChange.MatchString(around) || aboutChange.MatchString(message) || aboutCode.MatchString(message) ||
		aboutCode.MatchString(around) && !slices.ContainsFunc(questions, aboutCode.MatchString)
}

// ---- untrusted text ----

var (
	escapes    = regexp.MustCompile(`\x1b\[[0-9;?<=>]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)?|\x1b[ -/]*[0-~]`)
	blankLines = regexp.MustCompile(`\n\s*\n\s*\n`)
)

// CleanText makes text from a server fit to show: no escape sequences,
// control or invisible direction-changing characters, and at most limit
// characters. Line breaks are kept only if lines is set.
func CleanText(s string, limit int, lines bool) string {
	if most := limit * 16; len(s) > most {
		s = s[:most]
	}
	return cut(tidy(s, lines), limit)
}

// splitPrompt cleans a prompt and splits it into the question, which is its
// last line, and the lines before it. pam_duo sends a whole menu this way, and
// sshd puts PAM's messages in front of the next question. A last line of mere
// punctuation, such as ">", stays with the line above it.
func splitPrompt(raw string) (message, question string) {
	all := strings.Split(tidy(raw, true), "\n") // uncut: the question is at the end
	at := len(all) - 1
	for i := at; i >= 0; i-- {
		if strings.ContainsFunc(all[i], func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }) {
			at = i
			break
		}
	}
	message = strings.TrimRight(strings.Join(all[:at], "\n"), " \n")
	question = strings.Join(strings.Fields(strings.Join(all[at:], " ")), " ")
	return cut(message, maxText), cut(question, maxText)
}

func cut(s string, limit int) string {
	if r := []rune(s); len(r) > limit {
		s = strings.TrimSpace(string(r[:limit-1])) + "…"
	}
	return s
}

func tidy(s string, lines bool) string {
	s = escapes.ReplaceAllString(strings.ToValidUTF8(s, ""), "")
	s = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u2028", "\n", "\u2029", "\n").Replace(s)
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' && lines:
			return r
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
	for blankLines.MatchString(s) {
		s = blankLines.ReplaceAllString(s, "\n\n")
	}
	return strings.TrimSpace(s)
}
