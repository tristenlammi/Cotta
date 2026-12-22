package sshx

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"cotta/internal/testssh"
)

func TestAsksForPassword(t *testing.T) {
	for prompt, want := range map[string]bool{
		"Password:": true, "Password: ": true, "password": true, "demo@newton's password: ": true, "(demo@web-01) Password: ": true,
		"Enter your password:": true, "Password for demo@web-01:": true, "demo's password:": true, "LDAP Password:": true,
		"UNIX password: ": true, "Passwort: ": true, "Mot de passe :": true, "パスワード：": true,

		"": false, "Verification code: ": false, "Password & verification code: ": false, "One-time password (OATH) for `demo': ": false,
		"New password: ": false, "Retype new password: ": false, "(current) UNIX password: ": false, "Password again:": false,
		"Neues Passwort:": false, "Passcode or option (1-3): ": false, "Dynamic password:": false, "RADIUS password:": false,
		"Password or token:": false, "Password + OTP:": false, "Enter PASSCODE:": false, "Passphrase:": false, "Password Password:": false,
		"Your password will expire. Code:": false,
	} {
		if got := asksForPassword(CleanText(prompt, maxText, false), "demo", "web-01:22"); got != want {
			t.Errorf("%q: got %v, want %v", prompt, got, want)
		}
	}
}

func TestMentionsOther(t *testing.T) {
	both := []string{"Password:", "Verification code:"}
	for _, tc := range []struct {
		text    string
		prompts []string
		want    bool
	}{
		{"", both[:1], false},
		{"Welcome to web-01", both[:1], false},
		{"Enter your password and the code from your authenticator app", both, false},
		{"Enter the code from your authenticator app", both[:1], true},
		{"Your password has expired", both[:1], true},
		{"Choose a new password. A code follows.", both, true},
	} {
		if got := mentionsOther(tc.text, "", tc.prompts); got != tc.want {
			t.Errorf("%q with %q: got %v, want %v", tc.text, tc.prompts, got, tc.want)
		}
	}
	// Right before the question, a code is about that question.
	if !mentionsOther("", "Enter your one-time code", both) || mentionsOther("", "Welcome", both) {
		t.Error("the lines before the question are judged wrongly")
	}
}

func TestSplitPrompt(t *testing.T) {
	for raw, want := range map[string][2]string{
		"Password: ":                          {"", "Password:"},
		"Welcome\nPassword: ":                 {"Welcome", "Password:"},
		"Menu\r\n\r\n 1. Push\r\n\r\nOption:": {"Menu\n\n 1. Push", "Option:"},
		"Code:\n\n  \x1b[0m\n":                {"", "Code:"},
		"Hello\nEnter your code\n> ":          {"Hello", "Enter your code >"},
		"\n\n":                                {"", ""},
		"?":                                   {"", "?"},
	} {
		if message, question := splitPrompt(raw); message != want[0] || question != want[1] {
			t.Errorf("%q: got %q and %q, want %q", raw, message, question, want)
		}
	}
	// However long the rest is, the question survives.
	message, question := splitPrompt(strings.Repeat("spam and more spam\n", 10000) + "Code:")
	if question != "Code:" || len([]rune(message)) > maxText {
		t.Errorf("long prompt: question %q, %d characters before it", question, len([]rune(message)))
	}
}

func TestCleanText(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b[31mCode\x1b[0m:\x07 ": "Code:",
		"\x1b]0;title\x07Code":      "Code",
		"a\r\nb\n\n\n\n\nc":         "a\nb\n\nc",
		"safe\u202egnp.exe\u200b":   "safegnp.exe",
		"bad\xff\xfeutf8\x00":       "badutf8",
		"tab\there":                 "tab here",
		"<b>text</b>":               "<b>text</b>",
	} {
		if got := CleanText(in, 100, true); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	if got := CleanText("one\ntwo", 100, false); got != "one two" {
		t.Errorf("single line: %q", got)
	}
	if got := []rune(CleanText(strings.Repeat("é", 5000), 300, false)); len(got) != 300 || got[299] != '…' {
		t.Errorf("long text: %d characters", len(got))
	}
}

// server starts a fake one that asks in's questions and returns Params for it.
func server(t *testing.T, in *testssh.SignIn) (*testssh.Server, Params) {
	t.Helper()
	s, err := testssh.Start("127.0.0.1:0", "demo", "s3cret-pw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	s.SetSignIn(in)
	return s, Params{Addr: s.Addr, User: "demo", PinnedKey: string(ssh.MarshalAuthorizedKey(s.HostKey.PublicKey()))}
}

func round(text, want string) testssh.Round {
	return testssh.Round{Prompts: []testssh.Prompt{{Text: text, Want: want}}}
}

// The time a person takes doesn't count against the server's limit.
func TestPersonsTimeIsNotTheServers(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	defer c1.Close()
	wc := watchConn(c1)
	go wc.Read(make([]byte, 1)) // as the library does while it waits
	hs := &handshake{ctx: context.Background(), conn: wc, deadline: time.Now().Add(200 * time.Millisecond), personBy: time.Now().Add(time.Minute)}
	hs.p.Ask = func(context.Context, Round) ([]string, error) {
		time.Sleep(400 * time.Millisecond)
		return []string{"1"}, nil
	}
	wc.SetDeadline(hs.deadline)
	if _, err := hs.ask(Round{Questions: []Question{{Prompt: "Code:"}}}); err != nil {
		t.Fatal(err)
	}
	if err := wc.failure(); err != nil {
		t.Fatalf("the connection timed out meanwhile: %v", err)
	}
	if left := time.Until(hs.deadline); left < 50*time.Second || left > approvalLimit {
		t.Errorf("%v left for the server", left)
	}
}

// Once a sign-in method is under way a server may be silent for longer, but
// not before, and not for ever.
func TestSilentServer(t *testing.T) {
	// Signs in with only 300 ms left for everything before the first method.
	in := &testssh.SignIn{First: "password", Silence: func() { time.Sleep(700 * time.Millisecond) }}
	_, p := server(t, in)
	p.Password = "s3cret-pw"
	conn, err := net.Dial("tcp", p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	wc := watchConn(conn)
	hs := &handshake{ctx: context.Background(), p: p, conn: wc, deadline: time.Now().Add(300 * time.Millisecond)}
	cfg := &ssh.ClientConfig{User: "demo", HostKeyCallback: ssh.InsecureIgnoreHostKey(), AuthCallback: hs.next}
	wc.SetDeadline(hs.deadline)
	c, _, _, err := ssh.NewClientConn(wc, p.Addr, cfg)
	if err != nil {
		t.Fatalf("approved after a silence: %v", err)
	}
	c.Close()
	if left := time.Until(hs.deadline); left > approvalLimit {
		t.Errorf("the limit is %v from now", left)
	}

	// Never approved.
	p.AnswerLimit = 300 * time.Millisecond
	if _, err := Dial(context.Background(), p); !errors.Is(err, ErrStalled) {
		t.Fatalf("never approved: got %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() // accepts by itself and never says a word
	silent, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	silent.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, _, _, err := ssh.NewClientConn(watchConn(silent), "", cfg); err == nil {
		t.Fatal("a silent server was not given up on")
	}
}

func TestQuestionsAreLimited(t *testing.T) {
	for name, in := range map[string]*testssh.SignIn{
		"rounds":    {Tries: 1000, Rounds: []testssh.Round{round("Code:", "never")}},
		"questions": {Rounds: []testssh.Round{{Prompts: make([]testssh.Prompt, maxQuestions+1)}}},
	} {
		_, p := server(t, in)
		p.Ask = func(_ context.Context, r Round) ([]string, error) { return make([]string, len(r.Questions)), nil }
		if _, err := Dial(context.Background(), p); !errors.Is(err, ErrTooManyQuestions) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// A server that says goodbye without closing the connection is noticed too.
func TestGoodbyeWhileWaiting(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	hung := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	watchConn(c1).watch(ctx, func() { close(hung) }) // nobody reads from it
	select {
	case <-hung:
	default:
		t.Fatal("not noticed")
	}
}

// The host key is checked before anything is asked or answered.
func TestHostKeyBeforeQuestions(t *testing.T) {
	s, p := server(t, &testssh.SignIn{Rounds: []testssh.Round{round("Password:", "s3cret-pw"), round("Code:", "1")}})
	p.Password = "s3cret-pw"
	p.Ask = func(context.Context, Round) ([]string, error) { t.Error("asked"); return nil, errors.New("no") }
	pinned := p.PinnedKey
	for _, key := range []string{"", pinned} {
		s.Rekey()
		p.PinnedKey = key
		var hk *HostKeyError
		if _, err := Dial(context.Background(), p); !errors.As(err, &hk) || hk.Changed != (key != "") {
			t.Fatalf("got %v", err)
		}
	}
	if len(s.Answers()) != 0 || s.Passwords() != 0 {
		t.Fatalf("the server received %q", s.Answers())
	}
}
