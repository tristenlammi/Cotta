// devsshd runs the fake test SSH server on localhost so the Cotta UI can be
// tried end to end without a real machine. Development only.
//
//	go run ./cmd/devsshd [address] [questions]
//
// With a second argument it also asks questions at sign-in; see signIns.
//
// It can be a jump host: run a second one on another port and connect to that
// port through this one. Whatever host name is asked for, it only ever connects
// to this machine.
package main

import (
	"log"
	"maps"
	"net"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	"cotta/internal/testssh"
)

var (
	password = testssh.Prompt{Text: "Password: ", Want: "demo-password"}
	code     = testssh.Prompt{Text: "Verification code: ", Want: "123456"}
)

// signIns are the kinds of questions the server can ask. The code is 123456.
var signIns = map[string]*testssh.SignIn{
	// The password method, then a code.
	"code": {First: "password", Tries: 2, Rounds: []testssh.Round{{Prompts: []testssh.Prompt{code}}}},
	// Password and code as two questions in turn, as PAM asks them.
	"rounds": {Rounds: []testssh.Round{{Prompts: []testssh.Prompt{password}}, {Prompts: []testssh.Prompt{code}}}},
	// Both at once, with an instruction.
	"together": {Rounds: []testssh.Round{{Name: "Two-step sign-in", Instruction: "This server needs your password and a code from your authenticator app.",
		Prompts: []testssh.Prompt{password, code}}}},
	// A menu with a visible answer, all in one prompt as pam_duo sends it, then
	// a wait as if for an approval on a phone.
	"duo": {First: "password", Rounds: []testssh.Round{{Prompts: []testssh.Prompt{{Echo: true, Want: "1", Text: "Duo two-factor login for demo\n\n" +
		"Enter a passcode or select one of the following options:\n\n" +
		" 1. Duo Push to XXX-XXX-1234\n 2. Duo Push to iPad (iOS)\n 3. Phone call to XXX-XXX-1234\n 4. Phone call to XXX-XXX-9876\n" +
		" 5. SMS passcodes to XXX-XXX-1234 (next code starts with: 2)\n 6. SMS passcodes to XXX-XXX-9876\n\n" +
		"Passcode or option (1-6): "}}},
		{Instruction: "Pushed a login request to your device...", Pause: 8 * time.Second}}},
	// The password, then an approval on a phone that the server doesn't mention.
	"push": {First: "password", Silence: func() { time.Sleep(12 * time.Second) }},
	// A forced password change.
	"change": {Rounds: []testssh.Round{{Prompts: []testssh.Prompt{password}},
		{Instruction: "Your password has expired. Choose a new one.", Prompts: []testssh.Prompt{{Text: "New password: ", Want: "*"}, {Text: "Retype new password: ", Want: "*"}}}}},
}

func main() {
	addr := "127.0.0.1:2222"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	var in *testssh.SignIn
	if len(os.Args) > 2 {
		if in = signIns[os.Args[2]]; in == nil {
			log.Fatalf("unknown questions %q; choose one of: %s", os.Args[2], strings.Join(slices.Sorted(maps.Keys(signIns)), ", "))
		}
	}
	s, err := testssh.Start(addr, "demo", "demo-password")
	if err != nil {
		log.Fatal(err)
	}
	s.SetSignIn(in)
	s.SetForward(func(addr string) (string, error) {
		_, port, err := net.SplitHostPort(addr)
		return net.JoinHostPort("127.0.0.1", port), err
	})
	log.Printf("fake SSH server on %s — user demo, password demo-password", s.Addr)
	if in != nil {
		log.Printf("asking questions at sign-in (%s); the code is 123456", os.Args[2])
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	<-stop
}
