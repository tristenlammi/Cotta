package testssh

import (
	"errors"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

// SignIn makes the server ask questions of its own (keyboard-interactive).
type SignIn struct {
	// First is a method that must succeed before the questions: "password",
	// "publickey", or "" for none.
	First string
	// Silence, if set, runs before the questions and holds up the server
	// without a word, as when it waits for an approval on a phone.
	Silence func()
	// Rounds are asked in order; all must be answered right.
	Rounds []Round
	// Tries is how often a wrongly answered round is asked in all before the
	// exchange fails; 0 = once.
	Tries int
	// OrPassword also accepts the password on its own, as many servers do.
	OrPassword bool
	// Last is a method that must succeed after the questions, or "".
	Last string
}

type Round struct {
	Name        string
	Instruction string
	Prompts     []Prompt
	Pause       time.Duration // silence after the round is answered, as when waiting for a phone
}

type Prompt struct {
	Text string
	Echo bool
	Want string // "*" accepts anything
}

// SetSignIn turns questions on, or off again with nil. It applies to
// connections made afterwards.
func (s *Server) SetSignIn(in *SignIn) {
	s.mu.Lock()
	s.signIn = in
	s.mu.Unlock()
}

// Answers returns every keyboard-interactive answer received so far.
func (s *Server) Answers() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.answers)
}

// Passwords returns how many sign-ins with the password method were tried.
func (s *Server) Passwords() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.passwords)
}

// Received returns everything typed or sent to the server at sign-in so far:
// passwords and answers.
func (s *Server) Received() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Concat(s.passwords, s.answers)
}

// Connections is the number of connections open right now.
func (s *Server) Connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// HangUp closes every open connection.
func (s *Server) HangUp() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		c.Close()
	}
}

// askQuestions changes cfg so that signing in follows in.
func (s *Server) askQuestions(cfg *ssh.ServerConfig, in *SignIn) {
	password, key := cfg.PasswordCallback, cfg.PublicKeyCallback
	then := func(next ssh.ServerAuthCallbacks) error { return &ssh.PartialSuccessError{Next: next} }

	questions := func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		if in.Silence != nil {
			in.Silence()
		}
		for _, r := range in.Rounds {
			if err := s.askRound(ask, r, max(1, in.Tries)); err != nil {
				return nil, err
			}
		}
		switch in.Last {
		case "password":
			return nil, then(ssh.ServerAuthCallbacks{PasswordCallback: password})
		case "publickey":
			return nil, then(ssh.ServerAuthCallbacks{PublicKeyCallback: key})
		}
		return nil, nil
	}
	second := ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: questions}

	cfg.PasswordCallback, cfg.PublicKeyCallback = nil, nil
	switch in.First {
	case "password":
		cfg.PasswordCallback = func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if _, err := password(c, pw); err != nil {
				return nil, err
			}
			return nil, then(second)
		}
	case "publickey":
		cfg.PublicKeyCallback = key
		cfg.VerifiedPublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey, *ssh.Permissions, string) (*ssh.Permissions, error) {
			return nil, then(second)
		}
	default:
		cfg.KeyboardInteractiveCallback = questions
		if in.OrPassword {
			cfg.PasswordCallback = password
		}
	}
}

func (s *Server) askRound(ask ssh.KeyboardInteractiveChallenge, r Round, tries int) error {
	texts, echos := []string{}, []bool{}
	for _, p := range r.Prompts {
		texts, echos = append(texts, p.Text), append(echos, p.Echo)
	}
	for range tries {
		got, err := ask(r.Name, r.Instruction, texts, echos)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.answers = append(s.answers, got...)
		s.mu.Unlock()
		time.Sleep(r.Pause)
		right := true
		for i, p := range r.Prompts {
			right = right && (p.Want == "*" || got[i] == p.Want)
		}
		if right {
			return nil
		}
	}
	return errors.New("denied")
}
