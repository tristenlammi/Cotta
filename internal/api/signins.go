package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"cotta/internal/auth"
	"cotta/internal/session"
	"cotta/internal/sshx"
	"cotta/internal/store"
)

// A signin is one attempt to connect, from the first dial until its result
// has been handed to the browser that started it. Most finish within the
// request that starts them. When a server asks something, that request answers
// with the question instead, and the browser goes on under /api/signins/{id}.
//
// Questions and results live only here, in memory. Answers aren't kept at all:
// they pass straight through to the SSH handshake.

const (
	maxWaiting    = 8                // sign-ins waiting for a person at once
	signinHold    = 25 * time.Second // how long a request waits for news before it says "nothing yet"
	noticeDelay   = time.Second      // a message without questions is shown only if the server then takes longer
	unclaimedKept = 30 * time.Second // how long a result waits for its browser
	ownerCheck    = time.Second
	maxAnswer     = 4096 // bytes
)

var (
	errSigninGone     = errors.New("sign-in has ended")
	errSigninLocked   = errors.New("the browser was signed out")
	errTooManyWaiting = errors.New("too many sign-ins are waiting")
)

// signinServer says which server a question comes from. One attempt may
// involve several.
type signinServer struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Addr string `json:"addr"`
}

type questionJSON struct {
	Message string `json:"message"` // the server's lines before the question
	Prompt  string `json:"prompt"`
	Echo    bool   `json:"echo"`
}

// signinStep is what the browser shows. Without questions there is nothing to
// answer, only to wait for; without any text either, the server is silent and
// the browser says so in its own words.
type signinStep struct {
	ID          string         `json:"signin"`
	Step        int            `json:"step"`
	Server      signinServer   `json:"server"`
	Title       string         `json:"title"`
	Instruction string         `json:"instruction"`
	Questions   []questionJSON `json:"questions"`
	Again       bool           `json:"again"` // the previous answer wasn't accepted
}

type signin struct {
	id         string
	owner      *auth.Session
	host       *store.Host
	cols, rows int
	cancel     context.CancelCauseFunc

	waiting bool // counts towards maxWaiting; guarded by signins.mu

	mu      sync.Mutex
	changed chan struct{} // closed and replaced whenever something below changes
	step    signinStep
	since   time.Time     // when step was set
	seen    bool          // step has been sent to the browser
	reply   chan []string // set while step has questions nobody answered yet
	asked   int64         // id of the last server whose question was put to the person
	done    bool
	client  *ssh.Client
	err     error
	expire  *time.Timer
}

// signins holds every attempt that hasn't ended. The zero value is ready.
type signins struct {
	mu  sync.Mutex
	all map[string]*signin
}

// startSignin runs dial in the background on behalf of s.owner. dial may
// sign in to several servers in turn, each with its own asker and stalled.
func (a *API) startSignin(s *signin, dial func(context.Context) (*ssh.Client, error)) {
	raw := make([]byte, 16)
	rand.Read(raw)
	s.id = hex.EncodeToString(raw)
	s.changed = make(chan struct{})
	ctx, cancel := context.WithCancelCause(context.Background())
	s.cancel = cancel
	g := &a.signins
	g.mu.Lock()
	if g.all == nil {
		g.all = map[string]*signin{}
	}
	g.all[s.id] = s
	g.mu.Unlock()

	go func() { // ends the attempt once its browser is signed out, also by the idle lock
		tick := time.NewTicker(ownerCheck)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if !a.Auth.SessionAlive(s.owner) {
					g.end(s, errSigninLocked)
					return
				}
			}
		}
	}()
	go func() {
		client, err := dial(ctx)
		g.finish(s, client, err)
		cancel(nil)
	}()
}

// finish records the result and keeps it briefly for the browser to collect.
func (g *signins) finish(s *signin, client *ssh.Client, err error) {
	s.mu.Lock()
	if s.done { // ended meanwhile
		s.mu.Unlock()
		if client != nil {
			client.Close()
		}
		return
	}
	s.done, s.client, s.err, s.reply = true, client, err, nil
	s.expire = time.AfterFunc(unclaimedKept, func() { g.end(s, errSigninGone) })
	s.announce()
	s.mu.Unlock()
}

// end stops s, whatever it is doing, and forgets it.
func (g *signins) end(s *signin, cause error) {
	g.forget(s)
	s.cancel(cause)
	s.mu.Lock()
	client := s.client
	s.done, s.client, s.err, s.reply = true, nil, cause, nil
	if s.expire != nil {
		s.expire.Stop()
	}
	s.announce()
	s.mu.Unlock()
	if client != nil {
		client.Close()
	}
}

// claim hands over the result of a finished attempt, once.
func (g *signins) claim(s *signin) (*ssh.Client, error) {
	g.forget(s)
	s.mu.Lock()
	defer s.mu.Unlock()
	client, err := s.client, s.err
	s.client, s.err = nil, errSigninGone
	if s.expire != nil {
		s.expire.Stop()
	}
	return client, err
}

func (g *signins) forget(s *signin) {
	g.mu.Lock()
	delete(g.all, s.id)
	g.mu.Unlock()
}

// endExcept ends every attempt that doesn't belong to keep; nil ends all.
func (g *signins) endExcept(keep *auth.Session) {
	g.mu.Lock()
	var gone []*signin
	for _, s := range g.all {
		if keep == nil || s.owner != keep {
			gone = append(gone, s)
		}
	}
	g.mu.Unlock()
	for _, s := range gone {
		g.end(s, errSigninLocked)
	}
}

// admit reserves one of the places for sign-ins that wait for a person.
func (g *signins) admit(s *signin) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s.waiting {
		return true
	}
	n := 0
	for _, o := range g.all {
		if o.waiting {
			n++
		}
	}
	s.waiting = n < maxWaiting
	return s.waiting
}

// announce wakes everyone waiting for news. The caller holds s.mu.
func (s *signin) announce() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// asker puts the questions of one server to the browser that owns s.
func (g *signins) asker(s *signin, server signinServer) sshx.Asker {
	return func(ctx context.Context, r sshx.Round) ([]string, error) {
		if !g.admit(s) {
			if len(r.Questions) == 0 {
				return nil, nil // just a message; the sign-in may well go on without it
			}
			return nil, errTooManyWaiting
		}
		step := signinStep{ID: s.id, Server: server, Title: r.Name, Instruction: r.Instruction, Again: r.Again, Questions: []questionJSON{}}
		for _, q := range r.Questions {
			step.Questions = append(step.Questions, questionJSON{Message: q.Message, Prompt: q.Prompt, Echo: q.Echo})
		}

		s.mu.Lock()
		if s.done {
			s.mu.Unlock()
			return nil, errSigninGone
		}
		if old := s.step; old.Step > 0 && !s.seen && len(old.Questions) == 0 && old.Server == server && old.Instruction != "" {
			// The previous message was never shown; it belongs with this one.
			step.Instruction = sshx.CleanText(old.Instruction+"\n"+step.Instruction, 2000, true)
		}
		step.Step = s.step.Step + 1
		s.step, s.since, s.seen = step, time.Now(), false
		var reply chan []string
		if len(step.Questions) > 0 {
			reply = make(chan []string, 1)
			s.reply, s.asked = reply, server.ID
		}
		s.announce()
		s.mu.Unlock()

		if reply == nil {
			return nil, nil
		}
		select {
		case answers := <-reply:
			return answers, nil
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
}

// stalled returns the counterpart of asker for a server that is silent: it
// shows that there is nothing to do but wait, or approve the sign-in elsewhere.
func (g *signins) stalled(s *signin, server signinServer) func() {
	return func() {
		if !g.admit(s) {
			return // it goes on without telling, as with a message
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		showing := s.step.Step > 0 && s.step.Server == server && len(s.step.Questions) == 0 && s.step.Title+s.step.Instruction != ""
		if s.done || s.reply != nil || showing { // over, or the server's own words are up
			return
		}
		s.step = signinStep{ID: s.id, Step: s.step.Step + 1, Server: server, Questions: []questionJSON{}}
		s.since, s.seen = time.Now().Add(-noticeDelay), false // it has been long enough already
		s.announce()
	}
}

// answer passes on the answers to a step. Answers to a step that is already
// over are ignored: the browser is repeating a request whose reply it lost.
func (s *signin) answer(step int, answers []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reply == nil || s.step.Step != step {
		return true
	}
	if len(answers) != len(s.step.Questions) {
		return false
	}
	for _, v := range answers {
		if len(v) > maxAnswer {
			return false
		}
	}
	s.reply <- answers
	s.reply = nil
	// Until the server speaks again there is only waiting left to show.
	s.step.Title, s.step.Instruction, s.step.Questions, s.step.Again = "", "", []questionJSON{}, false
	s.announce()
	return true
}

// wait returns the first step after the given one, or done once there is a
// result to claim. After hold it returns the current step again; 0 = no limit.
func (s *signin) wait(ctx context.Context, after int, hold time.Duration) (step signinStep, done bool, err error) {
	var holdOver <-chan time.Time
	if hold > 0 {
		t := time.NewTimer(hold)
		defer t.Stop()
		holdOver = t.C
	}
	for {
		s.mu.Lock()
		if s.done {
			s.mu.Unlock()
			return signinStep{}, true, nil
		}
		var soon <-chan time.Time
		if s.step.Step > after {
			early := noticeDelay - time.Since(s.since)
			if len(s.step.Questions) > 0 || early <= 0 {
				s.seen = true
				step = s.step
				s.mu.Unlock()
				return step, false, nil
			}
			soon = time.After(early)
		}
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-changed:
		case <-soon:
		case <-holdOver:
			s.mu.Lock()
			step = s.step
			s.seen = true
			s.mu.Unlock()
			return step, false, nil
		case <-ctx.Done():
			return signinStep{}, false, ctx.Err()
		}
	}
}

// ---- routes ----

// ownSignin finds the attempt named in the path if it belongs to the browser
// that asks. Someone else's looks just like one that has ended.
func (a *API) ownSignin(w http.ResponseWriter, r *http.Request) *signin {
	a.signins.mu.Lock()
	s := a.signins.all[r.PathValue("id")]
	a.signins.mu.Unlock()
	if s == nil || s.owner != a.Auth.Session(r) {
		fail(w, http.StatusNotFound, "signin_ended", "That sign-in has ended. Connect again.")
		return nil
	}
	return s
}

// continueSignin takes the answers to a step, if it has any left to answer,
// and replies like POST /api/sessions once the server has reacted.
func (a *API) continueSignin(w http.ResponseWriter, r *http.Request) {
	s := a.ownSignin(w, r)
	if s == nil {
		return
	}
	var b struct {
		Step    int      `json:"step"`
		Answers []string `json:"answers"` // left out = just wait for news
	}
	if !readJSON(w, r, &b) {
		return
	}
	if b.Answers != nil && !s.answer(b.Step, b.Answers) {
		fail(w, http.StatusBadRequest, "bad_request", "Those answers don't fit the server's questions.")
		return
	}
	step, done, err := s.wait(r.Context(), b.Step, signinHold)
	if err != nil {
		return // the browser is gone; it may come back, a phone often does
	}
	a.replySignin(w, r, s, step, done)
}

// peekSignin tells an open dialog whether its question still stands. It
// neither waits nor takes the result, and isn't use of the vault.
func (a *API) peekSignin(w http.ResponseWriter, r *http.Request) {
	s := a.ownSignin(w, r)
	if s == nil {
		return
	}
	s.mu.Lock()
	out := map[string]any{"step": s.step.Step, "done": s.done}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

func (a *API) cancelSignin(w http.ResponseWriter, r *http.Request) {
	s := a.ownSignin(w, r)
	if s == nil {
		return
	}
	a.signins.end(s, errSigninGone)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// replySignin answers with the next question, or with the result: a running
// session or the reason there is none.
func (a *API) replySignin(w http.ResponseWriter, r *http.Request, s *signin, step signinStep, done bool) {
	if !done {
		writeJSON(w, http.StatusAccepted, step)
		return
	}
	client, err := a.signins.claim(s)
	if client != nil && !a.Auth.SessionAlive(s.owner) {
		client.Close()
		client, err = nil, errSigninLocked
	}
	h := s.host
	at := &hopError{host: h, err: err} // where it failed: here, or on the way
	errors.As(err, &at)
	fail := func(w http.ResponseWriter, status int, code, msg string) { failAt(w, at.host, status, code, msg) }
	var hk *sshx.HostKeyError
	switch {
	case errors.As(err, &hk):
		code := "hostkey_unknown"
		if hk.Changed {
			code = "hostkey_changed"
		}
		writeJSON(w, http.StatusConflict, map[string]any{
			"code": code, "error": hk.Error(),
			"fingerprint": hk.Fingerprint, "keyType": hk.KeyType,
			"pinnedFingerprint": hk.PinnedFingerprint, "hostKey": hk.Offered,
			"server": serverOf(at.host), "via": at.viaName(),
		})
		return
	case sshx.IsAuthFailure(err) && s.wasAskedBy(at.host):
		fail(w, http.StatusUnprocessableEntity, "signin_failed", "The server didn't accept that sign-in. Check your answers and connect again.")
		return
	case sshx.IsAuthFailure(err):
		msg := "The server didn't accept that " + map[string]string{"key": "key", "password": "password", "ask": "password"}[at.host.AuthType] + "."
		fail(w, http.StatusUnprocessableEntity, "auth_failed", msg)
		return
	case errors.Is(err, errSigninLocked):
		fail(w, http.StatusUnauthorized, "locked", "Locked. Sign in again.")
		return
	case errors.Is(err, errSigninGone):
		fail(w, http.StatusNotFound, "signin_ended", "That sign-in has ended. Connect again.")
		return
	case errors.Is(err, errTooManyWaiting):
		fail(w, http.StatusConflict, "too_many", "Too many sign-ins are waiting for an answer. Finish or cancel one first.")
		return
	case errors.Is(err, sshx.ErrNoAnswer):
		fail(w, http.StatusUnprocessableEntity, "signin_timeout", "Time ran out before the server got an answer. Connect again.")
		return
	case errors.Is(err, sshx.ErrStalled):
		fail(w, http.StatusBadGateway, "signin_timeout", "Time ran out while waiting for the server to finish the sign-in. Connect again.")
		return
	case errors.Is(err, sshx.ErrHungUp) && at.via != nil: // either of them may have closed it
		fail(w, http.StatusBadGateway, "signin_hung_up", "The connection through "+at.via.Name+" was closed before sign-in was finished. Connect again.")
		return
	case errors.Is(err, sshx.ErrHungUp):
		fail(w, http.StatusBadGateway, "signin_hung_up", "The server closed the connection before sign-in was finished. Connect again.")
		return
	case errors.Is(err, sshx.ErrTooManyQuestions):
		fail(w, http.StatusBadGateway, "signin_failed", "The server asked too many questions, so Cotta stopped.")
		return
	case err != nil:
		who, msg := at.blame()
		failAt(w, who, http.StatusBadGateway, "unreachable", msg)
		return
	}

	sess, err := a.Sessions.Start(client, h.ID, h.Name, serverOf(h).Addr, device(r), s.cols, s.rows)
	if errors.Is(err, session.ErrTooMany) {
		fail(w, http.StatusConflict, "too_many", err.Error())
		return
	}
	if err != nil {
		fail(w, http.StatusBadGateway, "shell_failed", "Signed in, but the server wouldn't open a shell: "+err.Error())
		return
	}
	a.Store.TouchHost(h.ID)
	writeJSON(w, http.StatusCreated, sess.Info())
}

func (s *signin) wasAskedBy(h *store.Host) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked == h.ID
}
