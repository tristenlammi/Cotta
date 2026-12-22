package api_test

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cotta/internal/testssh"
)

const testPassphrase = "correct horse battery"

var (
	askPassword = testssh.Round{Prompts: []testssh.Prompt{{Text: "Password: ", Want: "s3cret-pw"}}}
	askCode     = testssh.Round{Prompts: []testssh.Prompt{{Text: "Verification code: ", Want: "123456"}}}
	codeOnly    = &testssh.SignIn{First: "password", Rounds: []testssh.Round{askCode}}
)

// askingHost sets Cotta up with one trusted server that asks in's questions.
// authType is "password" (saved), "ask" or "key".
func (h *harness) askingHost(authType string, in *testssh.SignIn) any {
	h.t.Helper()
	h.do("POST", "/api/setup", map[string]any{"code": h.setupCode, "passphrase": testPassphrase})
	host, port := h.sshHostPort()
	_, probe := h.do("POST", "/api/probe", map[string]any{"host": host, "port": port})
	body := map[string]any{"name": "web-01", "user": "demo", "host": host, "port": port, "authType": authType, "hostKey": probe["hostKey"]}
	switch authType {
	case "password":
		body["password"] = "s3cret-pw"
	case "key":
		_, key := h.do("POST", "/api/keys", map[string]any{"name": "k", "generate": true})
		h.ssh.Authorize(key["publicKey"].(string))
		body["keyId"] = key["id"]
	}
	code, saved := h.do("POST", "/api/hosts", body)
	if code != http.StatusCreated {
		h.t.Fatalf("create host: %d %v", code, saved)
	}
	h.ssh.SetSignIn(in)
	return saved["id"]
}

// asked checks that a reply is a question with the given prompts.
func (h *harness) asked(code int, body map[string]any, prompts ...string) {
	h.t.Helper()
	var got []string
	qs, _ := body["questions"].([]any)
	for _, q := range qs {
		got = append(got, q.(map[string]any)["prompt"].(string))
	}
	if code != http.StatusAccepted || !slices.Equal(got, prompts) {
		h.t.Fatalf("expected questions %q, got %d %v", prompts, code, body)
	}
}

func (h *harness) answer(q map[string]any, answers ...string) (int, map[string]any) {
	h.t.Helper()
	return h.do("POST", "/api/signins/"+q["signin"].(string), map[string]any{"step": q["step"], "answers": answers})
}

// nothingLeft checks that no attempt, connection or shell remains.
func (h *harness) nothingLeft() {
	h.t.Helper()
	for end := time.Now().Add(5 * time.Second); h.ssh.Connections() > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			h.t.Fatalf("%d connections left open", h.ssh.Connections())
		}
	}
	if n := h.api.OpenSignins(); n != 0 {
		h.t.Fatalf("%d sign-ins left", n)
	}
	if n := len(h.mgr.List()); n != 0 {
		h.t.Fatalf("%d shells running", n)
	}
}

func TestSignInKinds(t *testing.T) {
	msg := func(text string) testssh.Round { return testssh.Round{Instruction: text} }
	type step struct {
		prompts []string
		answers []string
	}
	code := step{[]string{"Verification code:"}, []string{"123456"}}
	for name, tc := range map[string]struct {
		auth  string
		in    *testssh.SignIn
		steps []step
		pw    int // sign-ins with the password method
	}{
		"password only":                  {"password", nil, nil, 1},
		"key only":                       {"key", nil, nil, 0},
		"password in a question":         {"password", &testssh.SignIn{Rounds: []testssh.Round{askPassword}}, nil, 0},
		"password method, then code":     {"password", codeOnly, []step{code}, 1},
		"password round, then code":      {"password", &testssh.SignIn{Rounds: []testssh.Round{askPassword, askCode}}, []step{code}, 0},
		"both methods offered":           {"password", &testssh.SignIn{OrPassword: true, Rounds: []testssh.Round{askPassword, askCode}}, []step{code}, 0},
		"code, then password round":      {"password", &testssh.SignIn{Rounds: []testssh.Round{askCode, askPassword}}, []step{code}, 0},
		"code, then password method":     {"password", &testssh.SignIn{Rounds: []testssh.Round{askCode}, Last: "password"}, []step{code}, 1},
		"password and code in one round": {"password", &testssh.SignIn{Rounds: []testssh.Round{{Prompts: slices.Concat(askPassword.Prompts, askCode.Prompts)}}}, []step{code}, 0},
		"key, then code":                 {"key", &testssh.SignIn{First: "publickey", Rounds: []testssh.Round{askCode}}, []step{code}, 0},
		"code, then key":                 {"key", &testssh.SignIn{Rounds: []testssh.Round{askCode}, Last: "publickey"}, []step{code}, 0},
		"key, then password question":    {"key", &testssh.SignIn{First: "publickey", Rounds: []testssh.Round{askPassword}}, []step{{[]string{"Password:"}, []string{"s3cret-pw"}}}, 0},
		"code, then password unknown":    {"key", &testssh.SignIn{Rounds: []testssh.Round{askCode}, Last: "password"}, []step{code, {[]string{"Password"}, []string{"s3cret-pw"}}}, 1},
		"messages without questions":     {"password", &testssh.SignIn{Rounds: []testssh.Round{askPassword, msg("Welcome"), {}}}, nil, 0},
		"password change": {"password", &testssh.SignIn{Rounds: []testssh.Round{askPassword, {Instruction: "Your password has expired.", Prompts: []testssh.Prompt{{Text: "New password:", Want: "n3w"}, {Text: "Retype new password:", Want: "n3w"}}}}},
			[]step{{[]string{"New password:", "Retype new password:"}, []string{"n3w", "n3w"}}}, 0},
		"password asked twice": {"password", &testssh.SignIn{Rounds: []testssh.Round{askPassword, askPassword}},
			[]step{{[]string{"Password:"}, []string{"s3cret-pw"}}}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			id := h.askingHost(tc.auth, tc.in)
			status, body := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
			for _, s := range tc.steps {
				h.asked(status, body, s.prompts...)
				status, body = h.answer(body, s.answers...)
			}
			if status != http.StatusCreated || body["name"] != "web-01" {
				t.Fatalf("expected a session, got %d %v", status, body)
			}
			_, wait := h.attach(body["id"].(string))
			wait("$ ")
			if n := h.ssh.Passwords(); n != tc.pw {
				t.Errorf("password method used %d times, want %d", n, tc.pw)
			}
			h.mgr.CloseAll()
			h.nothingLeft()
		})
	}
}

func TestSignInQuestion(t *testing.T) {
	h := newHarness(t)
	id := h.askingHost("ask", &testssh.SignIn{First: "password", Rounds: []testssh.Round{
		{Name: "\x1b[1mTwo\x07-step", Instruction: "<b>Look</b>\r\n\u202eat your app" + strings.Repeat("!", 5000),
			Prompts: []testssh.Prompt{{Text: "Co\x00de\n: ", Want: "1"}, {Text: strings.Repeat("x", 5000), Echo: true, Want: "2"}}}}})
	code, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id, "password": "s3cret-pw"})
	h.asked(code, q, "Code :", strings.Repeat("x", 1999)+"…")
	if q["title"] != "Two-step" || !strings.HasPrefix(q["instruction"].(string), "<b>Look</b>\nat your app!!!") || len([]rune(q["instruction"].(string))) != 2000 {
		t.Errorf("text not cleaned: %q %q", q["title"], q["instruction"])
	}
	if s := q["server"].(map[string]any); s["name"] != "web-01" || s["addr"] != "demo@"+h.ssh.Addr {
		t.Errorf("server: %v", s)
	}
	echo := func(i int) any { return q["questions"].([]any)[i].(map[string]any)["echo"] }
	if echo(0) != false || echo(1) != true {
		t.Errorf("echo flags: %v", q["questions"])
	}
	if code, body := h.answer(q, "1"); code != http.StatusBadRequest {
		t.Errorf("too few answers: got %d %v", code, body)
	}
	if code, body := h.answer(q, "1", "2"); code != http.StatusCreated {
		t.Errorf("got %d %v", code, body)
	}
}

func TestWrongCodeThenRight(t *testing.T) {
	var logged bytes.Buffer
	defer log.SetOutput(log.Writer()) // as it is now
	log.SetOutput(&logged)
	for name, tries := range map[string]int{"asked again in the same exchange": 2, "asked again after a refusal": 1} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			id := h.askingHost("password", &testssh.SignIn{First: "password", Tries: tries, Rounds: []testssh.Round{askCode}})
			code, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
			h.asked(code, q, "Verification code:")
			if q["again"] != false {
				t.Error("the first question is marked as a repeat")
			}
			code, q = h.answer(q, "000000")
			h.asked(code, q, "Verification code:")
			if q["again"] != true {
				t.Error("the repeated question isn't marked")
			}
			if code, body := h.answer(q, "123456"); code != http.StatusCreated {
				t.Fatalf("right code: %d %v", code, body)
			}
			if got := h.ssh.Answers(); !slices.Equal(got, []string{"000000", "123456"}) {
				t.Errorf("the server received %q", got)
			}
		})
	}
	t.Run("never right", func(t *testing.T) {
		h := newHarness(t)
		id := h.askingHost("password", codeOnly)
		code, body := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
		for code == http.StatusAccepted {
			code, body = h.answer(body, "wrong-code")
		}
		if code != http.StatusUnprocessableEntity || body["code"] != "signin_failed" || strings.Contains(body["error"].(string), "wrong-code") {
			t.Fatalf("got %d %v", code, body)
		}
		if n := len(h.ssh.Answers()); n != 3 {
			t.Errorf("%d answers sent, want 3", n)
		}
		h.nothingLeft()
	})
	if s := logged.String(); strings.Contains(s, "wrong-code") || strings.Contains(s, "123456") || strings.Contains(s, "s3cret-pw") {
		t.Errorf("secrets in the log: %s", s)
	}
}

// The saved password is used once, and never where a code or anything else is
// asked for.
func TestPasswordNeverAnswersAnotherQuestion(t *testing.T) {
	h := newHarness(t)
	in := &testssh.SignIn{Rounds: []testssh.Round{{Prompts: []testssh.Prompt{
		{Text: "Verification code:", Want: "*"}, {Text: "One-time password:", Want: "*"}, {Text: "New password:", Want: "*"},
		{Text: "Password:", Echo: true, Want: "*"}, {Text: "", Want: "*"}}},
		{Instruction: "Enter your one-time code", Prompts: []testssh.Prompt{{Text: "Password:", Want: "*"}}}}}
	id := h.askingHost("password", in)
	code, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
	h.asked(code, q, "Verification code:", "One-time password:", "New password:", "Password:", "")
	code, q = h.answer(q, "a", "b", "c", "d", "e")
	h.asked(code, q, "Password:")
	if code, body := h.answer(q, "f"); code != http.StatusCreated {
		t.Fatalf("got %d %v", code, body)
	}
	if got := strings.Join(h.ssh.Answers(), ""); got != "abcdef" {
		t.Errorf("the server received %q", h.ssh.Answers())
	}

	// A wrong saved password fails as before, without a dialog.
	h2 := newHarness(t)
	id = h2.askingHost("password", &testssh.SignIn{OrPassword: true, Rounds: []testssh.Round{{Prompts: []testssh.Prompt{{Text: "Password:", Want: "changed"}}}}})
	if code, body := h2.do("POST", "/api/sessions", map[string]any{"hostId": id}); body["code"] != "auth_failed" {
		t.Errorf("wrong password: %d %v", code, body)
	}
	if n := len(h2.ssh.Answers()) + h2.ssh.Passwords(); n != 1 {
		t.Errorf("the password was sent %d times", n)
	}
}

// A server that waits for a phone shows its message meanwhile.
func TestMessageWhileWaiting(t *testing.T) {
	h := newHarness(t)
	id := h.askingHost("password", &testssh.SignIn{Rounds: []testssh.Round{askPassword, {Instruction: "Pushed a request to your phone", Pause: 2500 * time.Millisecond}}})
	code, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
	h.asked(code, q)
	if q["instruction"] != "Pushed a request to your phone" {
		t.Fatalf("got %v", q)
	}
	if code, body := h.do("POST", "/api/signins/"+q["signin"].(string), map[string]any{"step": q["step"]}); code != http.StatusCreated {
		t.Fatalf("after the approval: %d %v", code, body)
	}
}

// Servers put menus and messages in front of the question in the same prompt.
func TestPromptsWithSeveralLines(t *testing.T) {
	menu := "Duo two-factor login for demo\n\nEnter a passcode or select one of the following options:\n\n" +
		" 1. Duo Push to XXX-XXX-1234\n 2. Duo Push to iPad (iOS)\n 3. Phone call to XXX-XXX-1234\n 4. Phone call to XXX-XXX-9876\n" +
		" 5. SMS passcodes to XXX-XXX-1234 (next code starts with: 2)\n 6. SMS passcodes to XXX-XXX-9876\n 7. SMS passcodes to XXX-XXX-5555"
	if len(menu) <= 300 {
		t.Fatal("the menu is too short for this test")
	}
	for name, tc := range map[string]struct {
		prompt         string
		echo           bool
		message, label string // label "" = answered without the person
	}{
		"long menu":                 {menu + "\n\nPasscode or option (1-7): ", true, menu, "Passcode or option (1-7):"},
		"message, then password":    {"Welcome to web-01\nPassword: ", false, "", ""},
		"expired, then password":    {"Your password has expired\nPassword: ", false, "Your password has expired", "Password:"},
		"code named, then password": {"Enter your one-time code\nPassword: ", false, "Enter your one-time code", "Password:"},
		"message, then code":        {"Welcome to web-01\nVerification code: ", false, "Welcome to web-01", "Verification code:"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			id := h.askingHost("password", &testssh.SignIn{Rounds: []testssh.Round{{Prompts: []testssh.Prompt{{Text: tc.prompt, Echo: tc.echo, Want: "*"}}}}})
			code, body := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
			want := "s3cret-pw"
			if tc.label != "" {
				h.asked(code, body, tc.label)
				if got := body["questions"].([]any)[0].(map[string]any)["message"]; got != tc.message {
					t.Errorf("message: got %q, want %q", got, tc.message)
				}
				want = "1"
				code, body = h.answer(body, "1")
			}
			if code != http.StatusCreated {
				t.Fatalf("got %d %v", code, body)
			}
			if got := h.ssh.Answers(); !slices.Equal(got, []string{want}) {
				t.Errorf("the server received %q, want %q", got, want)
			}
		})
	}

	// The same when the message came in a round of its own.
	h := newHarness(t)
	id := h.askingHost("password", &testssh.SignIn{Rounds: []testssh.Round{{Instruction: "Enter your one-time code"}, {Prompts: []testssh.Prompt{{Text: "Password:", Want: "*"}}}}})
	code, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
	h.asked(code, q, "Password:")
}

// A server may send a request to a phone without saying so.
func TestSilentApproval(t *testing.T) {
	for _, end := range []string{"approved", "cancelled", "locked"} {
		t.Run(end, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			approve := make(chan struct{})
			id := h.askingHost("password", &testssh.SignIn{First: "password", Silence: func() { <-approve }})
			code, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
			h.asked(code, q)
			if q["title"] != "" || q["instruction"] != "" || q["server"].(map[string]any)["name"] != "web-01" {
				t.Errorf("got %v", q)
			}
			path := "/api/signins/" + q["signin"].(string)
			switch end {
			case "approved":
				time.AfterFunc(300*time.Millisecond, func() { close(approve) })
				if code, body := h.do("POST", path, map[string]any{"step": q["step"]}); code != http.StatusCreated {
					t.Fatalf("after the approval: %d %v", code, body)
				}
				return
			case "cancelled":
				h.do("DELETE", path, nil)
			case "locked":
				h.do("POST", "/api/lock", nil)
			}
			close(approve) // too late: nobody is there any more
			h.nothingLeft()
		})
	}
	t.Run("never approved", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.api.AnswerLimit = 5500 * time.Millisecond // stands in for the 60 seconds
		approve := make(chan struct{})
		id := h.askingHost("password", &testssh.SignIn{First: "password", Silence: func() { <-approve }})
		code, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
		h.asked(code, q)
		if code, body := h.do("POST", "/api/signins/"+q["signin"].(string), map[string]any{"step": q["step"]}); code != http.StatusBadGateway || body["code"] != "signin_timeout" {
			t.Errorf("got %d %v", code, body)
		}
		close(approve)
		h.nothingLeft()
	})
}

func TestSignInHostKeyFirst(t *testing.T) {
	h := newHarness(t)
	id := h.askingHost("password", codeOnly)
	h.ssh.Rekey()
	if code, body := h.do("POST", "/api/sessions", map[string]any{"hostId": id}); code != http.StatusConflict || body["code"] != "hostkey_changed" {
		t.Fatalf("got %d %v", code, body)
	}
	if h.ssh.Passwords() != 0 {
		t.Error("the password was sent to an unknown server")
	}
	h.nothingLeft()
}

// Every way a waiting sign-in can end leaves nothing behind.
func TestWaitingSignInEnds(t *testing.T) {
	var offset atomic.Int64
	for name, tc := range map[string]struct {
		end       func(h *harness, path string)
		status    int
		code      string
		limit     time.Duration
		signedOut bool
	}{
		"cancel":      {end: func(h *harness, path string) { h.do("DELETE", path, nil) }, status: 404, code: "signin_ended"},
		"lock":        {end: func(h *harness, _ string) { h.do("POST", "/api/lock", nil) }, status: 401, code: "locked", signedOut: true},
		"idle lock":   {end: func(*harness, string) { offset.Store(int64(2 * time.Hour)) }, status: 401, code: "locked", signedOut: true},
		"time out":    {end: func(*harness, string) {}, status: 422, code: "signin_timeout", limit: 700 * time.Millisecond},
		"server gone": {end: func(h *harness, _ string) { h.ssh.HangUp() }, status: 502, code: "signin_hung_up"},
		"signed out elsewhere": {end: func(h *harness, _ string) {
			other := h.newBrowser()
			doWith(h.t, other, h.srv.URL, "POST", "/api/unlock", map[string]any{"passphrase": testPassphrase})
			doWith(h.t, other, h.srv.URL, "POST", "/api/passphrase", map[string]any{"current": testPassphrase, "new": "another passphrase"})
		}, status: 401, code: "locked", signedOut: true},
	} {
		t.Run(name, func(t *testing.T) {
			offset.Store(0)
			h := newHarnessAt(t, func() time.Time { return time.Now().Add(time.Duration(offset.Load())) })
			h.api.AnswerLimit = tc.limit
			id := h.askingHost("password", codeOnly)
			code, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
			h.asked(code, q, "Verification code:")
			path := "/api/signins/" + q["signin"].(string)

			// One request is waiting for news when it ends.
			type reply struct {
				code int
				body map[string]any
			}
			got := make(chan reply, 1)
			go func() {
				res, body := doWith(t, h.client, h.srv.URL, "POST", path, map[string]any{"step": q["step"]})
				got <- reply{res.StatusCode, body}
			}()
			time.Sleep(200 * time.Millisecond)
			tc.end(h, path)
			select {
			case r := <-got:
				if r.code != tc.status || r.body["code"] != tc.code {
					t.Errorf("the waiting request got %d %v", r.code, r.body)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the waiting request never ended")
			}
			want := http.StatusNotFound
			if tc.signedOut {
				want = http.StatusUnauthorized
			}
			if code, body := h.answer(q, "123456"); code != want {
				t.Errorf("answering afterwards: got %d %v, want %d", code, body, want)
			}
			if len(h.ssh.Answers()) != 0 {
				t.Errorf("the server received %q", h.ssh.Answers())
			}
			h.nothingLeft()
		})
	}
}

func TestOtherBrowserCannotAnswer(t *testing.T) {
	h := newHarness(t)
	id := h.askingHost("password", codeOnly)
	_, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
	path := "/api/signins/" + q["signin"].(string)
	other := h.newBrowser()
	doWith(t, other, h.srv.URL, "POST", "/api/unlock", map[string]any{"passphrase": testPassphrase})
	for method, body := range map[string]any{"GET": nil, "POST": map[string]any{"step": q["step"], "answers": []string{"123456"}}, "DELETE": nil} {
		if res, body := doWith(t, other, h.srv.URL, method, path, body); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s from another browser: %d %v", method, res.StatusCode, body)
		}
	}
	// Changing the passphrase signs the other browser out but keeps this one's.
	if code, body := h.do("POST", "/api/passphrase", map[string]any{"current": testPassphrase, "new": "another passphrase"}); code != http.StatusOK {
		t.Fatalf("change: %d %v", code, body)
	}
	if code, body := h.answer(q, "123456"); code != http.StatusCreated {
		t.Fatalf("its own browser: %d %v", code, body)
	}
}

func TestWaitingSignInsAreLimited(t *testing.T) {
	h := newHarness(t)
	id := h.askingHost("password", codeOnly)
	var last map[string]any
	for range 8 {
		var code int
		code, last = h.do("POST", "/api/sessions", map[string]any{"hostId": id})
		h.asked(code, last, "Verification code:")
	}
	if code, body := h.do("POST", "/api/sessions", map[string]any{"hostId": id}); code != http.StatusConflict || body["code"] != "too_many" {
		t.Fatalf("ninth: %d %v", code, body)
	}
	h.do("DELETE", "/api/signins/"+last["signin"].(string), nil)
	code, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
	h.asked(code, q, "Verification code:")
	h.do("POST", "/api/lock", nil)
	h.nothingLeft()
}

// Waiting and peeking aren't use: the browser is signed out on time.
func TestPeekingDoesNotRenew(t *testing.T) {
	var offset atomic.Int64
	h := newHarnessAt(t, func() time.Time { return time.Now().Add(time.Duration(offset.Load())) })
	id := h.askingHost("password", codeOnly)
	_, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
	path := "/api/signins/" + q["signin"].(string)
	offset.Store(int64(40 * time.Minute))
	if code, body := h.do("GET", path, nil); code != http.StatusOK || body["done"] != false {
		t.Fatalf("peek: %d %v", code, body)
	}
	offset.Store(int64(61 * time.Minute))
	if code, _ := h.do("GET", path, nil); code != http.StatusUnauthorized {
		t.Fatalf("peek after the idle limit: got %d, want 401", code)
	}
}

func TestNoGoroutinesLeft(t *testing.T) {
	h := newHarness(t)
	id := h.askingHost("password", codeOnly)
	once := func() {
		_, q := h.do("POST", "/api/sessions", map[string]any{"hostId": id})
		h.do("DELETE", "/api/signins/"+q["signin"].(string), nil)
		h.nothingLeft()
	}
	once()
	time.Sleep(200 * time.Millisecond)
	before := runtime.NumGoroutine()
	for range 20 {
		once()
	}
	for end := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before+5; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			raw := make([]byte, 1<<16)
			t.Fatalf("%d goroutines, %d before:\n%s", runtime.NumGoroutine(), before, raw[:runtime.Stack(raw, true)])
		}
	}
}

func TestSignInRoutesNeedSignIn(t *testing.T) {
	h := newHarness(t)
	for _, m := range []string{"GET", "POST", "DELETE"} {
		if code, _ := h.do(m, "/api/signins/abc", nil); code != http.StatusUnauthorized {
			t.Errorf("%s while locked: got %d, want 401", m, code)
		}
	}
	h.do("POST", "/api/setup", map[string]any{"code": h.setupCode, "passphrase": testPassphrase})
	raw, _ := json.Marshal(map[string]any{"step": 1})
	req, _ := http.NewRequest("POST", h.srv.URL+"/api/signins/abc", bytes.NewReader(raw))
	res, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("without the X-Cotta header: got %d, want 403", res.StatusCode)
	}
}
