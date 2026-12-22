package api_test

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"cotta/internal/testssh"
)

// chain is Cotta with several servers, each reached through the one before.
type chain struct {
	*harness
	srv   []*testssh.Server
	ids   []any
	saved []map[string]any // what was sent to save each
}

var chainNames = []string{"one", "two", "three"}

// newChain starts a server for each kind of sign-in given ("password", "ask" or
// "key"), called one, two and three. The password of one is pw-one, and so on.
// From the second on they are saved under a name that only the server before
// knows, such as two.inner.
func newChain(h *harness, trusted bool, authTypes ...string) *chain {
	h.t.Helper()
	h.do("POST", "/api/setup", map[string]any{"code": h.setupCode, "passphrase": testPassphrase})
	c := &chain{harness: h}
	for i, authType := range authTypes {
		name := chainNames[i]
		s, err := testssh.Start("127.0.0.1:0", "demo", "pw-"+name)
		if err != nil {
			h.t.Fatal(err)
		}
		h.t.Cleanup(s.Close)
		host, portText, _ := net.SplitHostPort(s.Addr)
		port, _ := strconv.Atoi(portText)
		body := map[string]any{"name": name, "user": "demo", "host": host, "port": port, "authType": authType}
		if i > 0 {
			body["host"], body["port"], body["jumpHostId"] = name+".inner", 22, c.ids[i-1]
			c.srv[i-1].SetForward(func(addr string) (string, error) {
				if addr != name+".inner:22" {
					return "", errors.New("unknown host")
				}
				return s.Addr, nil
			})
		}
		if trusted {
			body["hostKey"] = string(ssh.MarshalAuthorizedKey(s.HostKey.PublicKey()))
		}
		switch authType {
		case "password":
			body["password"] = "pw-" + name
		case "key":
			_, key := h.do("POST", "/api/keys", map[string]any{"name": name, "generate": true})
			s.Authorize(key["publicKey"].(string))
			body["keyId"] = key["id"]
		}
		code, saved := h.do("POST", "/api/hosts", body)
		if code != http.StatusCreated {
			h.t.Fatalf("create %s: %d %v", name, code, saved)
		}
		c.srv, c.ids, c.saved = append(c.srv, s), append(c.ids, saved["id"]), append(c.saved, body)
	}
	return c
}

// connect starts a session on the last server, with typed passwords by name.
func (c *chain) connect(typed map[string]string) (int, map[string]any) {
	c.t.Helper()
	passwords := map[string]string{}
	for name, pw := range typed {
		passwords[jsonID(c.ids[slices.Index(chainNames, name)])] = pw
	}
	return c.do("POST", "/api/sessions", map[string]any{"hostId": c.ids[len(c.ids)-1], "passwords": passwords})
}

// about checks a reply's code and the server it names.
func (c *chain) about(status int, body map[string]any, code, name string) {
	c.t.Helper()
	server, _ := body["server"].(map[string]any)
	if body["code"] != code || server["name"] != name || server["id"] != c.ids[slices.Index(chainNames, name)] {
		c.t.Fatalf("got %d %v, want %s about %s", status, body, code, name)
	}
}

func (c *chain) received(want ...[]string) {
	c.t.Helper()
	for i, s := range c.srv {
		if got := s.Received(); !slices.Equal(got, want[i]) {
			c.t.Errorf("%s received %q, want %q", chainNames[i], got, want[i])
		}
	}
}

func (c *chain) nothingLeft() {
	c.t.Helper()
	for i, s := range c.srv {
		for end := time.Now().Add(5 * time.Second); s.Connections() > 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				c.t.Fatalf("%s has %d connections left open", chainNames[i], s.Connections())
			}
		}
	}
	c.harness.nothingLeft()
}

func TestJumpHostSetting(t *testing.T) {
	h := newHarness(t)
	h.do("POST", "/api/setup", map[string]any{"code": h.setupCode, "passphrase": testPassphrase})
	body := func(name string, more map[string]any) map[string]any {
		out := map[string]any{"name": name, "user": "demo", "host": name + ".test", "authType": "ask"}
		maps.Copy(out, more)
		return out
	}
	through := func(id any) map[string]any { return map[string]any{"jumpHostId": id} }
	ids := map[string]any{}
	add := func(name string, more map[string]any) {
		t.Helper()
		code, saved := h.do("POST", "/api/hosts", body(name, more))
		if code != http.StatusCreated || saved["jumpHostId"] != more["jumpHostId"] {
			t.Fatalf("create %s: %d %v", name, code, saved)
		}
		ids[name] = saved["id"]
	}
	put := func(name string, more map[string]any) (int, map[string]any) {
		return h.do("PUT", "/api/hosts/"+jsonID(ids[name]), body(name, more))
	}
	refused := func(name string, more map[string]any, says ...string) {
		t.Helper()
		code, out := put(name, more)
		for _, want := range says {
			if code != http.StatusUnprocessableEntity || !strings.Contains(fmt.Sprint(out["error"]), want) {
				t.Fatalf("%s: got %d %v, want %q", name, code, out, want)
			}
		}
	}
	add("a", nil)
	add("b", through(ids["a"]))
	add("c", through(ids["b"]))
	add("d", through(ids["c"]))
	add("x", nil)

	refused("a", through(ids["a"]), "through itself")
	refused("a", through(ids["d"]), "circle", "a → b → c → d → a")
	refused("b", through(ids["c"]), "circle")
	refused("a", through(ids["x"]), "too many", "x → a → b → c → d", "at most 4")
	refused("x", through(ids["d"]), "too many", "a → b → c → d → x")
	refused("x", through(12345), "no longer exists")
	refused("x", through("a"), "saved server")
	if code, out := h.do("POST", "/api/hosts", body("e", through(ids["d"]))); code != http.StatusUnprocessableEntity {
		t.Fatalf("a fifth server: %d %v", code, out)
	}

	// Left out keeps it, null clears it.
	if code, out := put("d", nil); code != http.StatusOK || out["jumpHostId"] != ids["c"] {
		t.Fatalf("left out: %d %v", code, out)
	}
	if code, out := put("d", through(nil)); code != http.StatusOK || out["jumpHostId"] != nil {
		t.Fatalf("null: %d %v", code, out)
	}
	if code, out := put("d", through(ids["b"])); code != http.StatusOK || out["jumpHostId"] != ids["b"] {
		t.Fatalf("another: %d %v", code, out)
	}

	// One that others go through stays.
	code, out := h.do("DELETE", "/api/hosts/"+jsonID(ids["b"]), nil)
	if code != http.StatusConflict || out["code"] != "in_use" || !strings.Contains(out["error"].(string), "c, d") {
		t.Fatalf("delete b: %d %v", code, out)
	}
	put("c", through(nil))
	put("d", through(nil))
	if code, out := h.do("DELETE", "/api/hosts/"+jsonID(ids["b"]), nil); code != http.StatusOK {
		t.Fatalf("delete b when unused: %d %v", code, out)
	}

	// The trusted key belongs to the machine, not to the way there.
	key := string(ssh.MarshalAuthorizedKey(h.ssh.HostKey.PublicKey()))
	if _, out := put("d", map[string]any{"hostKey": key}); out["trusted"] != true {
		t.Fatalf("trust: %v", out)
	}
	if _, out := put("d", through(ids["a"])); out["trusted"] != true {
		t.Errorf("a new jump host cleared the key: %v", out)
	}
	if _, out := put("d", map[string]any{"port": 2222}); out["trusted"] != false {
		t.Errorf("a new address kept the key: %v", out)
	}
}

func TestConnectThroughJumpHosts(t *testing.T) {
	c := newChain(newHarness(t), false, "password", "key", "ask")
	typed := map[string]string{"three": "pw-three"}
	want := []string{"one", "two", "three"}
	for i, name := range want {
		status, body := c.connect(typed)
		c.about(status, body, "hostkey_unknown", name)
		if status != http.StatusConflict || body["fingerprint"] != ssh.FingerprintSHA256(c.srv[i].HostKey.PublicKey()) {
			t.Fatalf("%s: %d %v", name, status, body)
		}
		if via := body["via"]; i > 0 && via != want[i-1] || i == 0 && via != "" {
			t.Errorf("%s via %q", name, via)
		}
		if got := c.srv[i].Received(); len(got) != 0 {
			t.Fatalf("%s received %q before it was trusted", name, got)
		}
		c.nothingLeft()
		if code, out := c.do("POST", "/api/hosts/"+jsonID(c.ids[i])+"/trust", map[string]any{"hostKey": body["hostKey"]}); code != http.StatusOK {
			t.Fatalf("trust: %d %v", code, out)
		}
		_, list := c.do("GET", "/api/hosts", nil)
		for _, x := range list["list"].([]any) {
			x := x.(map[string]any)
			if at := slices.Index(want, x["name"].(string)); x["trusted"] != (at <= i) {
				t.Errorf("after trusting %s: %v", name, x)
			}
		}
	}

	status, body := c.connect(typed)
	if status != http.StatusCreated || body["name"] != "three" || body["addr"] != "demo@three.inner:22" {
		t.Fatalf("got %d %v", status, body)
	}
	_, wait := c.attach(body["id"].(string))
	wait("$ ")
	if code, out := c.do("GET", "/api/sessions/"+body["id"].(string)+"/files", nil); code != http.StatusOK {
		t.Errorf("files: %d %v", code, out)
	}
	c.received([]string{"pw-one", "pw-one", "pw-one"}, nil, []string{"pw-three"})
	c.do("DELETE", "/api/sessions/"+body["id"].(string), nil)
	c.nothingLeft()
}

func TestAskEachTimeThroughJumpHost(t *testing.T) {
	c := newChain(newHarness(t), true, "ask", "ask")
	status, body := c.connect(nil)
	c.about(status, body, "password_required", "one")
	status, body = c.connect(map[string]string{"one": "wrong"})
	c.about(status, body, "password_required", "two")
	c.received(nil, nil)

	status, body = c.connect(map[string]string{"one": "wrong", "two": "pw-two"})
	c.about(status, body, "auth_failed", "one")
	c.received([]string{"wrong"}, nil)
	status, body = c.connect(map[string]string{"one": "pw-one", "two": "wrong"})
	c.about(status, body, "auth_failed", "two")
	c.nothingLeft()

	// The plain password field is the last server's, never another's.
	status, body = c.do("POST", "/api/sessions", map[string]any{"hostId": c.ids[1], "password": "pw-two"})
	c.about(status, body, "password_required", "one")

	if status, body = c.connect(map[string]string{"one": "pw-one", "two": "pw-two"}); status != http.StatusCreated {
		t.Fatalf("got %d %v", status, body)
	}
	c.received([]string{"wrong", "pw-one", "pw-one"}, []string{"wrong", "pw-two"})
}

func TestCodesThroughJumpHost(t *testing.T) {
	c := newChain(newHarness(t), true, "password", "password")
	for i, s := range c.srv {
		s.SetSignIn(&testssh.SignIn{First: "password", Rounds: []testssh.Round{{Prompts: []testssh.Prompt{{Text: "Code:", Want: "code-" + chainNames[i]}}}}})
	}
	from := func(status int, q map[string]any, name string) {
		t.Helper()
		c.asked(status, q, "Code:")
		if q["server"].(map[string]any)["name"] != name {
			t.Fatalf("asked by %v, want %s", q["server"], name)
		}
	}
	status, q := c.connect(nil)
	from(status, q, "one")
	status, q = c.answer(q, "code-one")
	from(status, q, "two")
	if status, body := c.answer(q, "code-two"); status != http.StatusCreated {
		t.Fatalf("got %d %v", status, body)
	}
	c.received([]string{"pw-one", "code-one"}, []string{"pw-two", "code-two"})

	// The first server's question doesn't make the second one's refusal of a
	// saved password look like a wrong answer.
	c.srv[1].SetSignIn(nil)
	c.saved[1]["password"] = "wrong"
	c.do("PUT", "/api/hosts/"+jsonID(c.ids[1]), c.saved[1])
	status, q = c.connect(nil)
	from(status, q, "one")
	status, body := c.answer(q, "code-one")
	c.about(status, body, "auth_failed", "two")
}

func TestJumpHostFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		spoil  func(c *chain)
		code   string
		server string
		says   string
		second bool // the second server gets its password
	}{
		"jump host unreachable":     {func(c *chain) { c.srv[0].Close() }, "unreachable", "one", "refused", false},
		"jump host refuses sign-in": {func(c *chain) { c.srv[0].Password = "changed" }, "auth_failed", "one", "password", false},
		"no forwarding":             {func(c *chain) { c.srv[0].SetForward(nil) }, "unreachable", "one", "connect to two through it", false},
		"unknown to the jump host": {func(c *chain) {
			c.srv[0].SetForward(func(string) (string, error) { return "", errors.New("unknown\x1b[1m host") })
		}, "unreachable", "two", "one couldn't connect to two.inner:22. It said: unknown host", false},
		"nothing listens there":  {func(c *chain) { c.srv[1].Close() }, "unreachable", "two", "one couldn't connect to two.inner:22", false},
		"second refuses sign-in": {func(c *chain) { c.srv[1].Password = "changed" }, "auth_failed", "two", "password", true},
		"jump host changed":      {func(c *chain) { c.srv[0].Rekey() }, "hostkey_changed", "one", "changed", false},
		"second changed":         {func(c *chain) { c.srv[1].Rekey() }, "hostkey_changed", "two", "changed", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newChain(newHarness(t), true, "password", "password")
			tc.spoil(c)
			status, body := c.connect(nil)
			c.about(status, body, tc.code, tc.server)
			if !strings.Contains(body["error"].(string), tc.says) {
				t.Errorf("says %q, want %q", body["error"], tc.says)
			}
			got := c.srv[1].Received()
			if tc.second && !slices.Equal(got, []string{"pw-two"}) || !tc.second && len(got) != 0 {
				t.Errorf("two received %q", got)
			}
			if slices.Contains(c.srv[0].Received(), "pw-two") {
				t.Error("one received the password of two")
			}
			c.nothingLeft()
		})
	}
}

// While the last server waits for an answer, every end closes the whole chain.
func TestJumpHostSignInEnds(t *testing.T) {
	for name, tc := range map[string]struct {
		end   func(c *chain, path string, clock *atomic.Int64)
		code  string
		limit time.Duration
	}{
		"cancel":      {func(c *chain, path string, _ *atomic.Int64) { c.do("DELETE", path, nil) }, "signin_ended", 0},
		"lock":        {func(c *chain, _ string, _ *atomic.Int64) { c.do("POST", "/api/lock", nil) }, "locked", 0},
		"idle lock":   {func(_ *chain, _ string, clock *atomic.Int64) { clock.Store(int64(2 * time.Hour)) }, "locked", 0},
		"time out":    {func(*chain, string, *atomic.Int64) {}, "signin_timeout", 700 * time.Millisecond},
		"first gone":  {func(c *chain, _ string, _ *atomic.Int64) { c.srv[0].HangUp() }, "signin_hung_up", 0},
		"second gone": {func(c *chain, _ string, _ *atomic.Int64) { c.srv[1].HangUp() }, "signin_hung_up", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var clock atomic.Int64
			h := newHarnessAt(t, func() time.Time { return time.Now().Add(time.Duration(clock.Load())) })
			h.api.AnswerLimit = tc.limit
			c := newChain(h, true, "password", "password")
			c.srv[1].SetSignIn(&testssh.SignIn{First: "password", Rounds: []testssh.Round{askCode}})
			status, q := c.connect(nil)
			c.asked(status, q, "Verification code:")
			path := "/api/signins/" + q["signin"].(string)
			got := make(chan map[string]any, 1)
			go func() {
				_, body := doWith(t, h.client, h.srv.URL, "POST", path, map[string]any{"step": q["step"]})
				got <- body
			}()
			time.Sleep(200 * time.Millisecond)
			tc.end(c, path, &clock)
			select {
			case body := <-got:
				if body["code"] != tc.code {
					t.Errorf("the waiting request got %v", body)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the waiting request never ended")
			}
			c.nothingLeft()
		})
	}
}

// Whichever connection is lost, the session ends and closes the others.
func TestJumpHostLost(t *testing.T) {
	c := newChain(newHarness(t), true, "password", "password", "password")
	for i, s := range c.srv {
		status, body := c.connect(nil)
		if status != http.StatusCreated {
			t.Fatalf("got %d %v", status, body)
		}
		s.HangUp()
		for end := time.Now().Add(5 * time.Second); len(c.mgr.List()) > 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("still running without %s", chainNames[i])
			}
		}
		c.nothingLeft()
	}
}

func TestNoGoroutinesLeftByJumpHosts(t *testing.T) {
	c := newChain(newHarness(t), true, "password", "password", "password")
	session := func() {
		c.srv[2].SetSignIn(nil)
		status, body := c.connect(nil)
		if status != http.StatusCreated {
			t.Fatalf("got %d %v", status, body)
		}
		c.do("DELETE", "/api/sessions/"+body["id"].(string), nil)
		c.nothingLeft()
	}
	cancelled := func() {
		c.srv[2].SetSignIn(codeOnly)
		_, q := c.connect(nil)
		c.do("DELETE", "/api/signins/"+q["signin"].(string), nil)
		c.nothingLeft()
	}
	session()
	cancelled()
	time.Sleep(200 * time.Millisecond)
	before := runtime.NumGoroutine()
	// Each session leaves one goroutine, its keepalive, until that wakes up.
	for range 4 {
		session()
	}
	for range 10 {
		cancelled()
	}
	for end := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before+5; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			raw := make([]byte, 1<<16)
			t.Fatalf("%d goroutines, %d before:\n%s", runtime.NumGoroutine(), before, raw[:runtime.Stack(raw, true)])
		}
	}
}
