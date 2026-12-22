package api_test

import (
	"fmt"
	"net/http"
	"testing"

	"cotta/internal/store"
)

const importConfig = `Host app
  HostName app.example.com
  ProxyJump bastion
Host bastion
  HostName gate.example.com
  User ops
  IdentityFile ~/.ssh/id_gate
Host broken
  ProxyCommand nc %h %p
Host *
  User demo
`

func (h *harness) unlockNew() {
	h.t.Helper()
	code, body := h.do("POST", "/api/setup", map[string]any{"code": h.setupCode, "passphrase": "correct horse battery"})
	if code != http.StatusOK {
		h.t.Fatalf("setup: %d %v", code, body)
	}
}

func (h *harness) savedHosts() []*store.Host {
	h.t.Helper()
	hosts, err := h.api.Store.ListHosts()
	if err != nil {
		h.t.Fatal(err)
	}
	return hosts
}

// preview returns the servers by name.
func (h *harness) preview(text, user string) map[string]map[string]any {
	h.t.Helper()
	code, body := h.do("POST", "/api/import/preview", map[string]any{"text": text, "user": user})
	if code != http.StatusOK {
		h.t.Fatalf("preview: %d %v", code, body)
	}
	out := map[string]map[string]any{}
	for _, s := range body["servers"].([]any) {
		m := s.(map[string]any)
		out[m["name"].(string)] = m
	}
	return out
}

func TestImportNeedsSignIn(t *testing.T) {
	h := newHarness(t)
	for _, path := range []string{"/api/import/preview", "/api/import"} {
		if code, _ := h.do("POST", path, map[string]any{"text": importConfig}); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", path, code)
		}
	}
}

func TestImport(t *testing.T) {
	h := newHarness(t)
	h.unlockNew()

	got := h.preview(importConfig, "")
	if len(h.savedHosts()) != 0 {
		t.Fatal("preview saved something")
	}
	if app := got["app"]; app["via"] != "bastion" || app["user"] != "demo" || app["host"] != "app.example.com" || app["port"] != 22.0 || app["savedId"] != nil {
		t.Errorf("app: %v", app)
	}
	if got["bastion"]["identityFile"] != "id_gate" || got["broken"]["problem"] == "" {
		t.Errorf("preview: %v", got)
	}
	if code, body := h.do("POST", "/api/import/preview", map[string]any{"text": " "}); code != http.StatusUnprocessableEntity {
		t.Errorf("empty: %d %v", code, body)
	}

	// The server behind comes first in the request; the jump host is made first.
	app := map[string]any{"name": "app", "user": "demo", "host": "app.example.com", "port": 22, "via": "bastion"}
	bastion := map[string]any{"name": "bastion", "user": "ops", "host": "gate.example.com", "port": 22}
	code, body := h.do("POST", "/api/import", map[string]any{"servers": []any{app, bastion}, "authType": "ask", "group": "  Work  stuff "})
	if code != http.StatusCreated {
		t.Fatalf("import: %d %v", code, body)
	}
	byName := map[string]*store.Host{}
	for _, x := range h.savedHosts() {
		byName[x.Name] = x
		if x.HostKey != "" || x.AuthType != "ask" || x.Group != "Work stuff" {
			t.Errorf("%+v", x)
		}
	}
	if a, b := byName["app"], byName["bastion"]; a == nil || b == nil || a.JumpHostID == nil || *a.JumpHostID != b.ID || b.JumpHostID != nil {
		t.Fatalf("saved: %+v", byName)
	}

	got = h.preview(importConfig, "")
	for _, name := range []string{"app", "bastion"} {
		if got[name]["savedId"] != float64(byName[name].ID) {
			t.Errorf("%s not seen as saved: %v", name, got[name])
		}
	}
	// Another route is another server, and so is another user or port.
	got = h.preview("Host app\n HostName APP.example.com\nHost gate\n HostName gate.example.com\n User ops\n Port 23\n", "demo")
	if got["app"]["savedId"] != nil || got["gate"]["savedId"] != nil {
		t.Errorf("wrongly seen as saved: %v", got)
	}
	// The user name for those without one takes part.
	text := "Host gate\n HostName GATE.example.com\n"
	if h.preview(text, "")["gate"]["savedId"] != nil || h.preview(text, "ops")["gate"]["savedId"] == nil {
		t.Error("default user not applied to what is saved")
	}

	// Through a saved server.
	_, key := h.do("POST", "/api/keys", map[string]any{"name": "k", "generate": true})
	code, body = h.do("POST", "/api/import", map[string]any{"authType": "key", "keyId": key["id"], "servers": []any{
		map[string]any{"name": "db", "user": "demo", "host": "db.example.com", "jumpHostId": byName["bastion"].ID},
	}})
	if code != http.StatusCreated {
		t.Fatalf("through a saved server: %d %v", code, body)
	}
	db := body["servers"].([]any)[0].(map[string]any)
	if db["jumpHostId"] != float64(byName["bastion"].ID) || db["keyId"] != key["id"] || db["trusted"] != false {
		t.Errorf("db: %v", db)
	}
}

func TestImportAllOrNone(t *testing.T) {
	h := newHarness(t)
	h.unlockNew()
	server := func(name string, extra ...any) map[string]any {
		m := map[string]any{"name": name, "user": "demo", "host": name + ".example.com", "port": 22}
		for i := 0; i < len(extra); i += 2 {
			m[extra[i].(string)] = extra[i+1]
		}
		return m
	}
	chain := []any{server("a"), server("b", "via", "a"), server("c", "via", "b"), server("d", "via", "c")}

	for name, body := range map[string]map[string]any{
		"bad host":       {"authType": "ask", "servers": []any{server("a"), server("b", "host", "no good"), server("c")}},
		"no user":        {"authType": "ask", "servers": []any{server("a"), server("b", "user", "")}},
		"bad port":       {"authType": "ask", "servers": []any{server("a"), server("b", "port", 70000)}},
		"too long":       {"authType": "ask", "servers": append(append([]any{}, chain...), server("e", "via", "d"))},
		"circle":         {"authType": "ask", "servers": []any{server("z"), server("a", "via", "b"), server("b", "via", "a")}},
		"unknown via":    {"authType": "ask", "servers": []any{server("a"), server("b", "via", "nope")}},
		"gone jump host": {"authType": "ask", "servers": []any{server("a"), server("b", "jumpHostId", 999)}},
		"made-up id":     {"authType": "ask", "servers": []any{server("a"), server("b", "jumpHostId", -1)}},
		"twice":          {"authType": "ask", "servers": []any{server("a"), server("a")}},
		"no key":         {"authType": "key", "keyId": 999, "servers": []any{server("a")}},
		"password":       {"authType": "password", "servers": []any{server("a")}},
		"bad group":      {"authType": "ask", "group": fmt.Sprintf("%061d", 1), "servers": []any{server("a")}},
		"nothing":        {"authType": "ask", "servers": []any{}},
	} {
		code, reply := h.do("POST", "/api/import", body)
		if code != http.StatusUnprocessableEntity || reply["code"] != "invalid" || reply["error"] == "" {
			t.Errorf("%s: %d %v", name, code, reply)
		}
		if n := len(h.savedHosts()); n != 0 {
			t.Fatalf("%s: %d servers were saved", name, n)
		}
	}

	// A failure while writing undoes what was written before it.
	missing := int64(999)
	err := h.api.Store.CreateHosts([]*store.Host{
		{Name: "a", User: "demo", Host: "a.example.com", Port: 22, AuthType: "ask"},
		{Name: "b", User: "demo", Host: "b.example.com", Port: 22, AuthType: "ask", JumpHostID: &missing},
	})
	if err == nil || len(h.savedHosts()) != 0 {
		t.Fatalf("err %v, %d saved", err, len(h.savedHosts()))
	}

	if code, reply := h.do("POST", "/api/import", map[string]any{"authType": "ask", "servers": chain}); code != http.StatusCreated {
		t.Fatalf("four in a row: %d %v", code, reply)
	}
}
