package api_test

import (
	"net/http"
	"strings"
	"testing"
)

func TestServerGroups(t *testing.T) {
	h := newHarness(t)
	h.do("POST", "/api/setup", map[string]any{"code": h.setupCode, "passphrase": "correct horse battery"})

	body := map[string]any{"name": "web", "user": "demo", "host": "192.168.50.10", "authType": "ask"}
	with := func(group string) map[string]any {
		out := map[string]any{"group": group}
		for k, v := range body {
			out[k] = v
		}
		return out
	}
	listed := func() any {
		t.Helper()
		_, out := h.do("GET", "/api/hosts", nil)
		list, _ := out["list"].([]any)
		if len(list) != 1 {
			t.Fatalf("hosts: %v", out)
		}
		return list[0].(map[string]any)["group"]
	}

	code, saved := h.do("POST", "/api/hosts", with("  Home \t\n lab "))
	if code != http.StatusCreated || saved["group"] != "Home lab" {
		t.Fatalf("create: %d %v", code, saved)
	}
	path := "/api/hosts/" + jsonID(saved["id"])

	// The limit counts characters, not bytes.
	longest := strings.Repeat("é", 60)
	if code, out := h.do("PUT", path, with(longest)); code != http.StatusOK || out["group"] != longest {
		t.Fatalf("60 characters: %d %v", code, out)
	}
	for name, bad := range map[string]string{"too long": longest + "é", "control character": "Home\x00lab"} {
		if code, out := h.do("PUT", path, with(bad)); code != http.StatusUnprocessableEntity || out["error"] == "" {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		if got := listed(); got != longest {
			t.Fatalf("%s changed the stored group to %q", name, got)
		}
	}
	if code, _ := h.do("POST", "/api/hosts", with(longest+"é")); code != http.StatusUnprocessableEntity {
		t.Fatalf("create with a long group: got %d, want 422", code)
	}

	// A page from before groups sends no "group" at all.
	if code, out := h.do("PUT", path, body); code != http.StatusOK || out["group"] != longest {
		t.Fatalf("update without group: %d %v", code, out)
	}
	if got := listed(); got != longest {
		t.Fatalf("after update without group: %q", got)
	}
	if code, out := h.do("PUT", path, with("")); code != http.StatusOK || out["group"] != "" {
		t.Fatalf("clear: %d %v", code, out)
	}
	if got := listed(); got != "" {
		t.Fatalf("after clearing: %q", got)
	}
}
