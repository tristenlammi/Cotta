package parse

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func readConfig(t *testing.T, text string) (map[string]ConfigServer, []string) {
	t.Helper()
	cfg, err := ParseSSHConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]ConfigServer{}
	for _, s := range cfg.Servers {
		if _, twice := out[s.Name]; twice {
			t.Fatalf("two servers called %q", s.Name)
		}
		out[s.Name] = s
	}
	return out, cfg.Warnings
}

// show writes a server as user@host:port>via, or !problem.
func show(s ConfigServer) string {
	if s.Problem != "" {
		return "!" + s.Problem
	}
	out := fmt.Sprintf("%s@%s:%d", s.User, s.Host, s.Port)
	if s.Via != "" {
		out += ">" + s.Via
	}
	return out
}

func wantServers(t *testing.T, got map[string]ConfigServer, want map[string]string) {
	t.Helper()
	for name, w := range want {
		s, ok := got[name]
		if !ok {
			t.Errorf("%s is missing", name)
		} else if strings.HasPrefix(w, "!") {
			if !strings.Contains(s.Problem, w[1:]) {
				t.Errorf("%s: got %s, want a problem with %q", name, show(s), w[1:])
			}
		} else if show(s) != w {
			t.Errorf("%s: got %s, want %s", name, show(s), w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d servers, want %d: %v", len(got), len(want), got)
	}
}

func TestConfigPrecedenceAndPatterns(t *testing.T) {
	got, warnings := readConfig(t, "\uFEFF# mine\r\n"+
		"User everyone\r\n"+
		"Host web db web\r\n"+
		"  hostname %h.example.com\r\n"+
		"  PORT=2200\r\n"+
		"  Port 2201\r\n"+
		"  User ignored\r\n"+
		"Host \"quoted one\"\r\n"+
		"  HostName = \"10.0.0.5\" # trailing comment\r\n"+
		"  IdentityFile \"C:\\Users\\someone\\my keys\\id_work\"\r\n"+
		"Host *.lan !secret.lan\r\n"+
		"  Port 2022\r\n"+
		"Host nas.lan secret.lan\r\n"+
		"Host ?b !db\r\n"+
		"  IdentityFile ~/.ssh/never\r\n"+
		"Host *\r\n"+
		"  Port 2222\r\n"+
		"  ForwardAgent yes\r\n"+
		"Host web\r\n"+
		"  Port 1\r\n")
	wantServers(t, got, map[string]string{
		"web":        "everyone@web.example.com:2200",
		"db":         "everyone@db.example.com:2200",
		"quoted one": "everyone@10.0.0.5:2222",
		"nas.lan":    "everyone@nas.lan:2022",
		"secret.lan": "everyone@secret.lan:2222",
	})
	if len(warnings) != 0 {
		t.Errorf("warnings: %q", warnings)
	}
	if f := got["quoted one"].IdentityFile; f != "id_work" {
		t.Errorf("identity file %q", f)
	}
	if f := got["web"].IdentityFile; f != "" {
		t.Errorf("web took an identity file that isn't for it: %q", f)
	}
}

func TestConfigMatchAndInclude(t *testing.T) {
	got, warnings := readConfig(t, `Include other.conf
Host a
  HostName a.example.com
Match host a
  User leaked
  Port 2
  ProxyJump gate
Host b
  HostName b.example.com
`)
	wantServers(t, got, map[string]string{"a": "@a.example.com:22", "b": "@b.example.com:22"})
	all := strings.Join(warnings, "\n")
	for _, want := range []string{"Line 1: Include", "Line 4: Match", "line 4 sets a jump host"} {
		if !strings.Contains(all, want) {
			t.Errorf("no warning with %q in %q", want, warnings)
		}
	}
}

func TestConfigJumpHosts(t *testing.T) {
	got, _ := readConfig(t, `Host bastion
  HostName gate.example.com
  User ops
Host app
  ProxyJump bastion
Host deep
  ProxyJump bastion,app
Host one two
  ProxyJump admin@jump.example.com:2200
Host three
  ProxyJump ssh://admin@jump.example.com:2200/
Host again
  ProxyJump ops@gate.example.com
Host other
  ProxyJump root@bastion
Host six
  ProxyJump [2001:db8::1]:23
Host direct
  ProxyJump none
Host *
  User me
`)
	wantServers(t, got, map[string]string{
		"bastion":          "ops@gate.example.com:22",
		"app":              "me@app:22>bastion",
		"deep":             "me@deep:22>app",
		"one":              "me@one:22>jump.example.com",
		"two":              "me@two:22>jump.example.com",
		"three":            "me@three:22>jump.example.com",
		"jump.example.com": "admin@jump.example.com:2200",
		"again":            "me@again:22>bastion",
		"other":            "me@other:22>gate.example.com",
		"gate.example.com": "root@gate.example.com:22",
		"six":              "me@six:22>2001:db8::1",
		"2001:db8::1":      "me@2001:db8::1:23",
		"direct":           "me@direct:22",
	})
}

func TestConfigBadRoutes(t *testing.T) {
	got, _ := readConfig(t, `Host a
  ProxyJump b
Host b
  ProxyJump a
Host behind-loop
  ProxyJump a
Host self
  ProxyJump self
Host h1
Host h2
  ProxyJump h1
Host h3
  ProxyJump h2
Host h4
  ProxyJump h3
Host h5
  ProxyJump h4
Host h6
  ProxyJump h5
Host listed
  ProxyJump x.example.com,y.example.com,z.example.com,w.example.com
Host first
Host second
Host twoways
  ProxyJump first,second
Host unreadable
  ProxyJump "open
Host empty
  ProxyJump
Host variable
  ProxyJump %h.example.com
Host badjump
  ProxyJump host:99999
Host badport
  Port abc
Host behind-badport
  ProxyJump badport
Host badhost
  HostName not_a host
Host baduser
  User "two words"
Host badtoken
  HostName %r.example.com
`)
	wantServers(t, got, map[string]string{
		"a": "!circle", "b": "!circle", "behind-loop": "!circle", "self": "!circle",
		"h1": "@h1:22", "h2": "@h2:22>h1", "h3": "@h3:22>h2", "h4": "@h4:22>h3",
		"h5": "!Too many servers", "h6": "!Too many servers", "listed": "!Too many servers",
		"first": "@first:22", "second": "@second:22", "twoways": "!two different ways",
		"unreadable": "!couldn't be read", "empty": "!couldn't be read", "variable": "!ProxyJump couldn't",
		"badjump": "!ProxyJump couldn't", "badport": "!port must be",
		"behind-badport": "!Goes through badport, which can't be added. The port",
		"badhost":        "!couldn't be read", "baduser": "!user name", "badtoken": "!HostName uses",
	})
}

func TestConfigProxyCommand(t *testing.T) {
	got, _ := readConfig(t, `Host gate
Host plain
  ProxyCommand ssh -W %h:%p gate
Host flags
  ProxyCommand /usr/bin/ssh -q -p 2200 -l ops -W [%h]:%p jump.example.com
Host after
  ProxyCommand ssh gate -W %h:%p
Host off
  ProxyCommand none
Host netcat
  ProxyCommand nc -X 5 -x proxy:1080 %h %p
Host options
  ProxyCommand ssh -o ProxyJump=x -W %h:%p gate
Host shell
  ProxyCommand ssh -W %h:%p gate; true
Host remote
  ProxyCommand ssh gate nc %h %p
Host first
  ProxyJump gate
  ProxyCommand nc %h %p
Host second
  ProxyCommand nc %h %p
  ProxyJump gate
`)
	wantServers(t, got, map[string]string{
		"gate": "@gate:22", "plain": "@plain:22>gate", "after": "@after:22>gate", "off": "@off:22",
		"flags": "@flags:22>jump.example.com", "jump.example.com": "ops@jump.example.com:2200",
		"netcat": "!ProxyCommand", "options": "!ProxyCommand", "shell": "!ProxyCommand", "remote": "!ProxyCommand",
		"first": "@first:22>gate", "second": "!ProxyCommand",
	})
}

// A wildcard jump host that the jump host itself matches is a circle, as it is
// for ssh.
func TestConfigWildcardJump(t *testing.T) {
	got, _ := readConfig(t, "Host bastion\nHost app\nHost * !bastion\n ProxyJump bastion\n")
	wantServers(t, got, map[string]string{"bastion": "@bastion:22", "app": "@app:22>bastion"})
	got, _ = readConfig(t, "Host app\nHost *\n ProxyJump gate.example.com\n")
	wantServers(t, got, map[string]string{"app": "!circle"})
}

func TestConfigHostile(t *testing.T) {
	for name, text := range map[string]string{
		"empty":   " \n\n",
		"binary":  "Host a\x00",
		"too big": strings.Repeat("#\n", MaxConfigBytes),
		"servers": func() string {
			var b strings.Builder
			for i := 0; i <= MaxConfigServers; i++ {
				fmt.Fprintf(&b, "Host h%d\n", i)
			}
			return b.String()
		}(),
		"jump hosts": func() string {
			var b strings.Builder
			for i := 0; i < 300; i++ {
				fmt.Fprintf(&b, "Host h%d\n ProxyJump a%d,b%d\n", i, i, i)
			}
			return b.String()
		}(),
		"wildcards": strings.Repeat("Host *aaaaaaaaaaaaaaaaaaaa*b\n", 1000),
		"patterns":  strings.Repeat("Host"+strings.Repeat(" x", 100)+"\n", 100),
	} {
		if _, err := ParseSSHConfig(text); err == nil {
			t.Errorf("%s: no error", name)
		}
	}

	// The largest things that are accepted are still quick.
	var b strings.Builder
	for i := 0; i < MaxConfigServers; i++ {
		fmt.Fprintf(&b, "Host %s%03d\n ProxyJump h\n", strings.Repeat("a", 90), i)
	}
	b.WriteString(strings.Repeat("Host *"+strings.Repeat("a", 48)+"b\n", 75))
	start := time.Now()
	if _, err := ParseSSHConfig(b.String()); err != nil && err != errTooManyServers {
		t.Error(err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %v", took)
	}

	got, warnings := readConfig(t, strings.Repeat("!!! ???\n", 100)+"Host\nUser lost\nHost ok\n")
	wantServers(t, got, map[string]string{"ok": "@ok:22"})
	if len(warnings) != maxWarnings+1 {
		t.Errorf("%d warnings", len(warnings))
	}
}

// A jump host that many servers share counts once against the limit.
func TestConfigSharedJumpCountsOnce(t *testing.T) {
	servers := func(n int, jump func(i int) string) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "Host h%d\n ProxyJump %s\n", i, jump(i))
		}
		return b.String()
	}
	shared := func(int) string { return "a.example.com,b.example.com" }
	got, _ := readConfig(t, servers(250, shared))
	if len(got) != 252 {
		t.Fatalf("%d entries, want 252", len(got))
	}
	if s := show(got["h249"]); s != "@h249:22>b.example.com" {
		t.Errorf("h249: %s", s)
	}
	if s := show(got["b.example.com"]); s != "@b.example.com:22>a.example.com" {
		t.Errorf("b: %s", s)
	}

	own := func(i int) string { return fmt.Sprintf("j%d.example.com", i) }
	if got, _ := readConfig(t, servers(250, own)); len(got) != MaxConfigServers {
		t.Errorf("%d entries, want %d", len(got), MaxConfigServers)
	}
	for name, text := range map[string]string{
		"own jump hosts":    servers(251, own),
		"shared jump hosts": servers(499, shared),
		"different routes":  servers(200, func(i int) string { return fmt.Sprintf("j%d.example.com,b.example.com", i) }),
	} {
		if _, err := ParseSSHConfig(text); err != errTooManyServers {
			t.Errorf("%s: %v", name, err)
		}
	}
}
