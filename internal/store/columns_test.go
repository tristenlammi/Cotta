package store

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// The tables a server refers to, as they were before server groups.
const oldSchema = `
CREATE TABLE keys (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	name        TEXT NOT NULL,
	public_key  TEXT NOT NULL,
	private_enc BLOB NOT NULL,
	created_at  INTEGER NOT NULL
);
CREATE TABLE hosts (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	name         TEXT NOT NULL,
	user         TEXT NOT NULL,
	host         TEXT NOT NULL,
	port         INTEGER NOT NULL,
	auth_type    TEXT NOT NULL,
	key_id       INTEGER REFERENCES keys(id) ON DELETE SET NULL,
	password_enc BLOB,
	host_key     TEXT NOT NULL DEFAULT '',
	last_used_at INTEGER,
	created_at   INTEGER NOT NULL
);
INSERT INTO keys VALUES (7, 'laptop', 'ssh-ed25519 AAAA', x'0102', 1700000000);
INSERT INTO hosts VALUES (3, 'web', 'deploy', '10.0.0.5', 2222, 'key', 7, x'00ff10', 'ssh-ed25519 BBBB', 1700000500, 1700000100);
`

func TestOldDatabaseGainsGroupColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cotta.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(oldSchema)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}

	// The first start adds the column; the second finds it there.
	for start := 1; start <= 2; start++ {
		st, err := Open(path)
		if err != nil {
			t.Fatalf("start %d: %v", start, err)
		}
		hosts, err := st.ListHosts()
		st.Close()
		if err != nil || len(hosts) != 1 {
			t.Fatalf("start %d: hosts = %v, %v", start, hosts, err)
		}
		h := hosts[0]
		if h.ID != 3 || h.Name != "web" || h.User != "deploy" || h.Host != "10.0.0.5" || h.Port != 2222 ||
			h.AuthType != "key" || h.KeyID == nil || *h.KeyID != 7 ||
			!bytes.Equal(h.PasswordEnc, []byte{0x00, 0xff, 0x10}) || h.HostKey != "ssh-ed25519 BBBB" ||
			h.LastUsedAt == nil || !h.LastUsedAt.Equal(time.Unix(1700000500, 0)) ||
			!h.CreatedAt.Equal(time.Unix(1700000100, 0)) || h.Group != "" || h.JumpHostID != nil {
			t.Fatalf("start %d: server changed: %+v", start, h)
		}
	}
}

// The database itself keeps a server that others connect through.
func TestJumpHostCannotBeDeleted(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "cotta.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	jump := &Host{Name: "jump", User: "demo", Host: "10.0.0.5", Port: 22, AuthType: "ask"}
	if err := st.CreateHost(jump); err != nil {
		t.Fatal(err)
	}
	inner := &Host{Name: "inner", User: "demo", Host: "10.0.0.6", Port: 22, AuthType: "ask", JumpHostID: &jump.ID}
	if err := st.CreateHost(inner); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteHost(jump.ID); err == nil {
		t.Fatal("deleted")
	}
	if got, err := st.GetHost(inner.ID); err != nil || got.JumpHostID == nil || *got.JumpHostID != jump.ID {
		t.Fatalf("got %+v, %v", got, err)
	}
	inner.JumpHostID = nil
	if err := st.UpdateHost(inner); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteHost(jump.ID); err != nil {
		t.Fatal(err)
	}
}

func TestHostGroupIsStored(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "cotta.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	h := &Host{Name: "web", User: "deploy", Host: "10.0.0.5", Port: 22, AuthType: "ask", Group: "Work"}
	if err := st.CreateHost(h); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		got, err := st.GetHost(h.ID)
		if err != nil || got.Group != want {
			t.Fatalf("get: %+v, %v; want group %q", got, err, want)
		}
		list, err := st.ListHosts()
		if err != nil || len(list) != 1 || list[0].Group != want {
			t.Fatalf("list: %v, %v; want group %q", list, err, want)
		}
	}
	check("Work")
	h.Group = "Home lab"
	if err := st.UpdateHost(h); err != nil {
		t.Fatal(err)
	}
	check("Home lab")
}
