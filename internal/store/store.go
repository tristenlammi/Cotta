// Package store is the SQLite persistence layer. Secrets arrive here already
// encrypted by the vault; this package never sees plaintext credentials.
package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")

const backupTempPrefix = ".cotta-backup-"

type Store struct {
	db  *sql.DB
	dir string
}

type Host struct {
	ID          int64
	Name        string
	User        string
	Host        string
	Port        int
	AuthType    string // "key" | "password" | "ask"
	KeyID       *int64
	PasswordEnc []byte
	HostKey     string // pinned key, authorized_keys format; "" = not yet trusted
	LastUsedAt  *time.Time
	CreatedAt   time.Time
	Group       string // "" = in no group
	JumpHostID  *int64 // server to connect through; nil = connect directly
}

type Key struct {
	ID         int64
	Name       string
	PublicKey  string
	PrivateEnc []byte
	CreatedAt  time.Time
}

const schema = `
CREATE TABLE IF NOT EXISTS settings (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS keys (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	name        TEXT NOT NULL,
	public_key  TEXT NOT NULL,
	private_enc BLOB NOT NULL,
	created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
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
CREATE TABLE IF NOT EXISTS commands (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	host_id  INTEGER REFERENCES hosts(id) ON DELETE CASCADE, -- NULL = every server
	data_enc BLOB NOT NULL
);
`

// addedColumns are the columns tables have gained since they were first made.
// schema leaves them out, so new and existing databases get them the same way.
var addedColumns = []struct{ table, column, definition string }{
	{"hosts", "group_name", "TEXT NOT NULL DEFAULT ''"},
	// Without an ON DELETE action, a server others go through can't be deleted.
	{"hosts", "jump_host_id", "INTEGER REFERENCES hosts(id)"},
}

// addColumns adds whichever of addedColumns the database doesn't have yet.
func addColumns(db *sql.DB) error {
	for _, c := range addedColumns {
		// QueryRow lets go of the single connection before ALTER needs it.
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if _, err := db.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN ` + c.column + ` ` + c.definition); err != nil {
			return err
		}
	}
	return nil
}

func Open(path string) (*Store, error) {
	dir := ""
	if path != ":memory:" && !strings.HasPrefix(path, "file::memory:") {
		dir = filepath.Dir(path)
		cleanBackupTemps(dir)
	}
	// A rollback journal rather than WAL: there is a single connection, so
	// WAL buys nothing, and it needs shared-memory files that misbehave on
	// network and FUSE filesystems (NAS shares, Unraid's /mnt/user).
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(DELETE)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	if err := addColumns(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, dir: dir}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// VaultInitialized reports whether the database at path already contains a
// vault header, without creating or modifying any files.
func VaultInitialized(path string) (bool, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro&_pragma=busy_timeout(1000)")
	if err != nil {
		return false, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var one int
	err = db.QueryRow(`SELECT 1 FROM settings WHERE key = 'vault'`).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func cleanBackupTemps(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), backupTempPrefix) {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}

// Backup is a consistent snapshot of the database in a private temporary file.
// Closing it closes the file handle and removes the temporary directory.
type Backup struct {
	f   *os.File
	dir string
	sz  int64
}

func (b *Backup) Read(p []byte) (int, error) { return b.f.Read(p) }
func (b *Backup) Size() int64                { return b.sz }

func (b *Backup) Close() error {
	err := b.f.Close()
	if rerr := os.RemoveAll(b.dir); err == nil {
		err = rerr
	}
	return err
}

// Backup writes one consistent copy of the database to a private temporary
// file inside the data folder using SQLite's VACUUM INTO, then returns it open
// for reading. The SQLite connection is free again before Backup returns, so
// streaming a slow download never blocks other requests.
func (s *Store) Backup(ctx context.Context) (*Backup, error) {
	if s.dir == "" {
		return nil, errors.New("backups are not available for an in-memory database")
	}
	tmpDir, err := os.MkdirTemp(s.dir, backupTempPrefix)
	if err != nil {
		return nil, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return nil, err
	}
	dest := filepath.Join(tmpDir, "cotta.db")
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, dest); err != nil {
		return nil, err
	}
	if err := os.Chmod(dest, 0o600); err != nil {
		return nil, err
	}
	f, err := os.Open(dest)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	cleanup = false
	return &Backup{f: f, dir: tmpDir, sz: fi.Size()}, nil
}

// ---- settings ----

func (s *Store) GetSetting(key string) ([]byte, error) {
	var v []byte
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return v, err
}

func (s *Store) SetSetting(key string, value []byte) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// ---- hosts ----

const hostCols = `id, name, user, host, port, auth_type, key_id, password_enc, host_key, last_used_at, created_at, group_name, jump_host_id`

type scanner interface{ Scan(dest ...any) error }

func scanHost(r scanner) (*Host, error) {
	var h Host
	var keyID, lastUsed, jumpHostID sql.NullInt64
	var created int64
	if err := r.Scan(&h.ID, &h.Name, &h.User, &h.Host, &h.Port, &h.AuthType, &keyID, &h.PasswordEnc, &h.HostKey, &lastUsed, &created, &h.Group, &jumpHostID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if keyID.Valid {
		h.KeyID = &keyID.Int64
	}
	if lastUsed.Valid {
		t := time.Unix(lastUsed.Int64, 0)
		h.LastUsedAt = &t
	}
	if jumpHostID.Valid {
		h.JumpHostID = &jumpHostID.Int64
	}
	h.CreatedAt = time.Unix(created, 0)
	return &h, nil
}

func (s *Store) ListHosts() ([]*Host, error) {
	rows, err := s.db.Query(`SELECT ` + hostCols + ` FROM hosts ORDER BY COALESCE(last_used_at, 0) DESC, name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) GetHost(id int64) (*Host, error) {
	return scanHost(s.db.QueryRow(`SELECT `+hostCols+` FROM hosts WHERE id = ?`, id))
}

func (s *Store) CreateHost(h *Host) error { return insertHost(s.db, h) }

// CreateHosts adds all of hosts or none. A JumpHostID of -n means the n-th of
// them, counting from 1, which has to come earlier in the list.
func (s *Store) CreateHosts(hosts []*Host) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing once committed
	for i, h := range hosts {
		if h.JumpHostID != nil && *h.JumpHostID < 0 {
			n := int(-*h.JumpHostID)
			if n > i {
				return errors.New("a jump host has to be added before the servers behind it")
			}
			h.JumpHostID = &hosts[n-1].ID
		}
		if err := insertHost(tx, h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func insertHost(db interface {
	Exec(string, ...any) (sql.Result, error)
}, h *Host) error {
	h.CreatedAt = time.Now()
	res, err := db.Exec(`INSERT INTO hosts(name, user, host, port, auth_type, key_id, password_enc, host_key, created_at, group_name, jump_host_id)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.Name, h.User, h.Host, h.Port, h.AuthType, h.KeyID, h.PasswordEnc, h.HostKey, h.CreatedAt.Unix(), h.Group, h.JumpHostID)
	if err != nil {
		return err
	}
	h.ID, err = res.LastInsertId()
	return err
}

// UpdateHost rewrites the editable fields, including the pinned host key.
func (s *Store) UpdateHost(h *Host) error {
	_, err := s.db.Exec(`UPDATE hosts SET name = ?, user = ?, host = ?, port = ?, auth_type = ?, key_id = ?, password_enc = ?, host_key = ?, group_name = ?, jump_host_id = ? WHERE id = ?`,
		h.Name, h.User, h.Host, h.Port, h.AuthType, h.KeyID, h.PasswordEnc, h.HostKey, h.Group, h.JumpHostID, h.ID)
	return err
}

func (s *Store) SetHostKey(id int64, hostKey string) error {
	_, err := s.db.Exec(`UPDATE hosts SET host_key = ? WHERE id = ?`, hostKey, id)
	return err
}

func (s *Store) TouchHost(id int64) error {
	_, err := s.db.Exec(`UPDATE hosts SET last_used_at = ? WHERE id = ?`, time.Now().Unix(), id)
	return err
}

// DeleteHost fails while other servers connect through this one.
func (s *Store) DeleteHost(id int64) error {
	_, err := s.db.Exec(`DELETE FROM hosts WHERE id = ?`, id)
	return err
}

// ---- saved commands ----

// Command is a saved command. Its label and text are encrypted together in
// DataEnc, since commands often embed hostnames, paths or tokens.
type Command struct {
	ID      int64
	HostID  *int64 // nil = shown on every server
	DataEnc []byte
}

func scanCommand(r scanner) (*Command, error) {
	var c Command
	var hostID sql.NullInt64
	if err := r.Scan(&c.ID, &hostID, &c.DataEnc); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if hostID.Valid {
		c.HostID = &hostID.Int64
	}
	return &c, nil
}

// ListCommands returns the commands for one server plus the ones shown on
// every server, oldest first.
func (s *Store) ListCommands(hostID int64) ([]*Command, error) {
	rows, err := s.db.Query(`SELECT id, host_id, data_enc FROM commands WHERE host_id = ? OR host_id IS NULL ORDER BY id`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Command
	for rows.Next() {
		c, err := scanCommand(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetCommand(id int64) (*Command, error) {
	return scanCommand(s.db.QueryRow(`SELECT id, host_id, data_enc FROM commands WHERE id = ?`, id))
}

func (s *Store) CreateCommand(c *Command) error {
	res, err := s.db.Exec(`INSERT INTO commands(host_id, data_enc) VALUES(?, ?)`, c.HostID, c.DataEnc)
	if err != nil {
		return err
	}
	c.ID, err = res.LastInsertId()
	return err
}

func (s *Store) UpdateCommand(c *Command) error {
	_, err := s.db.Exec(`UPDATE commands SET host_id = ?, data_enc = ? WHERE id = ?`, c.HostID, c.DataEnc, c.ID)
	return err
}

func (s *Store) DeleteCommand(id int64) error {
	_, err := s.db.Exec(`DELETE FROM commands WHERE id = ?`, id)
	return err
}

// ---- keys ----

func (s *Store) ListKeys() ([]*Key, error) {
	rows, err := s.db.Query(`SELECT id, name, public_key, private_enc, created_at FROM keys ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Key
	for rows.Next() {
		var k Key
		var created int64
		if err := rows.Scan(&k.ID, &k.Name, &k.PublicKey, &k.PrivateEnc, &created); err != nil {
			return nil, err
		}
		k.CreatedAt = time.Unix(created, 0)
		out = append(out, &k)
	}
	return out, rows.Err()
}

func (s *Store) GetKey(id int64) (*Key, error) {
	var k Key
	var created int64
	err := s.db.QueryRow(`SELECT id, name, public_key, private_enc, created_at FROM keys WHERE id = ?`, id).
		Scan(&k.ID, &k.Name, &k.PublicKey, &k.PrivateEnc, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	k.CreatedAt = time.Unix(created, 0)
	return &k, nil
}

func (s *Store) CreateKey(k *Key) error {
	k.CreatedAt = time.Now()
	res, err := s.db.Exec(`INSERT INTO keys(name, public_key, private_enc, created_at) VALUES(?, ?, ?, ?)`,
		k.Name, k.PublicKey, k.PrivateEnc, k.CreatedAt.Unix())
	if err != nil {
		return err
	}
	k.ID, err = res.LastInsertId()
	return err
}

func (s *Store) DeleteKey(id int64) error {
	_, err := s.db.Exec(`DELETE FROM keys WHERE id = ?`, id)
	return err
}
