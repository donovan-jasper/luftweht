// Package store keeps everything discovery learns in one SQLite file that the
// scanner and the dashboard processes share.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"modernc.org/sqlite"
	sqlitelib "modernc.org/sqlite/lib"
)

var (
	_ core.Reader = (*Store)(nil)
	_ core.Writer = (*Store)(nil)
)

// ErrNotFound is returned by HostDetail for an address nothing is stored about.
// It also matches sql.ErrNoRows and fs.ErrNotExist.
var ErrNotFound = fmt.Errorf("host not found: %w: %w", sql.ErrNoRows, fs.ErrNotExist)

const schemaVersion = 4

// Address columns: addr is the text form; key sorts addresses numerically,
// IPv4 first (family byte, 16 address bytes, IPv6 zone).
const schema = `
CREATE TABLE hosts (
	addr TEXT PRIMARY KEY,
	key BLOB NOT NULL,
	label TEXT NOT NULL DEFAULT '',
	flags TEXT NOT NULL DEFAULT '[]',
	out_of_scope INTEGER NOT NULL DEFAULT 0,
	revision INTEGER NOT NULL DEFAULT 0,
	-- The columns below are derived from evidence and ports on every write.
	listed INTEGER NOT NULL DEFAULT 0,
	names TEXT NOT NULL DEFAULT '[]',
	macs TEXT NOT NULL DEFAULT '[]',
	sources TEXT NOT NULL DEFAULT '[]',
	open_ports TEXT NOT NULL DEFAULT '[]',
	answered INTEGER NOT NULL DEFAULT 0,
	seen INTEGER NOT NULL DEFAULT 0,
	recorded INTEGER NOT NULL DEFAULT 0,
	first_seen INTEGER NOT NULL DEFAULT 0,
	last_seen INTEGER NOT NULL DEFAULT 0,
	search TEXT NOT NULL DEFAULT '',
	provisional INTEGER NOT NULL DEFAULT 0,
	provisional_ports TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX hosts_order ON hosts (out_of_scope, key);
CREATE TABLE evidence (
	addr TEXT NOT NULL,
	source TEXT NOT NULL,
	kind TEXT NOT NULL,
	detail TEXT NOT NULL,
	mac TEXT NOT NULL,
	name TEXT NOT NULL,
	ttl INTEGER NOT NULL,
	first_time INTEGER NOT NULL,
	time INTEGER NOT NULL,
	UNIQUE (addr, source, kind, detail, mac, name)
);
CREATE TABLE ports (
	addr TEXT NOT NULL,
	proto TEXT NOT NULL,
	number INTEGER NOT NULL,
	state TEXT NOT NULL,
	reason TEXT NOT NULL,
	service TEXT NOT NULL,
	version TEXT NOT NULL,
	ttl INTEGER NOT NULL,
	time INTEGER NOT NULL,
	provisional INTEGER NOT NULL DEFAULT 0, -- printed by nmap, not yet in its results
	PRIMARY KEY (addr, proto, number)
);
CREATE INDEX ports_open ON ports (proto, number, addr) WHERE state = 'open';
CREATE TABLE coverage (
	step TEXT NOT NULL,
	addr TEXT NOT NULL,
	key BLOB NOT NULL,
	state TEXT NOT NULL,
	proof TEXT NOT NULL DEFAULT '', -- what was sent and is proven; see proof.go
	silent TEXT NOT NULL DEFAULT '', -- what was sent and nothing vouched for its silence
	PRIMARY KEY (step, addr)
);
CREATE INDEX coverage_addr ON coverage (addr);
CREATE INDEX coverage_key ON coverage (key);
CREATE TABLE steps (
	id TEXT PRIMARY KEY,
	title TEXT NOT NULL,
	ord INTEGER NOT NULL,
	status TEXT NOT NULL,
	note TEXT NOT NULL,
	total INTEGER NOT NULL,
	done INTEGER NOT NULL,
	found INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	time INTEGER NOT NULL,
	level TEXT NOT NULL,
	message TEXT NOT NULL
);
CREATE TABLE notes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	addr TEXT NOT NULL,
	user TEXT NOT NULL,
	text TEXT NOT NULL,
	time INTEGER NOT NULL
);
CREATE INDEX notes_addr ON notes (addr);
CREATE TABLE users (
	name TEXT PRIMARY KEY,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL
);
CREATE TABLE audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	time INTEGER NOT NULL,
	user TEXT NOT NULL,
	action TEXT NOT NULL
);
CREATE TABLE subnets (
	prefix TEXT PRIMARY KEY,
	total INTEGER NOT NULL
);
CREATE TABLE meta (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	revision INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL DEFAULT 0,
	engagement TEXT NOT NULL DEFAULT '',
	in_scope TEXT NOT NULL DEFAULT '0',
	paused INTEGER NOT NULL DEFAULT 0,
	pause_note TEXT NOT NULL DEFAULT '',
	pulse INTEGER NOT NULL DEFAULT 0
);
INSERT INTO meta (id) VALUES (1);
` + activitySchema

// activitySchema holds what each running step is doing, as JSON.
const activitySchema = `
CREATE TABLE activity (
	step TEXT PRIMARY KEY,
	data TEXT NOT NULL
);
`

// versionsSchema holds what identifying an open port said. It is a table of its
// own, created wherever it is missing, so that a database an earlier build is
// still writing opens unchanged.
const versionsSchema = `
CREATE TABLE IF NOT EXISTS versions (
	addr TEXT NOT NULL,
	proto TEXT NOT NULL,
	number INTEGER NOT NULL,
	service TEXT NOT NULL,
	product TEXT NOT NULL,
	version TEXT NOT NULL,
	scripts TEXT NOT NULL, -- JSON
	time INTEGER NOT NULL,
	PRIMARY KEY (addr, proto, number)
);
`

// toVersion4 adds what marks provisional results and measured activity.
const toVersion4 = `
ALTER TABLE hosts ADD COLUMN provisional INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN provisional_ports TEXT NOT NULL DEFAULT '[]';
ALTER TABLE ports ADD COLUMN provisional INTEGER NOT NULL DEFAULT 0;
ALTER TABLE meta ADD COLUMN pulse INTEGER NOT NULL DEFAULT 0;
` + activitySchema

// Store is safe for concurrent use, and several processes may open one file.
type Store struct {
	w *sql.DB // one connection; transactions take the write lock at once
	r *sql.DB // readers; WAL lets them run beside a writer
}

// Open creates or reopens the database at path. A new file is readable by its
// owner only.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("empty database path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}

	// Switching a new file to WAL can report "locked" without waiting when two
	// processes start together, so retry.
	deadline := time.Now().Add(10 * time.Second)
	for {
		s, err := connect(abs)
		var e *sqlite.Error
		// The low byte is the primary result code.
		busy := errors.As(err, &e) && (e.Code()&0xff == sqlitelib.SQLITE_BUSY || e.Code()&0xff == sqlitelib.SQLITE_LOCKED)
		if !busy || time.Now().After(deadline) {
			if err != nil {
				return nil, fmt.Errorf("open %s: %w", path, err)
			}
			return s, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func connect(abs string) (*Store, error) {
	dsn := (&url.URL{Scheme: "file", Path: abs}).String() + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"
	w, err := sql.Open("sqlite", dsn+"&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	r, err := sql.Open("sqlite", dsn)
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(4)
	s := &Store{w: w, r: r}
	if err := s.migrate(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	return s.write(func(tx *sql.Tx) error {
		if err := upgrade(tx); err != nil {
			return err
		}
		_, err := tx.Exec(versionsSchema)
		return err
	})
}

// upgrade brings the tables of a database to the current schema version.
func upgrade(tx *sql.Tx) error {
	var version, tables int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	switch version {
	case schemaVersion:
		return nil
	case 1, 2, 3:
		// Rows of version 1 have no proof, and are scanned again by the
		// port steps. Version 2 kept what nothing vouched for as a proof.
		var upgrade string
		if version == 1 {
			upgrade = "ALTER TABLE coverage ADD COLUMN proof TEXT NOT NULL DEFAULT '';"
		}
		if version < 3 {
			upgrade += `ALTER TABLE coverage ADD COLUMN silent TEXT NOT NULL DEFAULT '';
				UPDATE coverage SET silent = proof, proof = '' WHERE state = 'unverified';`
		}
		_, err := tx.Exec(upgrade + toVersion4 + fmt.Sprintf("PRAGMA user_version = %d;", schemaVersion))
		return err
	case 0:
	default:
		return fmt.Errorf("database schema version %d is not supported", version)
	}
	if err := tx.QueryRow("SELECT COUNT(*) FROM sqlite_master").Scan(&tables); err != nil {
		return err
	}
	if tables != 0 {
		return errors.New("not a discovery database; use a new file")
	}
	_, err := tx.Exec(schema + fmt.Sprintf("PRAGMA user_version = %d;", schemaVersion))
	return err
}

// Close releases the database.
func (s *Store) Close() error {
	return errors.Join(s.r.Close(), s.w.Close())
}

// write runs fn in one transaction: all of it is stored, or none.
func (s *Store) write(fn func(*sql.Tx) error) error {
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// read runs fn against one snapshot of the database.
func (s *Store) read(fn func(*sql.Tx) error) error {
	tx, err := s.r.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(tx)
}

// each calls scan for every row of a query.
func each(tx *sql.Tx, scan func(*sql.Rows) error, query string, args ...any) error {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// bump records that something visible changed and returns the new revision.
func bump(tx *sql.Tx) (int64, error) {
	var revision int64
	err := tx.QueryRow("UPDATE meta SET revision = revision + 1, updated_at = ? RETURNING revision",
		nanos(time.Now())).Scan(&revision)
	return revision, err
}

// normalize gives each machine address one spelling.
func normalize(a netip.Addr) (netip.Addr, error) {
	if !a.IsValid() {
		return a, errors.New("invalid address")
	}
	return a.Unmap(), nil
}

func sortKey(a netip.Addr) []byte {
	family := byte(4)
	if a.Is6() {
		family = 6
	}
	b := a.As16()
	return append(append([]byte{family}, b[:]...), a.Zone()...)
}

// keyRange is the span of sort keys inside a prefix, zoned addresses included.
func keyRange(p netip.Prefix) (lo, hi []byte) {
	p = p.Masked()
	lo = sortKey(p.Addr())
	hi = append([]byte(nil), lo...)
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		hi[1+i/8] |= 0x80 >> (i % 8)
	}
	// Longer than any zone suffix that could follow the last address.
	return lo, append(hi, strings.Repeat("\xff", 64)...)
}

func nanos(t time.Time) int64 {
	if t.IsZero() {
		t = time.Now()
	}
	return t.UnixNano()
}

func fromNanos(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}
