package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// OpenReadOnly opens an existing database to read it, beside whatever is
// writing it. It creates and migrates nothing, and every write fails.
func OpenReadOnly(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("empty database path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(abs); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("open %s: %w", path, fs.ErrNotExist)
		}
		return nil, err
	}
	dsn := (&url.URL{Scheme: "file", Path: abs}).String() + "?mode=ro&_pragma=busy_timeout(10000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection, so that the stand-in table below is always there.
	db.SetMaxOpenConns(1)
	s := &Store{w: db, r: db}
	if err := s.checkReadable(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return s, nil
}

func (s *Store) checkReadable() error {
	var version, versions int
	if err := s.r.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != schemaVersion {
		return fmt.Errorf("database schema version %d cannot be read; version %d is needed (serve or scan it once with this build)", version, schemaVersion)
	}
	err := s.r.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'versions'").Scan(&versions)
	if err != nil || versions > 0 {
		return err
	}
	// An earlier build made this one: an empty table of this connection's own
	// stands in, and the file is not touched.
	_, err = s.r.Exec(strings.Replace(versionsSchema, "CREATE TABLE", "CREATE TEMP TABLE", 1))
	return err
}
