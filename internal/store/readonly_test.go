package store

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/donovan-jasper/luftweht/internal/core"
)

func TestOpenReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a ?#.db")
	if _, err := OpenReadOnly(path); err == nil {
		t.Fatal("opened a missing database")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("created the database")
	}
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	addr := netip.MustParseAddr("10.0.0.1")
	add := func(name string) {
		t.Helper()
		if err := w.AddEvidence(false, core.Evidence{Addr: addr, Source: "dns:ptr", Kind: core.KindAnswered, Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	add("one.example.test")

	r, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// The writer carries on, and the reader sees it.
	add("two.example.test")
	d, err := r.HostDetail(addr)
	if err != nil || len(d.Host.Names) != 2 {
		t.Fatalf("%v %+v", err, d.Host)
	}
	if err := r.Audit("x", "y"); err == nil {
		t.Error("a read-only database was written")
	}
	if err := r.SetPaused(true, ""); err == nil {
		t.Error("a read-only database was paused")
	}
}

// A database that an earlier build made has no versions table, and reading it
// must not need one.
func TestOpenReadOnlyWithoutVersions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("10.0.0.1")
	if err := w.SavePorts(core.Port{Addr: addr, Proto: "tcp", Number: 22, State: core.StateOpen, Service: "ssh"}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.w.Exec("DROP TABLE versions"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	d, err := r.HostDetail(addr)
	if err != nil || len(d.Ports) != 1 || d.Ports[0].Service != "ssh" {
		t.Fatalf("%v %+v", err, d.Ports)
	}
}

func TestOpenReadOnlyRefusesOtherFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(path, []byte("not a database, and long enough to be read as one header\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := OpenReadOnly(path); err == nil {
		s.Close()
		t.Error("opened a text file")
	}
}
