package main

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/store"
)

func TestExportCommand(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "acme.db")
	// Open for writing throughout, as during a scan.
	s, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr := netip.MustParseAddr("10.0.0.1")
	if err := s.SetMeta("acme", 256, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, []int{256}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddEvidence(false, core.Evidence{Addr: addr, Source: "nmap:ping", Kind: core.KindAnswered, Name: "web.example.test"}); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		a := &app{in: strings.NewReader(""), out: &out, errOut: io.Discard,
			getenv: func(string) string { return "" }, unsetenv: func(string) {}, euid: func() int { return 501 }}
		err := a.command().run(context.Background(), append([]string{"export"}, args...))
		return out.String(), err
	}
	for format, want := range map[string]string{
		"hosts":         "10.0.0.1 web.example.test web",
		"hosts-command": "# BEGIN luftweht acme\n10.0.0.1 web.example.test web\n# END luftweht\n",
		"report":        "<!doctype html>",
		"csv":           `"10.0.0.1","confirmed","web.example.test"`,
		"json":          `"engagement":"acme"`,
	} {
		out, err := run("-d", db, "--format", format)
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("%s: %v\n%s", format, err, out)
		}
		file := filepath.Join(dir, "out-"+format)
		printed, err := run("-d", db, "--format", format, "-o", file)
		if err != nil || printed != "" {
			t.Errorf("%s -o: %v %q", format, err, printed)
		}
		b, err := os.ReadFile(file)
		if err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s file: %v\n%s", format, err, b)
		}
		if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s file mode: %v %v", format, err, info)
		}
	}

	missing := filepath.Join(dir, "missing.db")
	for name, args := range map[string][]string{
		"no database":      {"--format", "hosts"},
		"no format":        {"-d", db},
		"unknown format":   {"-d", db, "--format", "xml", "-o", filepath.Join(dir, "never")},
		"missing database": {"-d", missing, "--format", "hosts"},
		"over itself":      {"-d", db, "--format", "hosts", "-o", db},
		"over the log":     {"-d", db, "--format", "hosts", "-o", db + "-wal"},
	} {
		if _, err := run(args...); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	for _, path := range []string{missing, filepath.Join(dir, "never")} {
		if _, err := os.Stat(path); err == nil {
			t.Errorf("%s was created", path)
		}
	}
	if _, err := s.Summary(); err != nil {
		t.Error("the database was damaged:", err)
	}
}
