package nxc

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
)

const sample = "SMB         10.0.0.10       445    DC01             [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:corp.local) (signing:True) (SMBv1:False)\n" +
	"\x1b[1;34mSMB\x1b[0m         10.0.0.11       445    WS01             \x1b[1;34m[*]\x1b[0m Windows 10 / 11 Build 19041 x64 (name:WS01) (domain:WS01) (signing:False) (SMBv1:False) (Null Auth:True)\n" +
	"SMB         10.0.0.10       445    DC01             [-] corp.local\\: STATUS_ACCESS_DENIED\n" +
	"SMB         10.9.9.9        445    EVIL             [*] Unix (name:EVIL) (domain:x) (signing:True) (SMBv1:False)\n" +
	"Running nxc against 2 targets\n"

func targets() []netip.Addr {
	return []netip.Addr{netip.MustParseAddr("10.0.0.10"), netip.MustParseAddr("10.0.0.11")}
}

// fake writes a script that records its arguments and target list.
func fake(t *testing.T, body string) (bin, dir string) {
	t.Helper()
	dir = t.TempDir()
	bin = filepath.Join(dir, "nxc")
	os.WriteFile(filepath.Join(dir, "out"), []byte(sample), 0o600)
	script := "#!/bin/sh\nd=$(dirname \"$0\")\necho \"$@\" > \"$d/args\"\nfor a in \"$@\"; do last=$a; done\ncp \"$last\" \"$d/targets\"\n" + body
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, dir
}

func TestSMB(t *testing.T) {
	bin, dir := fake(t, "cat \"$d/out\"\n")
	got, err := SMB(context.Background(), bin, targets(), 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	dc, ws := got[0], got[1]
	if dc.Addr.String() != "10.0.0.10" || dc.Name != "DC01.corp.local" || dc.Kind != core.KindAnswered || dc.Source != "nxc:smb" || dc.Time.IsZero() {
		t.Errorf("dc: %+v", dc)
	}
	for _, want := range []string{"Windows Server 2019 Build 17763 x64", "domain corp.local", "signing True", "SMBv1 False"} {
		if !strings.Contains(dc.Detail, want) {
			t.Errorf("detail %q lacks %q", dc.Detail, want)
		}
	}
	if ws.Name != "WS01" || !strings.Contains(ws.Detail, "signing False") {
		t.Errorf("ws: %+v", ws)
	}

	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	fields := strings.Fields(string(args))
	if len(fields) != 4 || fields[0] != "-t" || fields[1] != "8" || fields[2] != "smb" {
		t.Errorf("args = %q; credentials must never be passed", args)
	}
	list, _ := os.ReadFile(filepath.Join(dir, "targets"))
	if string(list) != "10.0.0.10\n10.0.0.11\n" {
		t.Errorf("targets = %q", list)
	}
	if _, err := os.Stat(fields[3]); !os.IsNotExist(err) {
		t.Error("target file left behind")
	}
}

func TestSMBNoTargetsRunsNothing(t *testing.T) {
	bin, dir := fake(t, "")
	if got, err := SMB(context.Background(), bin, nil, 0); err != nil || got != nil {
		t.Fatal(got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "args")); err == nil {
		t.Error("nxc ran with no targets")
	}
}

func TestSMBFailureKeepsResults(t *testing.T) {
	bin, _ := fake(t, "cat \"$d/out\"\necho boom >&2\nexit 3\n")
	got, err := SMB(context.Background(), bin, targets(), 0)
	if err == nil || !strings.Contains(err.Error(), "boom") || len(got) != 2 {
		t.Errorf("got %d, %v", len(got), err)
	}
}

func TestSMBCancel(t *testing.T) {
	bin, _ := fake(t, "sleep 30\n")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := SMB(ctx, bin, targets(), 1); err != context.DeadlineExceeded {
		t.Errorf("err = %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("cancel took %s", d)
	}
}

func TestFind(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if _, ok := Find(); ok {
		t.Error("found nothing to find")
	}
	os.WriteFile(filepath.Join(dir, "netexec"), []byte("#!/bin/sh\n"), 0o700)
	if p, ok := Find(); !ok || filepath.Base(p) != "netexec" {
		t.Error(p, ok)
	}
}
