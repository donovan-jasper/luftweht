package web

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/donovan-jasper/luftweht/internal/core"
)

func TestHostName(t *testing.T) {
	for in, want := range map[string]string{
		"DC01.Example.Test.": "dc01.example.test",
		"web-1":              "web-1",
		"3com.example.test":  "3com.example.test",
	} {
		if got, ok := hostName(in); !ok || got != want {
			t.Errorf("hostName(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{
		"", ".", "..", "a..b", "-a", "a-", "a.-b.test", "a b", "a\tb", "a\nb", "a;reboot",
		"$(reboot)", "`reboot`", "a'b", `a"b`, "a\\b", "a#b", "a/b", "a_b", "*.example.test",
		"münchen.test", "\u212a.test", "a\x00b", "a\u202eb",
		"localhost", "LocalHost.", "localhost.localdomain", "foo.localhost", "localhost.example.test",
		"ip6-localhost", "ip6-loopback", "broadcasthost", "localhost4", "localhost6", "local",
		"10.0.0.1", "10.0.0.999", "127.1", "2130706433", "0x7f000001", "0x7f.1", "::1", "fe80::1%en0",
		"BLOCK\n10.0.0.9 evil.test",
		strings.Repeat("a", 64) + ".test", strings.Repeat("abcdefg.", 40) + "test",
	} {
		if got, ok := hostName(bad); ok {
			t.Errorf("hostName(%q) accepted as %q", bad, got)
		}
	}
}

func answered(addr string, names ...string) core.Host {
	h := host(addr, core.LabelConfirmed, names...)
	h.Answered = true
	return h
}

func TestHostsLines(t *testing.T) {
	recorded := host("10.0.0.3", core.LabelRecordedSilent, "ghost.example.test")
	recorded.Recorded = true
	outside := answered("10.0.0.4", "outside.example.test")
	outside.OutOfScope = true
	fake := answered("10.0.0.5", "proxy.example.test")
	fake.Label = core.LabelLikelyFalse
	zoned := answered("10.0.0.6", "zoned.example.test")
	zoned.Addr = netip.MustParseAddr("fe80::1%x\nreboot")

	got := hostsLines([]core.Host{
		answered("10.0.0.1", "DC01", "dc01.example.test.", "dc01.example.test", "nas", "$(reboot).test", "localhost"),
		answered("10.0.0.2"),
		recorded, outside, fake, zoned,
		answered("10.0.0.7", "a\n10.0.0.66 bank.test", "LOCALHOST.localdomain"),
		answered("10.0.0.8", "10.0.0.250"),
	})
	want := []string{"10.0.0.1 dc01.example.test dc01", "10.0.0.1 nas"}
	if strings.Join(got.lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("lines %q, want %q", got.lines, want)
	}
}

func TestHostsLinesCapsNamesOfOneHost(t *testing.T) {
	var names []string
	for _, c := range "abcdefghijklmnop" {
		names = append(names, string(c)+".example.test")
	}
	got := hostsLines([]core.Host{answered("10.0.0.1", names...)})
	if len(got.lines) != namesPerHost || got.omitted != len(names)-namesPerHost {
		t.Errorf("%d lines, %d omitted", len(got.lines), got.omitted)
	}
}

func TestMarkerName(t *testing.T) {
	for in, want := range map[string]string{
		"acme-2026.q1":           "acme-2026.q1",
		"":                       "engagement",
		"a b/c$(d)'e\nf;*[":      "a-b-c--d--e-f---",
		strings.Repeat("x", 200): strings.Repeat("x", 64),
	} {
		if got := markerName(in); got != want {
			t.Errorf("markerName(%q) = %q, want %q", in, got, want)
		}
	}
}

// runCommand runs the pasted command against a file of the test's own, in place
// of /etc/hosts and without sudo.
func runCommand(t *testing.T, command, file string) (string, error) {
	t.Helper()
	if !strings.HasPrefix(command, "sudo sh <<'LUFTWEHT_HOSTS'\n") || strings.Count(command, "sudo ") != 1 {
		t.Fatalf("unexpected command:\n%s", command)
	}
	local := strings.Replace(command, "sudo sh", "sh", 1)
	local = strings.Replace(local, "f=/etc/hosts\n", "f='"+file+"'\n", 1)
	if strings.Contains(local, "f=/etc/hosts") {
		t.Fatal("still points at /etc/hosts")
	}
	out, err := exec.Command("/bin/sh", "-c", local).CombinedOutput()
	return string(out), err
}

func TestHostsCommandReplacesItsBlock(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hosts")
	other := "# BEGIN luftweht acmeXq1\n10.0.0.99 other.example.test\n# END luftweht\n"
	// No newline at the end, as some editors leave it.
	start := "127.0.0.1 localhost\n" + other + "10.0.0.100 mine.example.test"
	if err := os.WriteFile(file, []byte(start), 0o644); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// "." in the engagement name must not match the other block's "X".
	first := hostsCommand("acme.q1", []core.Host{answered("10.0.0.1", "one.example.test")})
	if out, err := runCommand(t, first, file); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := start + "\n# BEGIN luftweht acme.q1\n10.0.0.1 one.example.test one\n# END luftweht\n"
	if got := read(); got != want {
		t.Fatalf("after the first run:\n%q\nwant\n%q", got, want)
	}

	second := hostsCommand("acme.q1", []core.Host{answered("10.0.0.2", "two.example.test")})
	for range 2 {
		if out, err := runCommand(t, second, file); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	want = start + "\n# BEGIN luftweht acme.q1\n10.0.0.2 two.example.test two\n# END luftweht\n"
	if got := read(); got != want {
		t.Fatalf("after the second run:\n%q\nwant\n%q", got, want)
	}
}

// A block whose end was removed by hand must not take the rest of the file.
func TestHostsCommandRefusesAnUnterminatedBlock(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hosts")
	start := "# BEGIN luftweht acme\n10.0.0.9 old.example.test\n10.0.0.100 mine.example.test\n"
	if err := os.WriteFile(file, []byte(start), 0o644); err != nil {
		t.Fatal(err)
	}
	command := hostsCommand("acme", []core.Host{answered("10.0.0.1", "one.example.test")})
	out, err := runCommand(t, command, file)
	if err == nil || !strings.Contains(out, "END luftweht") {
		t.Errorf("ran: %v %s", err, out)
	}
	if got, _ := os.ReadFile(file); string(got) != start {
		t.Errorf("file changed:\n%s", got)
	}
}

func TestHostsCommandWithHostileInput(t *testing.T) {
	command := hostsCommand("x'; reboot\nLUFTWEHT_HOSTS\nreboot #", []core.Host{
		answered("10.0.0.1", "ok.example.test", "a\nLUFTWEHT_HOSTS\nreboot", "BLOCK", "x\nBLOCK\nreboot"),
	})
	if strings.Count(command, "\nLUFTWEHT_HOSTS\n") != 1 || strings.Contains(command, "\nreboot") || strings.Contains(command, "x';") {
		t.Errorf("hostile input reached the command:\n%s", command)
	}
	// An interactive zsh does not treat "#" as a comment: nothing may come
	// before the heredoc.
	if !strings.HasPrefix(command, "sudo sh <<") || !strings.HasSuffix(command, "\nLUFTWEHT_HOSTS\n") {
		t.Errorf("command:\n%s", command)
	}
	for _, text := range []string{command, hostsText([]core.Host{answered("10.0.0.1", "ok.example.test")})} {
		if !strings.Contains(text, "learned from the network") {
			t.Errorf("no warning:\n%s", text)
		}
	}
}

// With no names the command must not empty an earlier block.
func TestHostsCommandWithNothingToAdd(t *testing.T) {
	command := hostsCommand("acme", []core.Host{answered("10.0.0.1")})
	if strings.Contains(command, "sudo") || strings.Contains(command, "sed ") {
		t.Errorf("command:\n%s", command)
	}
	if out, err := exec.Command("/bin/sh", "-c", command).CombinedOutput(); err != nil || !strings.Contains(string(out), "no host") {
		t.Errorf("%v %s", err, out)
	}
}
