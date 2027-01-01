package nmapx

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const services = `# comment
ssh	22/tcp	0.182286	# Secure Shell
http	80/tcp	0.484143
snmp	161/udp	0.433467
telnet	23/tcp	0.221265
b	81/tcp	0.182286
noise	garbage line
nofreq	9/tcp
sctp	9/sctp	0.9
dns	53/udp	0.213496
`

func writeServices(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "nmap-services")
	if err := os.WriteFile(p, []byte(services), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTopPorts(t *testing.T) {
	file := writeServices(t, t.TempDir())
	for _, c := range []struct {
		proto string
		n     int
		want  []int
	}{
		{"tcp", 1, []int{80}},
		{"tcp", 4, []int{80, 23, 22, 81}},
		{"udp", 2, []int{161, 53}},
	} {
		got, err := TopPorts(file, c.proto, c.n)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %d: %v, %v", c.proto, c.n, got, err)
		}
	}
	for _, c := range []struct {
		proto string
		n     int
	}{{"tcp", 0}, {"tcp", 5}, {"icmp", 1}} {
		if got, err := TopPorts(file, c.proto, c.n); err == nil {
			t.Errorf("%s %d: %v", c.proto, c.n, got)
		}
	}
	if _, err := TopPorts(file+".absent", "tcp", 1); err == nil {
		t.Error("missing file accepted")
	}
}

func TestFindServicesFile(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin", "nmap")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NMAPDIR", "")
	want, err := filepath.EvalSymlinks(writeServices(t, filepath.Join(root, "share", "nmap")))
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "nmap")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{bin, link} {
		if got, err := FindServicesFile(b); err != nil || got != want {
			t.Errorf("%s: %q, %v", b, got, err)
		}
	}
	env := writeServices(t, t.TempDir())
	t.Setenv("NMAPDIR", filepath.Dir(env))
	if got, _ := FindServicesFile(bin); got != env {
		t.Errorf("NMAPDIR ignored: %q", got)
	}
}
