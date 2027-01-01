package main

import (
	"crypto/tls"
	"crypto/x509"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCertificateCoversTheListenAddress(t *testing.T) {
	db := filepath.Join(t.TempDir(), "d.db")
	load := func(host string) (leaf *x509.Certificate, replaced bool) {
		t.Helper()
		var cert tls.Certificate
		cert, replaced, err := certificate(db, host)
		if err != nil {
			t.Fatal(err)
		}
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			t.Fatal(err)
		}
		return leaf, replaced
	}
	first, replaced := load("127.0.0.1")
	if replaced {
		t.Error("the first certificate replaced nothing")
	}
	// The same certificate serves what it already covers, and every interface.
	for _, host := range []string{"127.0.0.1", "localhost", "", "0.0.0.0", "::"} {
		if again, replaced := load(host); replaced || !again.Equal(first) {
			t.Errorf("%q: certificate replaced", host)
		}
	}
	for _, host := range []string{"10.8.0.1", "dash.team.test"} {
		leaf, replaced := load(host)
		if !replaced || leaf.VerifyHostname(host) != nil {
			t.Errorf("%q: replaced=%v, %v", host, replaced, leaf.VerifyHostname(host))
		}
	}
}

// The quick start runs from the repository root, where "git add -A" must not
// pick up the dashboard's private key or the binary.
func TestGeneratedFilesAreIgnored(t *testing.T) {
	if err := exec.Command("git", "-C", "../..", "rev-parse").Run(); err != nil {
		t.Skip("not a git checkout")
	}
	for _, name := range []string{"acme.db", "acme.db.key", "acme.db.crt", "acme.db.lock", "acme.key", "luftweht-discover"} {
		if err := exec.Command("git", "-C", "../..", "check-ignore", "--no-index", "-q", name).Run(); err != nil {
			t.Errorf("%s is not ignored", name)
		}
	}
	if exec.Command("git", "-C", "../..", "check-ignore", "--no-index", "-q", "cmd/luftweht-discover/main.go").Run() == nil {
		t.Error("the source of the command is ignored")
	}
}
