//go:build integration

package discover

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/nmapx"
)

// The installed nmap, unprivileged and against loopback only, accepts the
// version job's arguments and the filtered probe file, and its answers are read.
func TestRealNmapVersionJob(t *testing.T) {
	bin, err := exec.LookPath("nmap")
	if err != nil {
		t.Skip("nmap is not installed")
	}
	services, err := nmapx.FindServicesFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		w.Write([]byte("<html><title>=luftweht test</title></html>"))
	})}
	go server.Serve(listener)
	defer server.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	e := &Engine{cfg: Config{ServicesFile: services}}
	probes, err := e.probeFile()
	if err != nil || probes == "" {
		t.Fatalf("probe file %q: %v", probes, err)
	}
	defer e.removeProbeFile()
	data, err := os.ReadFile(probes)
	if err != nil {
		t.Fatal(err)
	}
	for _, dropped := range droppedProbes {
		if strings.Contains(string(data), "\nProbe UDP "+dropped+" ") {
			t.Errorf("%s is still probed", dropped)
		}
	}

	target := netip.MustParseAddr("127.0.0.1")
	args := e.versionArgs(versionJob{tcp: []int{port}}, probes, 500)
	args[slices.Index(args, "-sS")] = "-sT" // unprivileged
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	result, err := nmapx.NewRunner(bin).Run(ctx, nmapx.Job{Args: args, Targets: []netip.Addr{target}}, nil)
	if err != nil {
		t.Fatalf("%v; warnings %q; args %q", err, result.Warnings, args)
	}
	for _, p := range result.Ports {
		if p.Number != port || p.State != core.StateOpen {
			continue
		}
		t.Logf("service %q product %q version %q scripts %q", p.Service, p.Product, p.Version, p.Scripts)
		if p.Product != "nginx" || p.Version != "1.25.3" || !slices.ContainsFunc(p.Scripts, func(s core.Script) bool {
			return s.ID == "http-title" && strings.Contains(s.Output, "=luftweht test")
		}) {
			t.Errorf("port %+v", p)
		}
		return
	}
	t.Fatalf("port %d not reported: %+v %q", port, result.Ports, result.Warnings)
}

// What the installed nmap selects by the expression: no script that tries a
// password or has a machine outside the scope contacted. Nothing is sent.
func TestRealNmapScriptSelection(t *testing.T) {
	bin, err := exec.LookPath("nmap")
	if err != nil {
		t.Skip("nmap is not installed")
	}
	out, err := exec.Command(bin, "--script-help", versionScripts).Output()
	if err != nil {
		t.Fatal(err)
	}
	selected := strings.Fields(string(out))
	for _, wanted := range []string{"http-title", "ssl-cert", "smb-os-discovery"} {
		if !slices.Contains(selected, wanted) {
			t.Errorf("%s is not selected", wanted)
		}
	}
	// netbus-info signs in with an empty password; ftp-bounce looks up
	// scanme.nmap.org and sends servers there; dns-recursion has them resolve
	// www.wikipedia.org.
	for _, banned := range []string{"netbus-info", "ftp-bounce", "dns-recursion", "backorifice-info", "snmp-info"} {
		if slices.Contains(selected, banned) {
			t.Errorf("%s is selected", banned)
		}
	}
}
