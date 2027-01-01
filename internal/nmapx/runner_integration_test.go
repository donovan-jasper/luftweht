//go:build integration

package nmapx

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
)

// These opt-in tests run the installed nmap, unprivileged, against loopback only.
func TestRealNmapLoopback(t *testing.T) {
	bin, err := exec.LookPath("nmap")
	if err != nil {
		t.Skip("nmap is not installed")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	low := min(port, 65435)
	target := netip.MustParseAddr("127.0.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	live := false
	result, err := NewRunner(bin).Run(ctx, Job{
		Args:    []string{"-sT", "-Pn", "-n", "--reason", "--max-retries", "2", "-p", strconv.Itoa(low) + "-" + strconv.Itoa(low+100)},
		Targets: []netip.Addr{target},
	}, func(p core.Port) { live = live || p.Number == port })
	if err != nil {
		t.Fatal(err)
	}
	if !live || !result.Proven[target] {
		t.Fatalf("live %v proven %v warnings %q", live, result.Proven, result.Warnings)
	}
	for _, p := range result.Ports {
		if p.Number == port && p.State == core.StateOpen {
			return
		}
	}
	t.Fatalf("listener port %d was not reported open: %+v", port, result.Ports)
}

// Unprivileged nmap really connects to loopback; privileged nmap reports
// localhost-response without sending. Proof must follow the evidence.
func TestRealNmapLoopbackPing(t *testing.T) {
	bin, err := exec.LookPath("nmap")
	if err != nil {
		t.Skip("nmap is not installed")
	}
	for _, address := range []string{"127.0.0.1", "::1"} {
		target := netip.MustParseAddr(address)
		result, err := NewRunner(bin).Run(context.Background(), Job{Args: []string{"-sn", "-n"}, Targets: []netip.Addr{target}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if (len(result.Evidence) > 0) != result.Proven[target] {
			t.Errorf("%s: evidence %+v proven %v warnings %q", address, result.Evidence, result.Proven, result.Warnings)
		}
	}
}

// More than 25 refused ports are collapsed; that refusal is still an answer.
func TestRealNmapLoopbackAllRefused(t *testing.T) {
	bin, err := exec.LookPath("nmap")
	if err != nil {
		t.Skip("nmap is not installed")
	}
	target := netip.MustParseAddr("127.0.0.1")
	result, err := NewRunner(bin).Run(context.Background(), Job{
		Args:    []string{"-sT", "-Pn", "-n", "--max-retries", "2", "-p", "2000-2100"},
		Targets: []netip.Addr{target},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Evidence) == 0 || !result.Proven[target] {
		t.Fatalf("evidence %+v proven %v warnings %q", result.Evidence, result.Proven, result.Warnings)
	}
}

func TestRealServicesFile(t *testing.T) {
	bin, err := exec.LookPath("nmap")
	if err != nil {
		t.Skip("nmap is not installed")
	}
	file, err := FindServicesFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	for proto, n := range map[string]int{"tcp": 1000, "udp": 100} {
		if ports, err := TopPorts(file, proto, n); err != nil || len(ports) != n {
			t.Errorf("%s: %d ports, %v", proto, len(ports), err)
		}
	}
}

// Packets and replies are reported while nmap still runs, not when it ends.
func TestRealNmapLoopbackReportsWhileRunning(t *testing.T) {
	bin, err := exec.LookPath("nmap")
	if err != nil {
		t.Skip("nmap is not installed")
	}
	if _, err := exec.LookPath("stdbuf"); err != nil {
		t.Skip("without stdbuf nmap hands its lines over in blocks")
	}
	target := netip.MustParseAddr("127.0.0.1")
	var sent int
	var firstSent, firstReply time.Time
	start := time.Now()
	result, err := NewRunner(bin).Run(context.Background(), Job{
		Args:    []string{"-sT", "-Pn", "-n", "--scan-delay", "400ms", "--max-retries", "2", "-p", "2000-2007"},
		Targets: []netip.Addr{target},
		OnSent: func() {
			if sent++; sent == 1 {
				firstSent = time.Now()
			}
		},
		OnReply: func(netip.Addr) { firstReply = time.Now() },
	}, nil)
	took := time.Since(start)
	if err != nil || !result.Proven[target] {
		t.Fatalf("%v, warnings %q", err, result.Warnings)
	}
	if sent < 8 || firstReply.IsZero() {
		t.Fatalf("sent %d, reply %v", sent, firstReply)
	}
	if firstSent.Sub(start) > took/2 || firstReply.Sub(start) > took/2 {
		t.Errorf("first packet after %s and reply after %s of %s", firstSent.Sub(start), firstReply.Sub(start), took)
	}
}
