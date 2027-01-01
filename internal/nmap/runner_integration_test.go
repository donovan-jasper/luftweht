//go:build integration

package nmap

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"
)

// This opt-in test scans only its own loopback listener, using unprivileged TCP.
func TestRealNmapLoopback(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	result, err := NewRunner("T2", false).RunRaw(context.Background(), []string{
		"-sT", "-Pn", "-n", "-p", strconv.Itoa(port), "127.0.0.1",
	}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Hosts) != 1 {
		t.Fatalf("expected one loopback host, got %d", len(result.Hosts))
	}
	for _, p := range result.Hosts[0].Ports.Ports {
		if p.PortID == port && p.State.State == "open" {
			return
		}
	}
	t.Fatalf("loopback listener port %d was not reported open", port)
}
