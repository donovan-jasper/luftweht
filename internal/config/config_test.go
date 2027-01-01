package config

import (
	"reflect"
	"testing"

	"github.com/donovan-jasper/luftweht/internal/models"
)

func TestTCPPortScopeAndChunkCoverage(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Subnets = []string{"127.0.0.1"}
	cfg.MaxWorkers = 1
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	chunks, err := cfg.TCPPortChunks()
	if err != nil || !reflect.DeepEqual(chunks, models.DefaultTCPChunks()) {
		t.Fatalf("historical defaults changed: %v, %v", chunks, err)
	}
	for _, equivalent := range []string{" 1-65535 ", "1-32768,32769-65535"} {
		cfg.TCPPorts = equivalent
		chunks, err = cfg.TCPPortChunks()
		if err != nil || !reflect.DeepEqual(chunks, models.DefaultTCPChunks()) {
			t.Fatalf("equivalent scope changed plan: %q %v %v", equivalent, chunks, err)
		}
	}
	cfg.TCPPorts, cfg.TCPChunks = "443,80-82,81,22", 2
	chunks, err = cfg.TCPPortChunks()
	if err != nil {
		t.Fatal(err)
	}
	var ports []int
	for _, chunk := range chunks {
		for port := chunk.Start; port <= chunk.End; port++ {
			ports = append(ports, port)
		}
	}
	if !reflect.DeepEqual(ports, []int{22, 80, 81, 82, 443}) {
		t.Fatalf("scope changed: %v", ports)
	}
	for _, invalid := range []string{"0", "65536", "80-22", "22,,80", "http", "1-2-3"} {
		cfg.TCPPorts = invalid
		if _, err := cfg.TCPPortChunks(); err == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
}
