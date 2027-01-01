package store

import (
	"slices"
	"testing"

	"github.com/donovan-jasper/luftweht/internal/core"
)

func TestHostsBannersAndSilentLast(t *testing.T) {
	s := newStore(t)
	must(t, s.AddEvidence(false,
		core.Evidence{Addr: a1, Source: "file:dhcp", Kind: core.KindRecorded},
		core.Evidence{Addr: a2, Source: "nmap:ping", Kind: core.KindAnswered, Detail: "echo-reply"},
	))
	must(t, s.SavePorts(port(a2, 22, core.StateOpen), port(a2, 80, core.StateOpen), port(a2, 81, core.StateClosed)))
	must(t, s.SaveVersions(core.Port{Addr: a2, Proto: "tcp", Number: 22, State: core.StateOpen, Service: "ssh", Product: "OpenSSH", Version: "9.6"}))

	hosts, _, err := s.Hosts(core.HostFilter{SilentLast: true})
	must(t, err)
	if len(hosts) != 2 || hosts[0].Addr != a2 || hosts[1].Addr != a1 {
		t.Fatalf("order %+v", hosts)
	}
	if want := []core.Banner{{Port: "22/tcp", Text: "OpenSSH 9.6"}}; !slices.Equal(hosts[0].Banners, want) {
		t.Errorf("banners %+v", hosts[0].Banners)
	}
}
