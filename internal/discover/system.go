package discover

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/dnsdisc"
	"github.com/donovan-jasper/luftweht/internal/nmapx"
	"github.com/donovan-jasper/luftweht/internal/nxc"
	"github.com/donovan-jasper/luftweht/internal/passive"
)

// Link is an interface with a segment attached to it: broadcast capable, with a
// hardware address. A VPN tunnel is not one.
type Link struct {
	Name     string
	Prefixes []netip.Prefix
}

// System is everything the engine asks of the machine and the network. Tests
// replace it, so that nothing leaves the test process.
type System struct {
	Runner nmapx.Runner
	// Probe opens a TCP connection to a canary and closes it.
	Probe func(ctx context.Context, target netip.AddrPort) error
	// Links returns the attached links and every address of this machine.
	Links     func() (links []Link, own []netip.Addr, err error)
	Listen    func(ctx context.Context, iface string, emit func(core.Evidence)) error
	Neighbors func(ctx context.Context) ([]core.Evidence, error)
	Resolver  func() (server netip.Addr, domain string, err error)
	NXC       func() (string, bool)

	CanaryEvery time.Duration // between canary checks during a step
	PausePoll   time.Duration // between looks at the pause switch
	ARPEvery    time.Duration // between the starts of port scans on a link
	// RetryAfter is the waits between rounds of nmap failures before the run
	// pauses.
	RetryAfter []time.Duration
}

// DefaultSystem is the real machine, running nmap from nmapBin.
func DefaultSystem(nmapBin string) System {
	return System{
		Runner:      nmapx.NewRunner(nmapBin),
		Probe:       connectProbe,
		Links:       systemLinks,
		Listen:      passive.Listen,
		Neighbors:   passive.Neighbors,
		Resolver:    dnsdisc.SystemResolver,
		NXC:         nxc.Find,
		CanaryEvery: 30 * time.Second,
		PausePoll:   time.Second,
		ARPEvery:    100 * time.Millisecond,
		RetryAfter:  []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute},
	}
}

func connectProbe(ctx context.Context, target netip.AddrPort) error {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return err
	}
	return c.Close()
}

func systemLinks() ([]Link, []netip.Addr, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	var links []Link
	var own []netip.Addr
	for _, i := range interfaces {
		addrs, err := i.Addrs()
		if err != nil {
			return nil, nil, fmt.Errorf("addresses of %s: %w", i.Name, err)
		}
		link := Link{Name: i.Name}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			own = append(own, p.Addr().Unmap())
			link.Prefixes = append(link.Prefixes, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
		}
		attached := i.Flags&net.FlagUp != 0 && i.Flags&net.FlagBroadcast != 0 &&
			i.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0 && len(i.HardwareAddr) > 0
		if attached && len(link.Prefixes) > 0 {
			links = append(links, link)
		}
	}
	return links, own, nil
}
