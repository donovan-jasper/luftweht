package passive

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

var now = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

const eth = "12:00:00.000001 00:11:22:33:44:55 > ff:ff:ff:ff:ff:ff, ethertype "
const uni = "12:00:00.000001 00:11:22:33:44:55 > 66:77:88:99:aa:bb, ethertype "
const mc = "12:00:00.000001 00:11:22:33:44:55 > 01:00:5e:00:00:fb, ethertype "
const mac = "00:11:22:33:44:55"

func TestParseLine(t *testing.T) {
	ev := func(addr, source, detail, mac, name string) core.Evidence {
		return core.Evidence{Addr: netip.MustParseAddr(addr), Source: source, Kind: core.KindSeen, Detail: detail, MAC: mac, Name: name, Time: now}
	}
	none := core.Evidence{}
	cases := []struct {
		name, line string
		want       core.Evidence
	}{
		{"arp request", eth + "ARP (0x0806), length 60: Request who-has 192.168.1.1 tell 192.168.1.50, length 46", ev("192.168.1.50", "passive:arp", "arp request", mac, "")},
		{"arp request with target mac", eth + "ARP (0x0806), length 60: Request who-has 192.168.1.1 (ff:ff:ff:ff:ff:ff) tell 192.168.1.50, length 46", ev("192.168.1.50", "passive:arp", "arp request", mac, "")},
		{"arp reply", uni + "ARP (0x0806), length 60: Reply 192.168.1.1 is-at 00:aa:bb:cc:dd:ee, length 46", ev("192.168.1.1", "passive:arp", "arp reply", "00:aa:bb:cc:dd:ee", "")},
		{"arp probe", eth + "ARP (0x0806), length 60: Request who-has 192.168.1.9 tell 0.0.0.0, length 46", none},
		{"vlan arp", eth + "802.1Q (0x8100), length 64: vlan 10, p 0, ethertype ARP (0x0806), Request who-has 10.0.0.1 tell 10.0.0.2, length 46", ev("10.0.0.2", "passive:arp", "arp request", mac, "")},
		{"linux cooked", "12:00:00.000001 eth0  B   ifindex 2 00:11:22:33:44:55 ethertype ARP (0x0806), length 62: Request who-has 10.0.0.1 tell 10.0.0.2, length 42", ev("10.0.0.2", "passive:arp", "arp request", mac, "")},
		{"dhcp discover", eth + "IPv4 (0x0800), length 342: 0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 00:11:22:33:44:55, length 300", none},
		{"dhcp reply", uni + "IPv4 (0x0800), length 342: 192.168.1.1.67 > 192.168.1.100.68: BOOTP/DHCP, Reply, length 300", ev("192.168.1.1", "passive:dhcp", "dhcp", "", "")},
		{"mdns query", mc + "IPv4 (0x0800), length 85: 192.168.1.20.5353 > 224.0.0.251.5353: 0 PTR (QM)? _ipp._tcp.local. (43)", ev("192.168.1.20", "passive:mdns", "mdns", mac, "")},
		{"mdns name", mc + "IPv4 (0x0800), length 185: 192.168.1.20.5353 > 224.0.0.251.5353: 0*- [0q] 2/0/0 (Cache flush) SRV printer.local.:631 0 0, (Cache flush) A 192.168.1.20 (90)", ev("192.168.1.20", "passive:mdns", "mdns", mac, "printer.local")},
		{"llmnr", mc + "IPv4 (0x0800), length 64: 192.168.1.30.51234 > 224.0.0.252.5355: UDP, length 22", ev("192.168.1.30", "passive:llmnr", "llmnr", mac, "")},
		{"nbns", eth + "IPv4 (0x0800), length 92: 192.168.1.31.137 > 192.168.1.255.137: UDP, length 50", ev("192.168.1.31", "passive:nbns", "nbns", mac, "")},
		{"ssdp", mc + "IPv4 (0x0800), length 342: 192.168.1.40.50000 > 239.255.255.250.1900: UDP, length 300", ev("192.168.1.40", "passive:ssdp", "ssdp", mac, "")},
		{"unicast ip has no mac", uni + "IPv4 (0x0800), length 74: 10.9.9.9.44321 > 192.168.1.5.443: Flags [S], seq 1, win 65535, length 0", ev("10.9.9.9", "passive:ip", "ip", "", "")},
		{"tcp to 1900 is not ssdp", uni + "IPv4 (0x0800), length 74: 10.9.9.9.1900 > 192.168.1.5.443: Flags [S], seq 1, length 0", ev("10.9.9.9", "passive:ip", "ip", "", "")},
		{"icmp", uni + "IPv4 (0x0800), length 98: 192.168.1.7 > 192.168.1.5: ICMP echo request, id 1, seq 1, length 64", ev("192.168.1.7", "passive:ip", "ip", "", "")},
		{"ipv6 link local", "12:00:00.000001 00:11:22:33:44:55 > 33:33:ff:00:00:01, ethertype IPv6 (0x86dd), length 86: fe80::1 > ff02::1:ff00:1: ICMP6, neighbor solicitation, who has fe80::2, length 32", ev("fe80::1", "passive:ip", "ip", mac, "")},
		{"ipv6 mdns", "12:00:00.000001 00:11:22:33:44:55 > 33:33:00:00:00:fb, ethertype IPv6 (0x86dd), length 86: fe80::9.5353 > ff02::fb.5353: 0 A (QM)? x.local. (25)", ev("fe80::9", "passive:mdns", "mdns", mac, "")},
		{"multicast source", mc + "IPv4 (0x0800), length 60: 224.0.0.5 > 224.0.0.5: OSPFv2, Hello, length 44", none},
		{"broadcast source", mc + "IPv4 (0x0800), length 60: 255.255.255.255.1 > 224.0.0.5.2: UDP, length 4", none},
		{"stp", "12:00:00.000001 00:11:22:33:44:55 > 01:80:c2:00:00:00, 802.3, length 60: LLC, dsap STP (0x42)", none},
		{"junk", "tcpdump: verbose output suppressed", none},
		{"empty", "", none},
		{"payload cannot forge", uni + "IPv4 (0x0800), length 74: garbage 10.6.6.6.1 > 1.2.3.4.5: UDP", none},
	}
	for _, c := range cases {
		got := ParseLine(c.line, now)
		if c.want == none {
			if len(got) != 0 {
				t.Errorf("%s: got %+v, want nothing", c.name, got)
			}
			continue
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestMAC(t *testing.T) {
	for in, want := range map[string]string{
		"0:1:22:33:44:5":       "00:01:22:33:44:05",
		"00-11-22-AA-BB-CC":    "00:11:22:aa:bb:cc",
		"0011.22aa.bbcc":       "00:11:22:aa:bb:cc",
		"001122AABBCC":         "00:11:22:aa:bb:cc",
		"ff:ff:ff:ff:ff:ff":    "",
		"01:00:5e:00:00:fb":    "",
		"00:00:00:00:00:00":    "",
		"Incomplete":           "",
		"(incomplete)":         "",
		"01-00-11-22-33-44-55": "",
	} {
		if got := MAC(in); got != want {
			t.Errorf("MAC(%q) = %q, want %q", in, got, want)
		}
	}
}

func fake(t *testing.T, name, script string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return dir
}

func TestNeighbors(t *testing.T) {
	cases := []struct {
		goos, tool, args, out string
		want                  []string
	}{
		{"linux", "ip", "neigh", `192.168.1.1 dev eth0 lladdr 00:11:22:33:44:55 router REACHABLE
192.168.1.2 dev eth0 lladdr 00:11:22:33:44:56 STALE
192.168.1.8 dev eth0  INCOMPLETE
192.168.1.9 dev eth0  FAILED
192.168.1.10 dev eth0 lladdr 00:11:22:33:44:57 FAILED
224.0.0.22 dev eth0 lladdr 01:00:5e:00:00:16 NOARP
fe80::1 dev eth0 lladdr 00:11:22:33:44:55 STALE
`, []string{"192.168.1.1 00:11:22:33:44:55", "192.168.1.2 00:11:22:33:44:56", "fe80::1 00:11:22:33:44:55"}},
		{"darwin", "arp", "-an", `? (192.168.1.1) at 0:11:22:33:44:55 on en0 ifscope [ethernet]
? (192.168.1.7) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
`, []string{"192.168.1.1 00:11:22:33:44:55"}},
	}
	for _, c := range cases {
		fake(t, c.tool, "[ \"$*\" = \""+c.args+"\" ] || exit 9\nwhile IFS= read -r l; do echo \"$l\"; done <<'X'\n"+c.out+"X\n")
		got, err := neighbors(context.Background(), c.goos)
		if err != nil {
			t.Fatalf("%s: %v", c.goos, err)
		}
		var have []string
		for _, e := range got {
			if e.Kind != core.KindSeen || e.Source != "neighbor" || e.Time.IsZero() {
				t.Errorf("%s: bad evidence %+v", c.goos, e)
			}
			have = append(have, e.Addr.String()+" "+e.MAC)
		}
		if strings.Join(have, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: got %v, want %v", c.goos, have, c.want)
		}
	}
}

func TestNeighborsError(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if _, err := Neighbors(context.Background()); err == nil {
		t.Fatal("want error when the tool is missing")
	}
}

func TestListen(t *testing.T) {
	args := filepath.Join(t.TempDir(), "args")
	line := eth + "ARP (0x0806), length 60: Request who-has 192.168.1.1 tell 192.168.1.50, length 46"
	fake(t, "tcpdump", "echo \"$*\" > "+args+"\necho '"+line+"'\necho '"+line+"'\nexec /bin/sleep 30\n")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var got []core.Evidence
	first := make(chan struct{}, 10)
	done := make(chan error, 1)
	go func() {
		done <- Listen(ctx, "eth9", func(e core.Evidence) { got = append(got, e); first <- struct{}{} })
	}()
	<-first
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("cancel should return nil, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Listen did not return after cancel")
	}
	if len(got) != 1 {
		t.Errorf("repeats inside a minute should be emitted once, got %d", len(got))
	}
	a, _ := os.ReadFile(args)
	if strings.TrimSpace(string(a)) != "-l -n -e -i eth9" {
		t.Errorf("args = %q", a)
	}
}

func TestListenFailure(t *testing.T) {
	fake(t, "tcpdump", "echo 'tcpdump: permission denied' >&2\nexit 1\n")
	err := Listen(context.Background(), "", func(core.Evidence) {})
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("got %v", err)
	}
}
