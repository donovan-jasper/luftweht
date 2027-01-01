// Package passive learns about hosts without sending anything: it reads
// tcpdump output and the operating system's neighbor table.
package passive

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
)

const (
	repeatAfter = time.Minute // an unchanged observation is passed on at most this often
	maxTracked  = 100_000     // bounds memory when someone floods spoofed sources
)

// Listen runs tcpdump on iface (empty: tcpdump's default) and calls emit, from
// one goroutine, for what it hears. It returns nil when ctx is cancelled and an
// error if tcpdump stops for any other reason.
func Listen(ctx context.Context, iface string, emit func(core.Evidence)) error {
	args := []string{"-l", "-n", "-e"}
	if iface != "" {
		args = append(args, "-i", iface)
	}
	cmd := exec.CommandContext(ctx, "tcpdump", args...)
	cmd.WaitDelay = 2 * time.Second
	stderr := &tail{}
	cmd.Stderr = stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("start tcpdump: %w", err)
	}
	last := map[core.Evidence]time.Time{}
	lines := bufio.NewScanner(out)
	lines.Buffer(make([]byte, 64<<10), 1<<20)
	for lines.Scan() {
		now := time.Now()
		for _, e := range ParseLine(lines.Text(), now) {
			key := e
			key.Time = time.Time{}
			if t, ok := last[key]; ok && now.Sub(t) < repeatAfter {
				continue
			}
			if len(last) >= maxTracked {
				clear(last)
			}
			last[key] = now
			emit(e)
		}
	}
	readErr := lines.Err()
	if readErr != nil {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if err := errors.Join(readErr, waitErr); err != nil {
		return fmt.Errorf("tcpdump: %w: %s", err, strings.TrimSpace(string(stderr.b)))
	}
	return fmt.Errorf("tcpdump stopped on its own: %s", strings.TrimSpace(string(stderr.b)))
}

// tail keeps the last part of what is written to it.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 2048 {
		t.b = t.b[len(t.b)-2048:]
	}
	return len(p), nil
}

const macRE = `[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}`

var (
	// timestamp, optional Linux "any" interface columns, MACs, ethertype.
	// Everything is anchored at the start so packet contents cannot forge it.
	headerRE = regexp.MustCompile(`^\d\d:\d\d:\d\d\.\d+ +(?:(?:\S+ +)?(?:In|Out|B|M|P) +(?:ifindex \d+ +)?)?(` + macRE + `)(?: > (` + macRE + `))?,? ethertype (\S+)(?: \(0x[0-9a-fA-F]+\))?, length \d+: (.*)$`)
	vlanRE   = regexp.MustCompile(`^vlan \d+, p \d+(?:, DEI)?, ethertype (\S+?)(?: \(0x[0-9a-fA-F]+\))?, `)
	arpRE    = regexp.MustCompile(`^(?:Ethernet \(len 6\), IPv4 \(len 4\), )?(?:Request who-has \S+(?: \([^)]*\))? tell ([^\s,]+)|Reply ([^\s,]+) is-at (` + macRE + `))`)
	ipRE     = regexp.MustCompile(`^([0-9a-fA-F:.]+) > ([0-9a-fA-F:.]+): (.*)$`)
	srvRE    = regexp.MustCompile(` SRV ([^\s,()]+\.local)\.:\d+`)
)

// ParseLine turns one line of `tcpdump -l -n -e` into evidence about the sender.
//
// The MAC is only reported when the sender must be on the local segment (ARP,
// group-addressed frames, link-local sources). A routed unicast packet carries
// the router's MAC, which would wrongly tie many addresses to one machine.
func ParseLine(line string, now time.Time) []core.Evidence {
	m := headerRE.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	src, dst, etype, payload := m[1], m[2], m[3], m[4]
	for {
		v := vlanRE.FindStringSubmatch(payload)
		if v == nil {
			break
		}
		etype, payload = v[1], payload[len(v[0]):]
	}
	e := core.Evidence{Kind: core.KindSeen, Time: now}
	switch etype {
	case "ARP":
		a := arpRE.FindStringSubmatch(payload)
		if a == nil {
			return nil
		}
		ip, hw := a[1], src
		e.Source, e.Detail = "passive:arp", "arp request"
		if a[2] != "" {
			ip, hw, e.Detail = a[2], a[3], "arp reply"
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return nil
		}
		e.Addr, e.MAC = addr, MAC(hw)
	case "IPv4", "IPv6":
		p := ipRE.FindStringSubmatch(payload)
		if p == nil {
			return nil
		}
		from, fromPort, ok := endpoint(p[1])
		if !ok {
			return nil
		}
		to, toPort, ok := endpoint(p[2])
		if !ok {
			return nil
		}
		proto := "ip"
		// TCP lines start with "Flags ["; the named protocols are all UDP.
		if !strings.HasPrefix(p[3], "Flags [") {
			proto = protocol(fromPort, toPort)
		}
		e.Addr, e.Source, e.Detail = from, "passive:"+proto, proto
		if group(dst) || to.IsMulticast() || from.IsLinkLocalUnicast() {
			e.MAC = MAC(src)
		}
		if proto == "mdns" {
			e.Name = srvName(p[3])
		}
	default:
		return nil
	}
	e.Addr = e.Addr.Unmap()
	if !Usable(e.Addr) {
		return nil
	}
	return []core.Evidence{e}
}

// endpoint splits tcpdump's "address" or "address.port".
func endpoint(s string) (netip.Addr, string, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return a, "", true
	}
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return netip.Addr{}, "", false
	}
	a, err := netip.ParseAddr(s[:i])
	return a, s[i+1:], err == nil
}

func protocol(ports ...string) string {
	for _, p := range ports {
		switch p {
		case "67", "68":
			return "dhcp"
		case "5353":
			return "mdns"
		case "5355":
			return "llmnr"
		case "137", "138":
			return "nbns"
		case "1900":
			return "ssdp"
		}
	}
	return "ip"
}

// srvName returns the announcing host's name when the packet names exactly one.
func srvName(s string) string {
	name := ""
	for _, m := range srvRE.FindAllStringSubmatch(s, -1) {
		if name != "" && name != m[1] {
			return ""
		}
		name = m[1]
	}
	if len(name) > 253 {
		return ""
	}
	return name
}

// group reports whether mac is a broadcast or multicast address.
func group(mac string) bool {
	return len(mac) > 1 && strings.IndexByte("13579bdfBDF", mac[1]) >= 0
}

// Usable reports whether a can be the address of one machine.
func Usable(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
		return false
	}
	if a.Is4() {
		b := a.As4()
		return b[0] != 0 && b != [4]byte{255, 255, 255, 255}
	}
	return true
}

// MAC returns s as lower case, colon separated, or "" if s is not the hardware
// address of one machine. It accepts the colon, dash, Cisco dotted and bare
// forms, including macOS's omission of leading zeros.
func MAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var parts []string
	width := 2
	switch {
	case strings.Contains(s, ":"):
		parts = strings.Split(s, ":")
	case strings.Contains(s, "-"):
		parts = strings.Split(s, "-")
	case strings.Contains(s, "."):
		parts, width = strings.Split(s, "."), 4
	default:
		parts, width = []string{s}, 12
	}
	if len(parts)*width != 12 {
		return ""
	}
	var hex strings.Builder
	for _, p := range parts {
		if p == "" || len(p) > width || (width > 2 && len(p) != width) {
			return ""
		}
		hex.WriteString(strings.Repeat("0", width-len(p)) + p)
	}
	h := hex.String()
	if len(h) != 12 || strings.Trim(h, "0123456789abcdef") != "" || h == "000000000000" {
		return ""
	}
	out := h[0:2] + ":" + h[2:4] + ":" + h[4:6] + ":" + h[6:8] + ":" + h[8:10] + ":" + h[10:12]
	if group(out) {
		return ""
	}
	return out
}

// Neighbors reads the complete entries of the operating system's neighbor table.
func Neighbors(ctx context.Context) ([]core.Evidence, error) {
	return neighbors(ctx, runtime.GOOS)
}

var arpLineRE = regexp.MustCompile(`^\S+ \(([^)]+)\) at (\S+)(?: \[\w+\])?(?: on (\S+))?`)

func neighbors(ctx context.Context, goos string) ([]core.Evidence, error) {
	name, args := "ip", []string{"neigh"}
	if goos == "darwin" {
		name, args = "arp", []string{"-an"}
	}
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	now := time.Now()
	var found []core.Evidence
	for _, line := range strings.Split(string(out), "\n") {
		var ip, hw, dev string
		if goos == "darwin" {
			m := arpLineRE.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			ip, hw, dev = m[1], m[2], m[3]
		} else {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			switch f[len(f)-1] {
			case "FAILED", "INCOMPLETE", "NOARP":
				continue
			}
			ip = f[0]
			for i := 1; i+1 < len(f); i++ {
				switch f[i] {
				case "dev":
					dev = f[i+1]
				case "lladdr":
					hw = f[i+1]
				}
			}
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		addr = addr.WithZone("").Unmap()
		hw = MAC(hw)
		if hw == "" || !Usable(addr) {
			continue
		}
		e := core.Evidence{Addr: addr, Source: "neighbor", Kind: core.KindSeen, MAC: hw, Time: now}
		if dev != "" {
			e.Detail = "on " + dev
		}
		found = append(found, e)
	}
	return found, nil
}
