package nmapx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
)

// The fake nmap copies $FAKE/xml to the -oX path and replays $FAKE/out and $FAKE/err.
const fakeNmap = `#!/bin/sh
printf '%s\n' "$@" > "$FAKE/args"
cat > "$FAKE/stdin"
prev=""
for a in "$@"; do
  if [ "$prev" = "-oX" ]; then cp "$FAKE/xml" "$a"; printf '%s' "$a" > "$FAKE/xmlpath"; fi
  prev="$a"
done
cat "$FAKE/out"
cat "$FAKE/err" >&2
if [ -f "$FAKE/hang" ]; then exec sleep 30; fi
exit "$(cat "$FAKE/exit")"
`

type fake struct {
	xml, out, err string
	exit          int
	hang          bool
}

func (f fake) install(t *testing.T) (bin, dir string) {
	t.Helper()
	dir = t.TempDir()
	write := func(name, body string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("nmap", fakeNmap, 0o755)
	write("xml", f.xml, 0o600)
	write("out", f.out, 0o600)
	write("err", f.err, 0o600)
	write("exit", fmt.Sprint(f.exit), 0o600)
	if f.hang {
		write("hang", "", 0o600)
	}
	t.Setenv("FAKE", dir)
	return filepath.Join(dir, "nmap"), dir
}

var (
	a1 = netip.MustParseAddr("192.0.2.1")
	a2 = netip.MustParseAddr("192.0.2.2")
)

func doc(body string) string {
	return `<?xml version="1.0"?><nmaprun scanner="nmap">` + body +
		`<runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>`
}

func scaninfo(tcp, udp int) string {
	s := ""
	if tcp > 0 {
		s += fmt.Sprintf(`<scaninfo type="syn" protocol="tcp" numservices="%d" services="x"/>`, tcp)
	}
	if udp > 0 {
		s += fmt.Sprintf(`<scaninfo type="udp" protocol="udp" numservices="%d" services="x"/>`, udp)
	}
	return s
}

func hostXML(addr, state, reason string, extra string) string {
	return fmt.Sprintf(`<host><status state="%s" reason="%s" reason_ttl="63"/><address addr="%s" addrtype="ipv4"/>%s</host>`,
		state, reason, addr, extra)
}

func port(proto string, n int, state, reason, more string) string {
	return fmt.Sprintf(`<port protocol="%s" portid="%d"><state state="%s" reason="%s" reason_ttl="62"%s/><service name="svc" method="table"/></port>`,
		proto, n, state, reason, more)
}

func extra(state, reason string, n int) string {
	return fmt.Sprintf(`<extraports state="%s" count="%d"><extrareasons reason="%s" count="%d" proto="tcp"/></extraports>`, state, n, reason, n)
}

func run(t *testing.T, f fake, args []string, targets ...netip.Addr) (Result, error, []core.Port) {
	t.Helper()
	bin, _ := f.install(t)
	var live []core.Port
	res, err := NewRunner(bin).Run(context.Background(), Job{Args: args, Targets: targets}, func(p core.Port) { live = append(live, p) })
	return res, err, live
}

var (
	pingArgs = []string{"-sn", "-n", "-PE"}
	portArgs = []string{"-Pn", "-n", "-sS", "-p", "1-3"}
)

func details(ev []core.Evidence) []string {
	var out []string
	for _, e := range ev {
		out = append(out, fmt.Sprintf("%s %s %s %s", e.Addr, e.Source, e.Kind, e.Detail))
	}
	return out
}

func TestInvocation(t *testing.T) {
	bin, dir := fake{xml: doc("")}.install(t)
	job := Job{Args: []string{"-sn", "-n"}, Targets: []netip.Addr{a1, a2}}
	if _, err := NewRunner(bin).Run(context.Background(), job, nil); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := read("stdin"); got != "192.0.2.1\n192.0.2.2\n" {
		t.Errorf("stdin %q", got)
	}
	args := strings.Split(strings.TrimSpace(read("args")), "\n")
	want := []string{"-sn", "-n", "-v", "-iL", "-", "-oX", read("xmlpath")}
	if !reflect.DeepEqual(args, want) {
		t.Errorf("args %v, want %v", args, want)
	}
	if _, err := os.Stat(read("xmlpath")); !os.IsNotExist(err) {
		t.Errorf("XML temp file left behind: %v", err)
	}
	if len(job.Args) != 2 {
		t.Error("job arguments were modified")
	}
}

func TestIPv6AndMixedTargets(t *testing.T) {
	bin, dir := fake{xml: doc("")}.install(t)
	six := netip.MustParseAddr("2001:db8::1")
	if _, err := NewRunner(bin).Run(context.Background(), Job{Args: []string{"-sn", "-v"}, Targets: []netip.Addr{six}}, nil); err != nil {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	if !strings.HasPrefix(string(args), "-sn\n-v\n-6\n-iL\n") {
		t.Errorf("args %q", args)
	}
	os.Remove(filepath.Join(dir, "args"))
	if _, err := NewRunner(bin).Run(context.Background(), Job{Args: pingArgs, Targets: []netip.Addr{a1, six}}, nil); err == nil {
		t.Error("mixed address families accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "args")); err == nil {
		t.Error("nmap ran for a refused job")
	}
}

func TestForbiddenArgumentsNeverRun(t *testing.T) {
	for _, args := range [][]string{
		{"-T4"}, {"-T5"}, {"-T", "4"}, {"-Tinsane"}, {"--min-rate", "10"}, {"--min-rate=10"},
		{"--host-timeout", "5m"}, {"--defeat-icmp-ratelimit"},
	} {
		bin, dir := fake{xml: doc("")}.install(t)
		if _, err := NewRunner(bin).Run(context.Background(), Job{Args: args, Targets: []netip.Addr{a1}}, nil); err == nil {
			t.Errorf("%v accepted", args)
		}
		if _, err := os.Stat(filepath.Join(dir, "args")); err == nil {
			t.Errorf("%v reached nmap", args)
		}
	}
}

func TestPingEvidenceAndProof(t *testing.T) {
	cases := []struct {
		name, state, reason string
		answered, proven    bool
	}{
		{"echo", "up", "echo-reply", true, true},
		{"timestamp", "up", "timestamp-reply", true, true},
		{"netmask", "up", "addressmask-reply", true, true},
		{"syn-ack", "up", "syn-ack", true, true},
		{"reset", "up", "reset", true, true},
		{"udp", "up", "udp-response", true, true},
		{"port unreachable", "up", "port-unreach", true, true},
		{"proto", "up", "proto-response", true, true},
		{"sctp", "up", "init-ack", true, true},
		{"user-set", "up", "user-set", false, false},
		{"localhost", "up", "localhost-response", false, false},
		{"unknown reason", "up", "something-new", false, false},
		{"empty reason", "up", "", false, false},
		{"silent", "down", "no-response", false, true},
		{"router says no host", "down", "host-unreach", false, true},
		{"no route", "down", "net-unreach", false, false},
		{"blocked by firewall", "down", "admin-prohibited", false, false},
		{"odd state", "unknown", "echo-reply", false, false},
	}
	for _, c := range cases {
		res, err, _ := run(t, fake{xml: doc(hostXML("192.0.2.1", c.state, c.reason, ""))}, pingArgs, a1)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := len(res.Evidence) == 1; got != c.answered {
			t.Errorf("%s: evidence %v", c.name, details(res.Evidence))
		}
		if res.Proven[a1] != c.proven {
			t.Errorf("%s: proven %v, want %v", c.name, res.Proven[a1], c.proven)
		}
		if c.answered && len(res.Evidence) == 1 {
			e := res.Evidence[0]
			if e.Kind != core.KindAnswered || e.Source != "nmap:ping" || e.TTL != 63 || e.Detail != c.reason+" ttl=63" || e.Time.IsZero() {
				t.Errorf("%s: %+v", c.name, e)
			}
		}
	}
}

func TestMACVendorAndForeignReply(t *testing.T) {
	x := `<host><status state="up" reason="arp-response" reason_ttl="0"/><address addr="192.0.2.1" addrtype="ipv4"/>` +
		`<address addr="AA:BB:CC:00:11:22" addrtype="mac" vendor="Acme"/></host>` +
		// An address we did not ask for is reported but never proven.
		hostXML("192.0.2.9", "up", "echo-reply", "") +
		// A MAC without a real reply is nothing.
		`<host><status state="up" reason="user-set"/><address addr="192.0.2.2" addrtype="ipv4"/><address addr="AA:BB:CC:00:11:33" addrtype="mac"/></host>`
	res, err, _ := run(t, fake{xml: doc(x)}, pingArgs, a1, a2)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.1 nmap:ping answered arp-response vendor=Acme", "192.0.2.9 nmap:ping answered echo-reply ttl=63"}
	if !reflect.DeepEqual(details(res.Evidence), want) {
		t.Errorf("evidence %q", details(res.Evidence))
	}
	if res.Evidence[0].MAC != "aa:bb:cc:00:11:22" {
		t.Errorf("MAC %q", res.Evidence[0].MAC)
	}
	if !reflect.DeepEqual(res.Proven, map[netip.Addr]bool{a1: true}) {
		t.Errorf("proven %v", res.Proven)
	}
}

func TestTargetMissingFromXMLIsUnproven(t *testing.T) {
	res, err, _ := run(t, fake{xml: doc(hostXML("192.0.2.1", "down", "no-response", ""))}, pingArgs, a1, a2)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Proven[a1] || res.Proven[a2] {
		t.Fatalf("proven %v", res.Proven)
	}
}

func portHost(addr, body string) string {
	return hostXML(addr, "up", "user-set", "<ports>"+body+"</ports>")
}

func TestPortEvidence(t *testing.T) {
	cases := []struct {
		name, proto, state, reason, more string
		answered                         bool
	}{
		{"open", "tcp", "open", "syn-ack", "", true},
		{"closed", "tcp", "closed", "reset", "", true},
		{"refused", "tcp", "closed", "conn-refused", "", true},
		{"udp open", "udp", "open", "udp-response", "", true},
		{"udp closed", "udp", "closed", "port-unreach", "", true},
		{"closed by someone else", "udp", "closed", "port-unreach", ` reason_ip="192.0.2.254"`, false},
		{"silence", "tcp", "filtered", "no-response", "", false},
		{"udp silence", "udp", "open|filtered", "no-response", "", false},
		{"rejected by the target", "tcp", "filtered", "admin-prohibited", "", true},
		{"named as the target", "tcp", "filtered", "host-unreach", ` reason_ip="192.0.2.1"`, true},
		{"rejected by a router", "tcp", "filtered", "admin-prohibited", ` reason_ip="192.0.2.254"`, false},
		{"unreachable of unknown origin", "tcp", "filtered", "host-unreach", "", false},
	}
	for _, c := range cases {
		x := doc(scaninfo(1, 0) + portHost("192.0.2.1", port(c.proto, 7, c.state, c.reason, c.more)))
		res, err, _ := run(t, fake{xml: x}, []string{"-Pn"}, a1)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(res.Ports) != 1 || res.Ports[0].State != c.state || res.Ports[0].Number != 7 || res.Ports[0].Proto != c.proto ||
			res.Ports[0].Reason != c.reason || res.Ports[0].TTL != 62 || res.Ports[0].Addr != a1 || res.Ports[0].Service != "svc" {
			t.Errorf("%s: ports %+v", c.name, res.Ports)
		}
		if got := len(res.Evidence) == 1; got != c.answered {
			t.Errorf("%s: evidence %q", c.name, details(res.Evidence))
		}
		if !res.Proven[a1] {
			t.Errorf("%s: unproven %q", c.name, res.Warnings)
		}
	}
	res, _, _ := run(t, fake{xml: doc(scaninfo(1, 1) + portHost("192.0.2.1",
		port("tcp", 445, "open", "syn-ack", "")+port("udp", 161, "open", "udp-response", "")))}, []string{"-Pn"}, a1)
	want := []string{"192.0.2.1 nmap:port answered syn-ack 445", "192.0.2.1 nmap:port answered udp-response 161/udp"}
	if !reflect.DeepEqual(details(res.Evidence), want) {
		t.Errorf("detail %q", details(res.Evidence))
	}
}

// An "open" that no real reply backs must not reach the store, because an open
// port alone confirms a host.
func TestUnbackedOpenIsDroppedAndUnproven(t *testing.T) {
	for _, reason := range []string{"user-set", "no-response", "localhost-response", "new-thing"} {
		x := doc(scaninfo(1, 0) + portHost("192.0.2.1", port("tcp", 80, "open", reason, "")))
		res, _, _ := run(t, fake{xml: x}, []string{"-Pn"}, a1)
		if len(res.Ports) != 0 || len(res.Evidence) != 0 || res.Proven[a1] {
			t.Errorf("%s: %+v", reason, res)
		}
	}
}

func TestPortProof(t *testing.T) {
	full := port("tcp", 1, "open", "syn-ack", "") + extra("closed", "reset", 2)
	good := doc(scaninfo(3, 0) + portHost("192.0.2.1", full))
	noStats := strings.Replace(good, `exit="success"`, `exit="error"`, 1)
	cases := []struct {
		name   string
		f      fake
		args   []string
		proven bool
	}{
		{"complete", fake{xml: good}, portArgs, true},
		{"benign stderr", fake{xml: good, err: "Warning: File ./nmap-services exists, but Nmap is using /usr/share/nmap/nmap-services\n"}, portArgs, true},
		{"banner mentioning sendto", fake{xml: good, out: "1/tcp open  x syn-ack sendto giving up\n| banner: sendto\nSF:sendto\n"}, portArgs, true},
		{"slowdown notice", fake{xml: good, out: "Increasing send delay for 192.0.2.1 from 0 to 5 due to 11 out of 31 dropped probes since last increase.\n"}, portArgs, true},
		{"one port missing", fake{xml: doc(scaninfo(4, 0) + portHost("192.0.2.1", full))}, portArgs, false},
		{"one port too many", fake{xml: doc(scaninfo(2, 0) + portHost("192.0.2.1", full))}, portArgs, false},
		{"listed twice", fake{xml: doc(scaninfo(2, 0) + portHost("192.0.2.1", port("tcp", 1, "closed", "reset", "")+port("tcp", 1, "closed", "reset", "")))}, portArgs, false},
		{"no scaninfo", fake{xml: doc(portHost("192.0.2.1", full))}, portArgs, false},
		{"UDP asked, not scanned", fake{xml: good}, []string{"-Pn", "-sS", "-sU"}, false},
		{"TCP asked, not scanned", fake{xml: doc(scaninfo(0, 3) + portHost("192.0.2.1", full))}, portArgs, false},
		{"no ports element", fake{xml: doc(scaninfo(3, 0) + hostXML("192.0.2.1", "up", "user-set", ""))}, portArgs, false},
		{"down", fake{xml: doc(scaninfo(3, 0) + hostXML("192.0.2.1", "down", "no-response", ""))}, portArgs, false},
		{"host timed out", fake{xml: strings.Replace(good, "<host>", `<host timedout="true">`, 1)}, portArgs, false},
		{"absent", fake{xml: doc(scaninfo(3, 0))}, portArgs, false},
		{"send refused locally", fake{xml: doc(scaninfo(3, 0) + portHost("192.0.2.1", extra("filtered", "perm-denied", 3)))}, portArgs, false},
		{"no network", fake{xml: doc(scaninfo(3, 0) + portHost("192.0.2.1", extra("filtered", "net-unreach", 3)))}, portArgs, false},
		{"open ports collapsed", fake{xml: doc(scaninfo(3, 0) + portHost("192.0.2.1", extra("open", "syn-ack", 3)))}, portArgs, false},
		{"discovered open missing from XML", fake{xml: good, out: "Discovered open port 2/tcp on 192.0.2.1\n"}, portArgs, false},
		{"runstats failed", fake{xml: noStats}, portArgs, false},
		{"no runstats", fake{xml: `<nmaprun>` + scaninfo(3, 0) + portHost("192.0.2.1", full) + `</nmaprun>`}, portArgs, false},
		{"nonzero exit", fake{xml: good, exit: 1}, portArgs, false},
		{"retransmission cap", fake{xml: good, out: "Warning: 192.0.2.1 giving up on port because retransmission cap hit (2).\n"}, portArgs, false},
		{"cap without an address", fake{xml: good, err: "giving up on port because retransmission cap hit\n"}, portArgs, false},
		{"sendto", fake{xml: good, err: "sendto in send_ip_packet_sd: sendto(5, packet, 44, 0, 192.0.2.200, 16) => Operation not permitted\n"}, portArgs, false},
		{"sendto on stdout", fake{xml: good, out: "sendto in send_ip_packet_sd: sendto(5, ...) => No buffer space available\n"}, portArgs, false},
		{"omitted errors", fake{xml: good, err: "Omitting future Sendto error messages now that 10 have been shown.\n"}, portArgs, false},
		{"eth_send", fake{xml: good, err: "WARNING: eth_send of ARP packet returned -1 rather than expected 42 bytes (errno=55)\n"}, portArgs, false},
		{"no route", fake{xml: good, err: "setup_target: failed to determine route to 192.0.2.1\n"}, portArgs, false},
		{"strange error", fake{xml: good, err: "Strange error from connect (65):No route to host\n"}, portArgs, false},
		{"bailed", fake{xml: good, out: "Strange SO_ERROR from connection to 192.0.2.1 (1 - 'x') -- bailing scan\n"}, portArgs, false},
		{"no next hop", fake{xml: good, err: "nmap: Failed to determine dst MAC address for target 192.0.2.1\n"}, portArgs, false},
		{"read error", fake{xml: good, out: "Strange read error from 192.0.2.1 (104 - Connection reset by peer)\n"}, portArgs, false},
	}
	for _, c := range cases {
		res, err, _ := run(t, c.f, c.args, a1)
		if res.Proven[a1] != c.proven {
			t.Errorf("%s: proven %v, want %v (err %v, warnings %q)", c.name, res.Proven[a1], c.proven, err, res.Warnings)
		}
		wantErr := c.f.exit != 0 || c.name == "runstats failed" || c.name == "no runstats"
		if (err != nil) != wantErr {
			t.Errorf("%s: err %v", c.name, err)
		}
		if !c.proven && len(res.Warnings) == 0 && err == nil {
			t.Errorf("%s: unproven without a warning", c.name)
		}
	}
}

func TestCapWarningOnlyVoidsItsAddress(t *testing.T) {
	x := doc(scaninfo(1, 0) + portHost("192.0.2.1", extra("filtered", "no-response", 1)) + portHost("192.0.2.2", extra("filtered", "no-response", 1)))
	res, _, _ := run(t, fake{xml: x, out: "Warning: 192.0.2.2 giving up on port because retransmission cap hit (2).\n"}, portArgs, a1, a2)
	if !res.Proven[a1] || res.Proven[a2] {
		t.Fatalf("proven %v", res.Proven)
	}
}

func TestLiveOpenPorts(t *testing.T) {
	out := "Starting Nmap\nDiscovered open port 445/tcp on 192.0.2.1\nDiscovered open port 445/tcp on 192.0.2.1\nDiscovered open port 161/udp on 192.0.2.1\n"
	x := doc(scaninfo(1, 1) + portHost("192.0.2.1", port("tcp", 445, "open", "syn-ack", "")+port("udp", 161, "open", "udp-response", "")))
	res, err, live := run(t, fake{xml: x, out: out}, []string{"-Pn"}, a1)
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 2 || live[0].Number != 445 || live[1].Proto != "udp" || live[0].State != core.StateOpen || live[0].Addr != a1 || live[0].Time.IsZero() {
		t.Errorf("live %+v", live)
	}
	if len(res.Ports) != 2 || len(res.Evidence) != 2 || !res.Proven[a1] {
		t.Errorf("result %+v", res)
	}
}

// A killed run keeps what was found and proves nothing.
func TestKilledRun(t *testing.T) {
	partial := `<?xml version="1.0"?><nmaprun>` + scaninfo(2, 0) +
		portHost("192.0.2.1", port("tcp", 22, "open", "syn-ack", "")+port("tcp", 23, "closed", "reset", "")) +
		`<host><status state="up" reason="user-set"/><address addr="192.0.2.2" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"`
	bin, _ := fake{xml: partial, out: "Discovered open port 22/tcp on 192.0.2.1\nDiscovered open port 443/tcp on 192.0.2.2\n", hang: true}.install(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	seen := 0
	start := time.Now()
	res, err := NewRunner(bin).Run(ctx, Job{Args: portArgs, Targets: []netip.Addr{a1, a2}}, func(core.Port) {
		// Both lines arrive while nmap is still running.
		if seen++; seen == 2 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) || time.Since(start) > 10*time.Second {
		t.Fatalf("err %v after %s", err, time.Since(start))
	}
	var got []string
	for _, p := range res.Ports {
		got = append(got, fmt.Sprintf("%s %d %s", p.Addr, p.Number, p.State))
	}
	want := []string{"192.0.2.1 22 open", "192.0.2.2 443 open"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ports %q", got)
	}
	// A reset is still a reply, although the closed port is not recorded.
	wantEv := []string{"192.0.2.1 nmap:port answered syn-ack 22", "192.0.2.1 nmap:port answered reset 23", "192.0.2.2 nmap:port answered open 443"}
	if !reflect.DeepEqual(details(res.Evidence), wantEv) {
		t.Errorf("evidence %q", details(res.Evidence))
	}
	if len(res.Proven) != 0 {
		t.Errorf("proven %v", res.Proven)
	}
}

func TestUnreadableOutput(t *testing.T) {
	for _, x := range []string{"", "not xml", "<nmaprun>"} {
		res, err, _ := run(t, fake{xml: x}, pingArgs, a1)
		if err == nil || len(res.Proven) != 0 {
			t.Errorf("%q: err %v proven %v", x, err, res.Proven)
		}
	}
	if _, err := NewRunner(filepath.Join(t.TempDir(), "absent")).Run(context.Background(), Job{Args: pingArgs}, nil); err == nil {
		t.Error("missing binary accepted")
	}
}

// nmap collapses many ports in one state into extraports, so a machine that
// refuses every port is only visible there. Old versions write plural reasons.
func TestCollapsedPorts(t *testing.T) {
	cases := []struct {
		state, reason    string
		answered, proven bool
	}{
		{"closed", "reset", true, true},
		{"closed", "resets", true, true},
		{"closed", "conn-refused", true, true},
		// The sender of a collapsed unreachable is not recorded.
		{"closed", "port-unreach", false, true},
		{"filtered", "no-response", false, true},
		{"filtered", "no-responses", false, true},
		{"filtered", "perm-denieds", false, false},
		{"filtered", "net-unreaches", false, false},
		{"filtered", "unknown-responses", false, false},
	}
	for _, c := range cases {
		x := doc(scaninfo(100, 0) + portHost("192.0.2.1", extra(c.state, c.reason, 100)))
		res, err, _ := run(t, fake{xml: x}, []string{"-Pn"}, a1)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Ports) != 0 || res.Proven[a1] != c.proven {
			t.Errorf("%s: ports %v proven %v", c.reason, res.Ports, res.Proven)
		}
		var want []string
		if c.answered {
			reason := strings.TrimSuffix(c.reason, "s")
			want = []string{"192.0.2.1 nmap:port answered " + reason + " (100 tcp ports)"}
		}
		if !reflect.DeepEqual(details(res.Evidence), want) {
			t.Errorf("%s: evidence %q", c.reason, details(res.Evidence))
		}
	}
}

// Names come from other machines and must not look like nmap's own errors.
func TestNamesAreNotWarnings(t *testing.T) {
	x := doc(scaninfo(1, 0) + portHost("192.0.2.1", port("tcp", 1, "closed", "reset", "")))
	out := "Nmap scan report for sendto-giving-up.example (192.0.2.1)\nMAC Address: AA:BB:CC:00:11:22 (Strange Devices)\nrDNS record for 192.0.2.1: strange.example\n"
	res, _, _ := run(t, fake{xml: x, out: out}, []string{"-Pn"}, a1)
	if !res.Proven[a1] {
		t.Fatalf("warnings %q", res.Warnings)
	}
}

// A router saying it cannot reach a target is noted, and is no evidence.
func TestRouterUnreachableIsNoted(t *testing.T) {
	for _, c := range []struct {
		name, args, body string
		want             bool
	}{
		{"ping", "-sn", `<host><status state="down" reason="host-unreach"/><address addr="192.0.2.1" addrtype="ipv4"/></host>`, true},
		{"ping silent", "-sn", `<host><status state="down" reason="no-response"/><address addr="192.0.2.1" addrtype="ipv4"/></host>`, false},
		{"port", "-sS", scaninfo(1, 0) + `<host><status state="up" reason="user-set"/><address addr="192.0.2.1" addrtype="ipv4"/><ports>` +
			`<port protocol="tcp" portid="80"><state state="filtered" reason="host-unreach" reason_ttl="60" reason_ip="192.0.2.254"/></port></ports></host>`, true},
		{"port from the target", "-sS", scaninfo(1, 0) + `<host><status state="up" reason="user-set"/><address addr="192.0.2.1" addrtype="ipv4"/><ports>` +
			`<port protocol="tcp" portid="80"><state state="filtered" reason="host-unreach" reason_ttl="60" reason_ip="192.0.2.1"/></port></ports></host>`, false},
		{"collapsed", "-sS", scaninfo(30, 0) + `<host><status state="up" reason="user-set"/><address addr="192.0.2.1" addrtype="ipv4"/><ports>` +
			`<extraports state="filtered" count="30"><extrareasons reason="host-unreaches" count="30" proto="tcp"/></extraports></ports></host>`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			bin, _ := fake{xml: doc(c.body)}.install(t)
			res, err := NewRunner(bin).Run(context.Background(), Job{Args: []string{c.args}, Targets: []netip.Addr{a1}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.Unreachable[a1] != c.want || c.want && len(res.Evidence) != 0 {
				t.Errorf("unreachable %v, evidence %v", res.Unreachable, res.Evidence)
			}
		})
	}
}

// The large host groups asked for are not something to warn the operator about.
func TestHostgroupNoticeIsNotAWarning(t *testing.T) {
	bin, _ := fake{xml: doc(`<host><status state="down" reason="no-response"/><address addr="192.0.2.1" addrtype="ipv4"/></host>`),
		err: "Warning: You specified a highly aggressive --min-hostgroup.\n"}.install(t)
	res, err := NewRunner(bin).Run(context.Background(), Job{Args: []string{"-sn"}, Targets: []netip.Addr{a1}}, nil)
	if err != nil || len(res.Warnings) != 0 || !res.Proven[a1] {
		t.Errorf("warnings %v, proven %v, %v", res.Warnings, res.Proven, err)
	}
}

// The lines of --packet-trace report each packet sent and each target's first
// reply while nmap runs, and are no warnings. The formats are nmap's own.
func TestPacketTrace(t *testing.T) {
	a6 := netip.MustParseAddr("2001:db8::7")
	a3, a4 := netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.4")
	lines := []string{
		"SENT (0.0400s) TCP 10.0.0.9:40000 > 192.0.2.1:445 S ttl=43 id=1 iplen=44  seq=1 win=1024 <mss 1460>",
		"SENT (0.0400s) ARP who-has 192.0.2.2 tell 10.0.0.9",
		"SENT (0.0401s) ICMP [10.0.0.9 > 192.0.2.2 Echo request (type=8/code=0) id=2 seq=0] IP [ttl=50 id=3 iplen=28 ]",
		"RCVD (0.0500s) TCP 192.0.2.1:445 > 10.0.0.9:40000 SA ttl=63 id=0 iplen=44  seq=2 win=64240 <mss 1460>",
		"RCVD (0.0500s) TCP 192.0.2.1:80 > 10.0.0.9:40000 RA ttl=63 id=0 iplen=40  seq=0 win=0",
		"RCVD (0.0510s) ARP reply 192.0.2.2 is-at 00:00:5E:00:53:02",
		"RCVD (0.0520s) ICMP [192.0.2.3 > 10.0.0.9 Echo reply (type=0/code=0) id=2 seq=0] IP [ttl=63 id=4 iplen=28 ]",
		// A router that is not a target, and text that names a target later.
		"RCVD (0.0530s) ICMP [10.0.0.254 > 10.0.0.9 Destination network unreachable (type=3/code=0) ] IP [ttl=63 ]",
		"RCVD (0.0540s) UDP 2001:db8::7:53 > 2001:db8::9:40000 ttl=63 id=0 iplen=60",
		"RCVD (0.0550s) ARP who-has 192.0.2.4 tell 192.0.2.4",
		"CONN (0.0600s) TCP localhost > 192.0.2.4:80 => Operation now in progress",
		"CONN (0.0601s) TCP localhost > 192.0.2.4:80 => Connection refused",
		"NSOCK INFO [0.0700s] network is unreachable",
	}
	f := fake{xml: doc(""), out: strings.Join(lines, "\n") + "\n"}
	bin, dir := f.install(t)
	sent := 0
	var replied []netip.Addr
	res, err := NewRunner(bin).Run(context.Background(), Job{
		Args: []string{"-sn", "-n"}, Targets: []netip.Addr{a1, a2, a3, a4},
		OnSent: func() { sent++ }, OnReply: func(a netip.Addr) { replied = append(replied, a) },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sent != 4 {
		t.Errorf("sent %d, want 4", sent)
	}
	if !slices.Equal(replied, []netip.Addr{a1, a2, a3, a4}) {
		t.Errorf("replied %v", replied)
	}
	if res.Unsent || slices.ContainsFunc(res.Warnings, func(w string) bool { return !strings.Contains(w, "not in the XML") }) {
		t.Errorf("unsent %v, warnings %q", res.Unsent, res.Warnings)
	}
	args, err := os.ReadFile(filepath.Join(dir, "args"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(args), "--packet-trace") {
		t.Errorf("args %q", args)
	}
	for line, want := range map[string]string{lines[8]: a6.String(), lines[3]: a1.String(), "RCVD (1.0s) IGMP (2) 192.0.2.1 > 10.0.0.9: igmp": a1.String()} {
		if got := source(line); got != want {
			t.Errorf("source(%q) = %q", line, got)
		}
	}
}

// An open port that only the live output reports is kept, as provisional.
func TestOpenPortMissingFromTheResultIsProvisional(t *testing.T) {
	f := fake{xml: doc(portHost(a1.String(), port("tcp", 22, "open", "syn-ack", ""))),
		out: "Discovered open port 22/tcp on 192.0.2.1\nDiscovered open port 80/tcp on 192.0.2.1\n"}
	res, _, _ := run(t, f, []string{"-Pn", "-sS", "-p", "22,80"}, a1)
	if len(res.Ports) != 2 {
		t.Fatalf("ports %+v", res.Ports)
	}
	for _, p := range res.Ports {
		if p.Provisional != (p.Number == 80) {
			t.Errorf("port %d provisional %v", p.Number, p.Provisional)
		}
	}
}
