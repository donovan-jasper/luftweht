package discover

import (
	"context"
	"crypto/x509"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/nmapx"
	"github.com/donovan-jasper/luftweht/internal/passive"
	"github.com/donovan-jasper/luftweht/internal/store"
)

// runFor runs with a deadline, so that a run which pauses itself fails the test
// instead of hanging it.
func (f *fixture) runFor(c Config) error {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return f.engine(c).Run(ctx)
}

func TestResumeScansARecordedHostThatWakes(t *testing.T) {
	late := addr("10.0.0.5")
	f := newFixture(t, nil)
	if err := f.store.AddEvidence(false, core.Evidence{Addr: late, Source: "dns:ptr", Kind: core.KindRecorded, Name: "pc5"}); err != nil {
		t.Fatal(err)
	}
	f.w.hosts = map[netip.Addr]*machine{}
	emitter := make(chan func(core.Evidence), 1)
	f.sys.Listen = func(ctx context.Context, _ string, emit func(core.Evidence)) error {
		emitter <- emit
		<-ctx.Done()
		return nil
	}
	var once sync.Once
	f.w.during = func(_ context.Context, j nmapx.Job) error {
		if !has(j.Args, "-sn") {
			// It wakes after nmap has already found it silent.
			once.Do(func() {
				f.w.hosts[late] = &machine{tcp: []int{445}}
				(<-emitter)(core.Evidence{Addr: late, Source: "passive:arp", Kind: core.KindSeen, Time: time.Now()})
			})
		}
		return nil
	}
	c := base()
	c.NoPassive = false
	if err := f.runFor(c); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if got := f.detail("10.0.0.5").Host.OpenPorts; !slices.Contains(got, "445/tcp") {
		t.Errorf("woken host not scanned again: %v", got)
	}
}

func openPorts(f *fixture, a string) []string { return f.detail(a).Host.OpenPorts }

func TestPortsAllowedLaterAreScanned(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{80, 445}}})
	c := base()
	c.ExcludePorts = "445"
	f.run(c)
	c.ExcludePorts = ""
	f.run(c)
	if got := openPorts(f, "10.0.0.1"); !slices.Contains(got, "445/tcp") {
		t.Errorf("445 not probed after its exclusion was removed: %v", got)
	}
	// Taking ports away repeats nothing, and neither does putting them back.
	for _, ports := range []string{"23,445,U:161", ""} {
		c.ExcludePorts = ports
		if again := f.run(c); len(again) != 0 {
			t.Errorf("--exclude-ports %q started %d jobs: %v", ports, len(again), again[0])
		}
	}
}

func TestUnmarkedOTAddressesAreScanned(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{80, 445, 1500}}})
	c := base()
	c.OT, c.OTPorts = []string{"10.0.0.0/29"}, "80"
	f.run(c)
	c.OTPorts = "80,445"
	if jobs := f.run(c); len(jobs) == 0 || !slices.Contains(openPorts(f, "10.0.0.1"), "445/tcp") {
		t.Errorf("an added OT port was not probed: %d jobs, %v", len(jobs), openPorts(f, "10.0.0.1"))
	}
	c.OT, c.OTPorts = nil, ""
	jobs := f.run(c)
	if got := openPorts(f, "10.0.0.1"); !slices.Contains(got, "1500/tcp") {
		t.Errorf("unmarked address not port scanned: %v", got)
	}
	ping, _ := pingJobs(jobs)
	if len(ping) == 0 {
		t.Error("unmarked address not swept with the other probes")
	}
	if !f.done("ports:top1000", "10.0.0.2") {
		t.Error("top1000 not done")
	}
}

func TestOTAddressesAreListedAsNotFullyScanned(t *testing.T) {
	f := newFixture(t, nil)
	c := base()
	c.OT, c.OTPorts = []string{"10.0.0.0/29"}, "80"
	f.run(c)
	if s := f.step("ports:top1000"); !strings.Contains(s.Note, "8 addresses in OT ranges") {
		t.Errorf("note %q", s.Note)
	}
}

func TestMapDoesNotCountStaleProofs(t *testing.T) {
	f := newFixture(t, nil)
	c := base()
	c.OT, c.OTPorts = []string{"10.0.0.0/29"}, "80"
	f.run(c)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.w.during = func(ctx context.Context, _ nmapx.Job) error { cancel(); return ctx.Err() }
	c.OT, c.OTPorts = nil, ""
	if err := f.engine(c).Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if nets, err := f.store.Subnets(); err != nil || nets[0].Covered != 0 {
		t.Errorf("covered %+v, %v", nets, err)
	}
}

func TestMapAfterInterruptedStep(t *testing.T) {
	f := newFixture(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.w.during = func(ctx context.Context, j nmapx.Job) error {
		if tp, _ := jobPorts(j); !slices.Contains(tp, 1500) {
			return nil
		}
		cancel()
		return ctx.Err()
	}
	if err := f.engine(base()).Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	nets, err := f.store.Subnets()
	if err != nil || nets[0].Covered != 0 {
		t.Errorf("covered %+v, %v", nets, err)
	}
}

// A run killed between two steps must not look complete either, so every step
// is listed before the first one runs.
func TestStepsAreListedFromTheStart(t *testing.T) {
	f := newFixture(t, nil)
	f.w.during = func(context.Context, nmapx.Job) error {
		if s := f.step("ports:top1000"); s.Status != "pending" && s.Status != "running" {
			t.Errorf("top1000 = %+v", s)
		}
		return nil
	}
	f.run(base())
}

func TestResetHeardPassivelyIsStillResetOnly(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {resets: true}})
	heard := passive.ParseLine("12:00:00.000000 aa:bb:cc:dd:ee:01 > aa:bb:cc:dd:ee:02, ethertype IPv4 (0x0800), length 60: "+
		"10.0.0.1.80 > 10.0.0.100.40000: Flags [R.], seq 0, ack 1, win 0, length 0", time.Now())
	if len(heard) != 1 || heard[0].Source != "passive:ip" {
		t.Fatalf("parsed %+v", heard)
	}
	f.sys.Listen = func(ctx context.Context, _ string, emit func(core.Evidence)) error {
		emit(heard[0])
		<-ctx.Done()
		return nil
	}
	f.w.during = func(context.Context, nmapx.Job) error { time.Sleep(5 * time.Millisecond); return nil }
	c := base()
	c.NoPassive = false
	f.run(c)
	d := f.detail("10.0.0.1")
	if !d.Host.Seen {
		t.Fatal("passive evidence missing")
	}
	if !slices.Contains(d.Host.Flags, core.FlagResetOnlyAnswer) || d.Host.Label != core.LabelUnconfirmed {
		t.Errorf("host = %+v", d.Host)
	}
}

func TestPortScansOnALinkStartAtTheARPPace(t *testing.T) {
	hosts := map[netip.Addr]*machine{}
	for i := 1; i <= 16; i++ {
		hosts[netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})] = &machine{mac: "00:11:22:33:44:" + string("0123456789abcdef"[i%16]) + "0"}
	}
	f := newFixture(t, hosts)
	f.sys.Links = func() ([]Link, []netip.Addr, error) {
		return []Link{{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}}, nil, nil
	}
	f.sys.ARPEvery = 5 * time.Millisecond
	var mu sync.Mutex
	var starts []time.Time
	running, most := 0, 0
	f.w.during = func(_ context.Context, j nmapx.Job) error {
		if has(j.Args, "-sn") {
			return nil
		}
		if len(j.Targets) != 1 {
			t.Errorf("one nmap process sends ARP for %d targets at its own speed", len(j.Targets))
		}
		mu.Lock()
		starts = append(starts, time.Now())
		running++
		most = max(most, running)
		mu.Unlock()
		time.Sleep(30 * time.Millisecond)
		mu.Lock()
		running--
		mu.Unlock()
		return nil
	}
	f.run(Config{Targets: []string{"10.0.0.0/27"}, NoPassive: true, NoNXC: true, GroupSize: 64, Parallel: 4})
	if len(starts) != 32 {
		t.Fatalf("%d port jobs, want 16 hosts in 2 steps", len(starts))
	}
	slices.SortFunc(starts, time.Time.Compare)
	if got, want := starts[len(starts)-1].Sub(starts[0]), 31*f.sys.ARPEvery*9/10; got < want {
		t.Errorf("32 processes started within %v, want at least %v", got, want)
	}
	if most < 2 || most > 4 {
		t.Errorf("%d processes side by side, want several and no more than 4", most)
	}
}

func TestDeadCanaryIsReplaced(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{80}}, addr("10.0.0.2"): {tcp: []int{80}}})
	c := base()
	c.NoUDP = true
	f.run(c)

	delete(f.w.hosts, addr("10.0.0.1")) // switched off before the resume
	f.sys.Probe = func(_ context.Context, target netip.AddrPort) error {
		if target.Addr() == addr("10.0.0.1") {
			return errors.New("timeout")
		}
		return nil
	}
	f.sys.CanaryEvery = 2 * time.Millisecond
	f.w.during = func(context.Context, nmapx.Job) error { time.Sleep(20 * time.Millisecond); return nil }
	c.NoUDP = false
	if err := f.runFor(c); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if paused, _ := f.store.Paused(); paused || !f.done("sweep", "10.0.0.3") || !f.done("ports:top1000", "10.0.0.3") {
		t.Errorf("paused=%v; silence of live subnet discarded\n%s", paused, f.out)
	}
}

func TestHostFoundAsListeningStopsIsScanned(t *testing.T) {
	late := addr("10.0.0.5")
	f := newFixture(t, map[netip.Addr]*machine{})
	reads := 0
	f.sys.Neighbors = func(context.Context) ([]core.Evidence, error) {
		if reads++; reads == 1 {
			return nil, nil
		}
		f.w.mu.Lock()
		f.w.hosts[late] = &machine{tcp: []int{445}}
		f.w.mu.Unlock()
		return []core.Evidence{{Addr: late, Source: "neighbor", Kind: core.KindSeen, MAC: "00:11:22:33:44:55", Time: time.Now()}}, nil
	}
	c := base()
	c.NoPassive = false
	if err := f.runFor(c); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if !slices.Contains(openPorts(f, "10.0.0.5"), "445/tcp") || !f.done("ports:top100", "10.0.0.5") || !f.done("ports:top1000", "10.0.0.5") {
		t.Errorf("never port scanned: %v\n%s", openPorts(f, "10.0.0.5"), f.out)
	}
}

// script writes a stand-in program.
func script(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nxc")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFailedStepsMakeTheRunIncomplete(t *testing.T) {
	for _, c := range []struct {
		name, step string
		break_     func(f *fixture, c *Config)
	}{
		{"listen", "listen", func(f *fixture, c *Config) {
			c.NoPassive = false
			f.sys.Listen = func(context.Context, string, func(core.Evidence)) error { return errors.New("tcpdump: no permission") }
		}},
		{"smb", "smb", func(f *fixture, c *Config) {
			c.NoNXC = false
			bin := script(t, "exit 3")
			f.sys.NXC = func() (string, bool) { return bin, true }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{445}}})
			cfg := base()
			c.break_(f, &cfg)
			err := f.runFor(cfg)
			if !errors.Is(err, ErrIncomplete) || !strings.Contains(err.Error(), f.step(c.step).Title) {
				t.Errorf("err = %v", err)
			}
			if s := f.step(c.step); s.Status != "failed" {
				t.Errorf("step %+v", s)
			}
			if strings.Contains(f.out.String(), "discovery finished") {
				t.Errorf("claims to be finished:\n%s", f.out)
			}
		})
	}
}

func TestSubnetThatEchoesForEveryAddress(t *testing.T) {
	hosts := map[netip.Addr]*machine{}
	for i := range 64 {
		hosts[netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})] = &machine{quiet: true}
	}
	hosts[addr("10.0.0.7")] = &machine{tcp: []int{80}}
	f := newFixture(t, hosts)
	f.run(Config{Targets: []string{"10.0.0.0/26"}, NoPassive: true, NoNXC: true})
	sum, err := f.store.Summary()
	if err != nil {
		t.Fatal(err)
	}
	if sum.Labels[core.LabelUnconfirmed] != 63 || sum.Labels[core.LabelConfirmed] != 1 {
		t.Errorf("labels %v", sum.Labels)
	}
	if got := f.detail("10.0.0.9").Host.Flags; !slices.Contains(got, store.FlagBlanketReply) {
		t.Errorf("flags %v", got)
	}
}

func TestFewPingOnlyHostsAreConfirmed(t *testing.T) {
	hosts := map[netip.Addr]*machine{addr("10.0.0.1"): {quiet: true}}
	f := newFixture(t, hosts)
	f.run(base())
	if d := f.detail("10.0.0.1").Host; d.Label != core.LabelConfirmed || len(d.Flags) != 0 {
		t.Errorf("host = %+v", d)
	}
}

func TestTTLMismatch(t *testing.T) {
	// Pings arrive with TTL 63: one hop from a start of 64.
	f := newFixture(t, map[netip.Addr]*machine{
		addr("10.0.0.1"): {tcp: []int{80}, portTTL: 61},  // three hops: another machine
		addr("10.0.0.2"): {tcp: []int{80}, portTTL: 254}, // one hop from 255
	})
	f.run(base())
	if d := f.detail("10.0.0.1").Host; !slices.Contains(d.Flags, core.FlagTTLMismatch) || d.Label != core.LabelUnconfirmed {
		t.Errorf("host = %+v", d)
	}
	if d := f.detail("10.0.0.2").Host; len(d.Flags) != 0 || d.Label != core.LabelConfirmed {
		t.Errorf("host = %+v", d)
	}
}

func TestNetExecLeavesOTAlone(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{445}}, addr("10.0.0.9"): {tcp: []int{445}}})
	asked := filepath.Join(t.TempDir(), "asked")
	bin := script(t, `cat "$4" >> `+asked)
	f.sys.NXC = func() (string, bool) { return bin, true }
	f.run(Config{Targets: []string{"10.0.0.0/28"}, OT: []string{"10.0.0.0/29"}, OTPorts: "445", NoPassive: true})
	got, err := os.ReadFile(asked)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Fields(string(got))[0] != "10.0.0.9" || len(strings.Fields(string(got))) != 1 {
		t.Errorf("NetExec was asked about %q", got)
	}
	if s := f.step("smb"); !strings.Contains(s.Note, "OT") {
		t.Errorf("note %q", s.Note)
	}
}

func TestOutOfScopeServers(t *testing.T) {
	f := newFixture(t, nil)
	for name, edit := range map[string]func(*Config){
		"outside the targets": func(c *Config) { c.DC = "192.0.2.10" },
		"with a port":         func(c *Config) { c.DC = "192.0.2.10:3389" },
		"excluded":            func(c *Config) { c.DC = "10.0.0.2"; c.Exclude = []string{"10.0.0.2"} },
	} {
		c := base()
		c.ServicesFile = f.file
		edit(&c)
		if _, err := New(f.store, c, f.sys, f.out); err == nil || !strings.Contains(err.Error(), "--dc") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A DNS server named with --dns may be outside the targets, and that is said.
	c := base()
	c.DNS = "127.0.0.1:1"
	f.runFor(c)
	if !strings.Contains(f.out.String(), "DNS server 127.0.0.1:1 is outside the targets") {
		t.Errorf("not said:\n%s", f.out)
	}
}

func TestUnverifiedSignInIsOptIn(t *testing.T) {
	f := newFixture(t, nil)
	c := base()
	c.ServicesFile = f.file
	c.ADUser, c.ADPassword = "reader", "pw"
	if _, err := New(f.store, c, f.sys, f.out); err == nil || !strings.Contains(err.Error(), "--ad-insecure") {
		t.Errorf("err = %v", err)
	}
}

// IPv6 addresses in scope are found by neighbor discovery. There is no multicast
// ping: every neighbor on a link would hear it, in scope or not.
func TestIPv6OnALinkUsesNeighborDiscovery(t *testing.T) {
	target := addr("2001:db8::10")
	f := newFixture(t, nil)
	f.sys.Links = func() ([]Link, []netip.Addr, error) {
		return []Link{{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")}}}, nil, nil
	}
	if _, ok := reflect.TypeOf(f.sys).FieldByName("PingAll"); ok {
		t.Error("the system can still send a multicast ping")
	}
	jobs := f.run(Config{Targets: []string{target.String()}, NoPassive: true, NoNXC: true})
	if len(jobs) == 0 || !has(jobs[0].Args, "-PR") {
		t.Fatalf("jobs %v", jobs)
	}
	for _, j := range jobs {
		if !slices.Equal(j.Targets, []netip.Addr{target}) {
			t.Errorf("targets %v", j.Targets)
		}
	}
}

// Anyone who controls DNS and holds another certificate from the same authority
// could name themselves, so a name from DNS is never the one checked.
func TestSignInDoesNotTrustANameFromDNS(t *testing.T) {
	f := newFixture(t, nil)
	c := base()
	c.ADUser, c.ADPassword = "reader@corp.test", "not-a-real-password"
	c.ADRoots = x509.NewCertPool()
	c.ServicesFile = f.file
	if _, err := New(f.store, c, f.sys, f.out); err == nil || !strings.Contains(err.Error(), "--dc-name") {
		t.Fatalf("a sign-in with neither --dc-name nor --dc: %v", err)
	}
	c.DCName = "dc1.corp.test"
	if _, err := New(f.store, c, f.sys, f.out); err != nil {
		t.Fatalf("with --dc-name: %v", err)
	}
}
