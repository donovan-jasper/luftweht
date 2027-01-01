package discover

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/nmapx"
	"github.com/donovan-jasper/luftweht/internal/store"
)

// world is a pretend network behind a fake nmap.
type world struct {
	mu    sync.Mutex
	jobs  []nmapx.Job
	hosts map[netip.Addr]*machine
	// unproven, if set, decides which addresses a job cannot prove.
	unproven func(job nmapx.Job, a netip.Addr) bool
	// during runs inside every job, before it returns.
	during func(ctx context.Context, job nmapx.Job) error
}

type machine struct {
	tcp, udp []int
	mac      string
	allOpen  bool
	resets   bool // answers nothing but resets
	quiet    bool // answers ping and nothing else
	gone     bool // the last router says it cannot reach it
	portTTL  int  // TTL of its port replies; 0 for none
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func has(args []string, a string) bool { return slices.Contains(args, a) }

// value returns the argument after name.
func value(args []string, name string) string {
	if i := slices.Index(args, name); i >= 0 && i+1 < len(args) {
		return args[i+1]
	}
	return ""
}

func prefixed(args []string, prefix string) string {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return a
		}
	}
	return ""
}

// jobPorts reads the -p argument of a port job.
func jobPorts(job nmapx.Job) (tcpPorts, udpPorts []int) {
	spec := value(job.Args, "-p")
	both := has(job.Args, "-sS") && has(job.Args, "-sU")
	set, err := parsePorts(spec, tcp)
	if !both && has(job.Args, "-sU") {
		set, err = parsePorts(spec, udp)
	}
	if err != nil {
		panic(err)
	}
	if both {
		// nmap's prefixes stick to the items that follow.
		set = portSet{}
		proto := tcp
		for _, item := range strings.Split(spec, ",") {
			if rest, ok := strings.CutPrefix(item, "T:"); ok {
				item, proto = rest, tcp
			}
			if rest, ok := strings.CutPrefix(item, "U:"); ok {
				item, proto = rest, udp
			}
			one, err := parsePorts(item, proto)
			if err != nil {
				panic(err)
			}
			for p := range one[proto] {
				set.add(proto, p)
			}
		}
	}
	return sorted(set[tcp]), sorted(set[udp])
}

func (w *world) Run(ctx context.Context, job nmapx.Job, onOpen func(core.Port)) (nmapx.Result, error) {
	w.mu.Lock()
	w.jobs = append(w.jobs, nmapx.Job{Args: slices.Clone(job.Args), Targets: slices.Clone(job.Targets)})
	w.mu.Unlock()
	res := nmapx.Result{Proven: map[netip.Addr]bool{}}
	now := time.Now()
	for _, a := range job.Targets {
		m := w.hosts[a]
		switch {
		case m == nil:
		case m.gone:
			if res.Unreachable == nil {
				res.Unreachable = map[netip.Addr]bool{}
			}
			res.Unreachable[a] = true
		case has(job.Args, "-sn"):
			reason := "echo-reply"
			if has(job.Args, "-PR") {
				reason = "arp-response"
			}
			if m.resets {
				reason = "reset"
			}
			res.Evidence = append(res.Evidence, core.Evidence{Addr: a, Source: "nmap:ping", Kind: core.KindAnswered,
				Detail: reason + " ttl=63", MAC: m.mac, TTL: 63, Time: now})
		case m.quiet:
		default:
			tp, up := jobPorts(job)
			for _, set := range []struct {
				proto        string
				wanted, open []int
			}{{tcp, tp, m.tcp}, {udp, up, m.udp}} {
				for _, n := range set.wanted {
					p := core.Port{Addr: a, Proto: set.proto, Number: n, State: core.StateClosed, Reason: "reset", Time: now}
					if m.allOpen && set.proto == tcp || slices.Contains(set.open, n) {
						p.State, p.Reason = core.StateOpen, "syn-ack"
						if onOpen != nil {
							onOpen(core.Port{Addr: a, Proto: set.proto, Number: n, State: core.StateOpen, Time: now})
						}
					} else if m.allOpen {
						p.State, p.Reason = core.StateFiltered, "no-response"
					}
					res.Ports = append(res.Ports, p)
					if p.State != core.StateFiltered {
						res.Evidence = append(res.Evidence, core.Evidence{Addr: a, Source: "nmap:port", Kind: core.KindAnswered,
							Detail: p.Reason + " " + strconv.Itoa(n), MAC: m.mac, TTL: m.portTTL, Time: now})
					}
				}
			}
		}
	}
	var err error
	if w.during != nil {
		err = w.during(ctx, job)
	}
	if err == nil {
		for _, a := range job.Targets {
			if w.unproven == nil || !w.unproven(job, a) {
				res.Proven[a] = true
			}
		}
	}
	return res, err
}

// take returns the jobs run so far and forgets them.
func (w *world) take() []nmapx.Job {
	w.mu.Lock()
	defer w.mu.Unlock()
	jobs := w.jobs
	w.jobs = nil
	return jobs
}

// servicesFile writes an nmap-services file with enough ports.
func servicesFile(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	common := []int{80, 23, 443, 21, 22, 25, 3389, 110, 445, 139}
	n := 0
	line := func(port int, proto string) {
		n++
		b.WriteString("s " + strconv.Itoa(port) + "/" + proto + " " + strconv.FormatFloat(1/float64(n+1), 'f', 8, 64) + "\n")
	}
	for _, p := range common {
		line(p, tcp)
	}
	for p := 1000; p < 2100; p++ {
		line(p, tcp)
	}
	for p := 7000; p < 7200; p++ {
		line(p, udp)
	}
	path := filepath.Join(t.TempDir(), "nmap-services")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type fixture struct {
	t     *testing.T
	w     *world
	store *store.Store
	sys   System
	out   *safeBuffer
	file  string
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newFixture(t *testing.T, hosts map[netip.Addr]*machine) *fixture {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	w := &world{hosts: hosts}
	return &fixture{t: t, w: w, store: db, out: &safeBuffer{}, file: servicesFile(t), sys: System{
		Runner:    w,
		Probe:     func(context.Context, netip.AddrPort) error { return nil },
		Links:     func() ([]Link, []netip.Addr, error) { return nil, nil, nil },
		Neighbors: func(context.Context) ([]core.Evidence, error) { return nil, nil },
		Listen: func(ctx context.Context, _ string, _ func(core.Evidence)) error {
			<-ctx.Done()
			return nil
		},
		Resolver:    func() (netip.Addr, string, error) { return netip.Addr{}, "", errors.New("no resolver") },
		NXC:         func() (string, bool) { return "", false },
		CanaryEvery: time.Hour,
		PausePoll:   time.Millisecond,
	}}
}

func (f *fixture) engine(c Config) *Engine {
	f.t.Helper()
	c.ServicesFile = f.file
	e, err := New(f.store, c, f.sys, f.out)
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}

func (f *fixture) run(c Config) []nmapx.Job {
	f.t.Helper()
	if err := f.engine(c).Run(context.Background()); err != nil {
		f.t.Fatalf("Run: %v\n%s", err, f.out)
	}
	return f.w.take()
}

func (f *fixture) detail(a string) core.HostDetail {
	f.t.Helper()
	d, err := f.store.HostDetail(addr(a))
	if err != nil {
		f.t.Fatalf("HostDetail(%s): %v", a, err)
	}
	return d
}

func (f *fixture) done(step string, a ...string) bool {
	f.t.Helper()
	var list []netip.Addr
	for _, s := range a {
		list = append(list, addr(s))
	}
	pending, err := f.store.Pending(step, list)
	if err != nil {
		f.t.Fatal(err)
	}
	return len(pending) == 0
}

func (f *fixture) step(id string) core.StepProgress {
	f.t.Helper()
	sum, err := f.store.Summary()
	if err != nil {
		f.t.Fatal(err)
	}
	for _, s := range sum.Steps {
		if s.ID == id {
			return s
		}
	}
	f.t.Fatalf("no step %q", id)
	return core.StepProgress{}
}

func base() Config { return Config{Targets: []string{"10.0.0.0/29"}, NoPassive: true, NoNXC: true} }

func pingJobs(jobs []nmapx.Job) (ping, port []nmapx.Job) {
	for _, j := range jobs {
		if has(j.Args, "-sn") {
			ping = append(ping, j)
		} else {
			port = append(port, j)
		}
	}
	return ping, port
}

func targets(jobs []nmapx.Job) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for _, j := range jobs {
		for _, a := range j.Targets {
			out[a] = true
		}
	}
	return out
}

func TestScanCoversEveryAddressOnce(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{445, 80}, udp: []int{161}}})
	c := base()
	c.Exclude = []string{"10.0.0.6"}
	c.ExcludePorts = "23,U:137,8000-8100"
	jobs := f.run(c)
	ping, port := pingJobs(jobs)
	if len(ping) == 0 || len(port) == 0 {
		t.Fatalf("jobs: %d ping, %d port", len(ping), len(port))
	}
	all := targets(jobs)
	if all[addr("10.0.0.6")] || len(all) != 7 {
		t.Errorf("targets %v", all)
	}
	sweep := ping[0].Args
	for _, want := range []string{"-sn", "-n", "-v", "-PE", "-PP", "-PM", "-PY", "-PO", "-T3"} {
		if !has(sweep, want) {
			t.Errorf("sweep lacks %s: %v", want, sweep)
		}
	}
	for _, p := range []string{"-PS", "-PA"} {
		got := prefixed(sweep, p)
		if !strings.Contains(got, "445") || strings.Contains(got, "23,") || strings.Contains(got, ",23") {
			t.Errorf("%s = %q", p, got)
		}
	}
	if got := prefixed(sweep, "-PU"); !strings.Contains(got, "161") && !strings.Contains(got, "123") || strings.Contains(got, "137") {
		t.Errorf("-PU = %q", got)
	}
	for _, j := range port {
		if !has(j.Args, "-Pn") || !has(j.Args, "-sS") || !has(j.Args, "-sU") || value(j.Args, "--max-retries") != "2" {
			t.Errorf("port job args %v", j.Args)
		}
		tp, up := jobPorts(j)
		for _, p := range []int{23, 8000, 8050} {
			if slices.Contains(tp, p) {
				t.Errorf("excluded TCP port %d probed", p)
			}
		}
		if slices.Contains(up, 137) {
			t.Error("excluded UDP port probed")
		}
	}
	every := []string{"10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.7"}
	for _, step := range []string{"sweep", "ports:top100", "ports:top1000"} {
		if !f.done(step, every...) {
			t.Errorf("%s not done", step)
		}
		if s := f.step(step); s.Status != "done" || s.Done != 7 || s.Total != 7 {
			t.Errorf("%s = %+v", step, s)
		}
	}
	d := f.detail("10.0.0.1")
	if d.Host.Label != core.LabelConfirmed || !slices.Contains(d.Host.OpenPorts, "445/tcp") || !slices.Contains(d.Host.OpenPorts, "161/udp") {
		t.Errorf("host = %+v", d.Host)
	}
	for _, p := range d.Ports {
		if p.Proto == tcp && p.Number >= 30000 && !slices.Contains(servicePorts, p.Number) {
			t.Errorf("control port %d was stored", p.Number)
		}
	}
	nets, err := f.store.Subnets()
	if err != nil || len(nets) != 1 || nets[0].Total != 7 || nets[0].Covered != 7 {
		t.Errorf("subnets %+v, %v", nets, err)
	}

	if again := f.run(c); len(again) != 0 {
		t.Errorf("second run started %d nmap jobs: %v", len(again), again[0])
	}
}

func TestNoUDPThenUDP(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{445}, udp: []int{161}}})
	c := base()
	c.NoUDP = true
	jobs := f.run(c)
	for _, j := range jobs {
		if has(j.Args, "-sU") || prefixed(j.Args, "-PU") != "" {
			t.Fatalf("UDP probed with --no-udp: %v", j.Args)
		}
	}
	for _, step := range []string{"sweep", "ports:top100", "ports:top1000"} {
		if !f.done(step+":noudp", "10.0.0.1", "10.0.0.2") {
			t.Errorf("%s:noudp not done", step)
		}
		if f.done(step, "10.0.0.1") || f.done(step, "10.0.0.2") {
			t.Errorf("%s marked done without UDP", step)
		}
		if s := f.step(step + ":noudp"); !strings.Contains(s.Note, "UDP skipped") {
			t.Errorf("note %q", s.Note)
		}
	}
	if nets, _ := f.store.Subnets(); nets[0].Covered != 8 {
		t.Errorf("covered %d", nets[0].Covered)
	}
	if again := f.run(c); len(again) != 0 {
		t.Errorf("second --no-udp run started %d jobs", len(again))
	}

	c.NoUDP = false
	jobs = f.run(c)
	udpSeen := false
	for _, j := range jobs {
		if has(j.Args, "-sS") || prefixed(j.Args, "-PS") != "" {
			t.Errorf("TCP work repeated: %v", j.Args)
		}
		udpSeen = udpSeen || has(j.Args, "-sU")
	}
	if !udpSeen || !f.done("ports:top100", "10.0.0.2") || !f.done("sweep", "10.0.0.2") {
		t.Errorf("UDP work not done: udp=%v", udpSeen)
	}
	if !slices.Contains(f.detail("10.0.0.1").Host.OpenPorts, "161/udp") {
		t.Error("UDP port not found")
	}
	if nets, _ := f.store.Subnets(); nets[0].Covered != 8 {
		t.Errorf("covered %d", nets[0].Covered)
	}
}

func TestUnprovenIsRetriedOnceAndStaysPending(t *testing.T) {
	f := newFixture(t, nil)
	bad := addr("10.0.0.2")
	f.w.unproven = func(_ nmapx.Job, a netip.Addr) bool { return a == bad }
	c := base()
	c.Known = []string{"10.0.0.1:80"} // a canary, so that silence can be proven
	err := f.engine(c).Run(context.Background())
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("err = %v", err)
	}
	count := 0
	for _, j := range f.w.take() {
		if has(j.Args, "-sn") && slices.Contains(j.Targets, bad) {
			count++
		}
	}
	if count != 2 {
		t.Errorf("swept %d times, want 2", count)
	}
	if f.done("sweep", "10.0.0.2") || !f.done("sweep", "10.0.0.3") {
		t.Error("wrong coverage")
	}
	if s := f.step("sweep"); s.Status != "failed" || s.Done != 7 || !strings.Contains(s.Note, "unproven") {
		t.Errorf("step %+v", s)
	}
}

func TestNmapFailureProvesNothing(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{445}}})
	f.w.during = func(context.Context, nmapx.Job) error { return errors.New("nmap failed: requires root") }
	if err := f.engine(base()).Run(context.Background()); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("err = %v", err)
	}
	if f.done("sweep", "10.0.0.2") || f.done("ports:top100", "10.0.0.2") {
		t.Error("failed runs marked done")
	}
	if !slices.Contains(f.detail("10.0.0.1").Host.OpenPorts, "445/tcp") {
		t.Error("positive finding lost")
	}
	if !strings.Contains(f.out.String(), "requires root") {
		t.Errorf("error not reported:\n%s", f.out)
	}
}

func TestCarefulAndOT(t *testing.T) {
	f := newFixture(t, nil)
	c := Config{Targets: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, Careful: []string{"10.0.0.2"},
		OT: []string{"10.0.0.3"}, OTPorts: "502,80", NoPassive: true, NoNXC: true}
	approved := map[int]bool{}
	defer func() {
		// 502 is in neither top list, and was approved.
		if !approved[80] || !approved[502] || !f.done("ports:top1000", "10.0.0.3") {
			t.Errorf("approved OT ports probed: %v", approved)
		}
	}()
	for _, j := range f.run(c) {
		isOT, isCareful := slices.Contains(j.Targets, addr("10.0.0.3")), slices.Contains(j.Targets, addr("10.0.0.2"))
		if (isOT || isCareful) && len(j.Targets) != 1 {
			t.Fatalf("slow targets share a job: %v", j.Targets)
		}
		if (value(j.Args, "--scan-delay") == "400ms") != (isOT || isCareful) {
			t.Errorf("scan delay wrong for %v: %v", j.Targets, j.Args)
		}
		if !isOT {
			continue
		}
		if has(j.Args, "-sn") {
			for _, a := range j.Args {
				if strings.HasPrefix(a, "-P") && a != "-PE" && a != "-PS80,502" {
					t.Errorf("OT sweep probe %s", a)
				}
			}
			continue
		}
		tp, up := jobPorts(j)
		if len(up) != 0 || has(j.Args, "-sU") {
			t.Errorf("OT UDP probed: %v", j.Args)
		}
		for _, p := range tp {
			approved[p] = true
			if p != 80 && p != 502 {
				t.Errorf("unapproved OT port %d", p)
			}
		}
	}
}

func TestOTWithoutApprovedPortsIsOnlyPinged(t *testing.T) {
	f := newFixture(t, nil)
	c := Config{Targets: []string{"10.0.0.3"}, OT: []string{"10.0.0.3"}, NoPassive: true, NoNXC: true}
	jobs := f.run(c)
	if len(jobs) != 1 || !has(jobs[0].Args, "-PE") || prefixed(jobs[0].Args, "-PS") != "" || prefixed(jobs[0].Args, "-PO") != "" {
		t.Fatalf("jobs %v", jobs)
	}
	if f.done("ports:top100", "10.0.0.3") {
		t.Error("unscanned OT address marked done")
	}
	if s := f.step("ports:top100"); !strings.Contains(s.Note, "OT") {
		t.Errorf("note %q", s.Note)
	}
}

func TestRateCeiling(t *testing.T) {
	for _, c := range []struct {
		name          string
		vpn           bool
		ceiling, want int
	}{{"default", false, 0, 1000}, {"vpn", true, 0, 200}, {"given", true, 50, 50}, {"tiny", false, 3, 3}} {
		f := newFixture(t, nil)
		cfg := Config{Targets: []string{"10.0.0.0/24"}, NoPassive: true, NoNXC: true, VPN: c.vpn, Ceiling: c.ceiling,
			Parallel: 8, GroupSize: 16}
		// A low ceiling makes short slices: a smaller scope keeps them few.
		switch c.ceiling {
		case 50:
			cfg.Targets = []string{"10.0.0.0/26"}
		case 3:
			cfg.Targets = []string{"10.0.0.0/28"}
		}
		var mu sync.Mutex
		running, highest := 0, 0
		f.w.during = func(_ context.Context, j nmapx.Job) error {
			rate, err := strconv.Atoi(value(j.Args, "--max-rate"))
			if err != nil || rate < 1 {
				return errors.New("no rate: " + strings.Join(j.Args, " "))
			}
			mu.Lock()
			running += rate
			highest = max(highest, running)
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
			running -= rate
			mu.Unlock()
			return nil
		}
		f.run(cfg)
		if highest > c.want || highest < c.want/2 {
			t.Errorf("%s: highest combined rate %d, ceiling %d", c.name, highest, c.want)
		}
	}
}

func TestAllPortsOpenIsLabelledLikelyFalse(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {allOpen: true}, addr("10.0.0.2"): {tcp: []int{80}}})
	f.run(base())
	d := f.detail("10.0.0.1")
	if d.Host.Label != core.LabelLikelyFalse || !slices.Contains(d.Host.Flags, core.FlagAllPortsOpen) {
		t.Errorf("host = %+v", d.Host)
	}
	if got := f.detail("10.0.0.2").Host; got.Label != core.LabelConfirmed || len(got.Flags) != 0 {
		t.Errorf("host = %+v", got)
	}
}

func TestDoubtFlags(t *testing.T) {
	hosts := map[netip.Addr]*machine{}
	for i := 1; i <= 16; i++ {
		hosts[netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})] = &machine{tcp: []int{80}}
	}
	for i := 40; i <= 48; i++ {
		hosts[netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})] = &machine{mac: "00:11:22:33:44:55"}
	}
	f := newFixture(t, hosts)
	f.run(Config{Targets: []string{"10.0.0.0/26"}, NoPassive: true, NoNXC: true})
	if got := f.detail("10.0.0.5").Host.Flags; !slices.Contains(got, core.FlagIdenticalPorts) {
		t.Errorf("identical: %v", got)
	}
	if got := f.detail("10.0.0.44").Host.Flags; !slices.Contains(got, core.FlagSharedMAC) {
		t.Errorf("shared MAC: %v", got)
	}
}

func TestResetOnly(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {resets: true}})
	f.run(base())
	d := f.detail("10.0.0.1")
	if !slices.Contains(d.Host.Flags, core.FlagResetOnlyAnswer) || d.Host.Label != core.LabelUnconfirmed {
		t.Errorf("host = %+v", d.Host)
	}
}

func TestCanaryFailureDiscardsNegativesAndPauses(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{80}}})
	var mu sync.Mutex
	probes := 0
	f.sys.Probe = func(_ context.Context, target netip.AddrPort) error {
		mu.Lock()
		defer mu.Unlock()
		if target != netip.MustParseAddrPort("10.0.0.1:80") {
			t.Errorf("canary %v", target)
		}
		probes++
		return errors.New("timeout")
	}
	f.sys.CanaryEvery = 2 * time.Millisecond
	f.w.during = func(context.Context, nmapx.Job) error {
		time.Sleep(20 * time.Millisecond)
		return nil
	}
	c := base()
	c.Known = []string{"10.0.0.1:80"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- f.engine(c).Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if paused, _ := f.store.Paused(); paused {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not paused\n%s", f.out)
		}
		time.Sleep(time.Millisecond)
	}
	sum, _ := f.store.Summary()
	if !strings.Contains(sum.PauseNote, "canary") {
		t.Errorf("note %q", sum.PauseNote)
	}
	if f.done("sweep", "10.0.0.2") {
		t.Error("silence trusted while the canary was failing")
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if probes < 3 {
		t.Errorf("%d probes", probes)
	}
}

func TestCanaryIsTakenFromTheFirstOpenPort(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{80}}})
	var mu sync.Mutex
	var seen []netip.AddrPort
	f.sys.Probe = func(_ context.Context, target netip.AddrPort) error {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, target)
		return nil
	}
	f.run(base())
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 || seen[0] != netip.MustParseAddrPort("10.0.0.1:80") {
		t.Errorf("canaries %v", seen)
	}
}

func TestPauseIsHonoured(t *testing.T) {
	f := newFixture(t, nil)
	if err := f.store.SetPaused(true, "lunch"); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- f.engine(base()).Run(context.Background()) }()
	time.Sleep(30 * time.Millisecond)
	if jobs := f.w.take(); len(jobs) != 0 {
		t.Fatalf("%d jobs while paused", len(jobs))
	}
	if err := f.store.SetPaused(false, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not resume")
	}
}

func TestInterruptKeepsProvenWorkAndOpenPorts(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{445}}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.w.during = func(ctx context.Context, j nmapx.Job) error {
		if has(j.Args, "-sn") {
			return nil
		}
		cancel()
		return ctx.Err()
	}
	c := base()
	c.Known = []string{"10.0.0.1:445"} // a canary, so that the sweep's silence is proven
	if err := f.engine(c).Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if !f.done("sweep", "10.0.0.2") || f.done("ports:top100", "10.0.0.2") {
		t.Error("wrong coverage after interrupt")
	}
	if !slices.Contains(f.detail("10.0.0.1").Host.OpenPorts, "445/tcp") {
		t.Error("open port lost")
	}
	if s := f.step("ports:top100"); s.Status != "pending" || !strings.Contains(s.Note, "interrupted") {
		t.Errorf("step %+v", s)
	}
	f.w.take()
	f.w.during = nil
	for _, j := range f.run(c) {
		if has(j.Args, "-sn") {
			t.Errorf("sweep repeated: %v", j)
		}
	}
}

func TestAttachedSegment(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{80}, mac: "00:11:22:33:44:01"}})
	f.sys.Links = func() ([]Link, []netip.Addr, error) {
		return []Link{{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/29")}}},
			[]netip.Addr{addr("10.0.0.6")}, nil
	}
	jobs := f.run(base())
	arp := 0
	for _, j := range jobs {
		if slices.Contains(j.Targets, addr("10.0.0.6")) {
			t.Error("the scanner probed itself")
		}
		if has(j.Args, "-PR") {
			arp++
			if value(j.Args, "--max-rate") != "10" {
				t.Errorf("ARP rate: %v", j.Args)
			}
			continue
		}
		if has(j.Args, "-sn") {
			t.Errorf("IP sweep of an attached segment: %v", j.Args)
		}
		if value(j.Args, "--max-rate") != "" {
			t.Errorf("ceiling on an attached segment: %v", j.Args)
		}
		if !slices.Equal(j.Targets, []netip.Addr{addr("10.0.0.1")}) {
			t.Errorf("port job for addresses without ARP: %v", j.Targets)
		}
	}
	if arp != 2 {
		t.Errorf("%d ARP jobs, want the first pass and one repeat", arp)
	}
	if !f.done("local", "10.0.0.2") || !f.done("sweep", "10.0.0.2") || f.done("ports:top100", "10.0.0.2") {
		t.Error("wrong coverage")
	}
	if s := f.step("ports:top100"); !strings.Contains(s.Note, "no ARP reply") {
		t.Errorf("note %q", s.Note)
	}
}

func TestPassiveAndImports(t *testing.T) {
	f := newFixture(t, nil)
	heard := make(chan struct{})
	f.sys.Listen = func(ctx context.Context, _ string, emit func(core.Evidence)) error {
		emit(core.Evidence{Addr: addr("10.0.0.3"), Source: "passive:arp", Kind: core.KindSeen, Time: time.Now()})
		emit(core.Evidence{Addr: addr("172.16.0.1"), Source: "passive:ip", Kind: core.KindSeen, Time: time.Now()})
		close(heard)
		<-ctx.Done()
		return nil
	}
	f.w.during = func(context.Context, nmapx.Job) error { <-heard; return nil }
	file := filepath.Join(t.TempDir(), "hosts.csv")
	if err := os.WriteFile(file, []byte("ip,name\n10.0.0.4,printer\n192.0.2.9,elsewhere\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := base()
	c.NoPassive = false
	c.Imports = []string{file + ":csv:2026-01-02"}
	jobs := f.run(c)
	for a := range targets(jobs) {
		if !netip.MustParsePrefix("10.0.0.0/29").Contains(a) {
			t.Errorf("out of scope address probed: %v", a)
		}
	}
	if !f.detail("172.16.0.1").Host.OutOfScope || !f.detail("192.0.2.9").Host.OutOfScope {
		t.Error("out of scope not marked")
	}
	d := f.detail("10.0.0.4")
	if !d.Host.Recorded || d.Host.Label != core.LabelRecordedSilent || d.Evidence[0].Time.Format("2006-01-02") != "2026-01-02" {
		t.Errorf("import = %+v", d)
	}
	if !f.detail("10.0.0.3").Host.Seen {
		t.Error("passive lost")
	}
}

func TestRepeatResweepsSilentAddresses(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{80}}})
	late := addr("10.0.0.5")
	portJobs := 0
	f.w.during = func(_ context.Context, j nmapx.Job) error {
		if !has(j.Args, "-sn") {
			// The machine with a sign of life is scanned, then the silent ones,
			// two slices each.
			if portJobs++; portJobs == 4 {
				// It wakes after the whole first pass.
				f.w.hosts[late] = &machine{tcp: []int{445}}
			}
		}
		return nil
	}
	c := base()
	c.Repeat, c.Every = 1, time.Millisecond
	c.Known = []string{"10.0.0.1:80"} // or the sweep is sent again once a canary is found
	jobs := f.run(c)
	ping, _ := pingJobs(jobs)
	if len(ping) != 2 || slices.Contains(ping[1].Targets, addr("10.0.0.1")) || !slices.Contains(ping[1].Targets, late) {
		t.Fatalf("sweeps %v", ping)
	}
	if !slices.Contains(f.detail("10.0.0.5").Host.OpenPorts, "445/tcp") || !f.done("ports:top100", "10.0.0.5") {
		t.Error("woken address not port scanned")
	}
}

func TestSystemResolverOutsideScopeIsNotAsked(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	f := newFixture(t, nil)
	f.sys.Resolver = func() (netip.Addr, string, error) { return addr("127.0.0.1"), "corp.test", nil }
	f.run(base())
	if s := f.step("dns"); s.Status != "skipped" || !strings.Contains(s.Note, "--dns") {
		t.Errorf("dns step %+v", s)
	}
}

func TestPlanSendsNothing(t *testing.T) {
	f := newFixture(t, nil)
	f.sys.Probe = func(context.Context, netip.AddrPort) error { t.Error("probe"); return nil }
	f.sys.Listen = func(context.Context, string, func(core.Evidence)) error { t.Error("listen"); return nil }
	c := base()
	c.NoPassive, c.NoUDP, c.VPN = false, true, true
	c.ServicesFile = f.file
	e, err := New(nil, c, f.sys, f.out)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Plan(); err != nil {
		t.Fatal(err)
	}
	out := f.out.String()
	for _, want := range []string{"sweep:noudp", "ports:top1000:noudp", "-sn", "-Pn", "-sS", "--max-rate", "10.0.0.0/29", "UDP skipped"} {
		if !strings.Contains(out, want) {
			t.Errorf("plan lacks %q:\n%s", want, out)
		}
	}
	if len(f.w.take()) != 0 {
		t.Error("plan ran nmap")
	}
}

func TestNewRefusesBadInput(t *testing.T) {
	f := newFixture(t, nil)
	for name, edit := range map[string]func(*Config){
		"no target":            func(c *Config) { c.Targets = nil },
		"host bits":            func(c *Config) { c.Targets = []string{"10.0.0.5/24"} },
		"too big":              func(c *Config) { c.Targets = []string{"10.0.0.0/8"} },
		"bad exclude port":     func(c *Config) { c.ExcludePorts = "http" },
		"known out of scope":   func(c *Config) { c.Known = []string{"192.0.2.1:80"} },
		"known excluded port":  func(c *Config) { c.Known = []string{"10.0.0.1:80"}; c.ExcludePorts = "80" },
		"known unapproved OT":  func(c *Config) { c.Known = []string{"10.0.0.1:80"}; c.OT = []string{"10.0.0.1"} },
		"missing import":       func(c *Config) { c.Imports = []string{"/nonexistent/x.csv"} },
		"bad dns":              func(c *Config) { c.DNS = "ns1" },
		"bad dc":               func(c *Config) { c.DC = "dc.corp" },
		"account, no password": func(c *Config) { c.ADUser = "u" },
		"bad ceiling":          func(c *Config) { c.Ceiling = -1 },
		"repeat, no interval":  func(c *Config) { c.Repeat = 1 },
	} {
		c := base()
		c.ServicesFile = f.file
		edit(&c)
		if _, err := New(f.store, c, f.sys, f.out); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParsePorts(t *testing.T) {
	set, err := parsePorts("80, U:161,9100/tcp,8000-8002", tcp, udp)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		proto string
		port  int
		want  bool
	}{{tcp, 80, true}, {udp, 80, true}, {udp, 161, true}, {tcp, 161, false}, {tcp, 9100, true}, {udp, 9100, false}, {tcp, 8001, true}} {
		if set.has(c.proto, c.port) != c.want {
			t.Errorf("%s/%d = %v", c.proto, c.port, !c.want)
		}
	}
	for _, bad := range []string{"0", "65536", "9-1", "x:1", "1/icmp", "-"} {
		if _, err := parsePorts(bad, tcp); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if got := joinPorts([]int{3, 1, 2, 5, 7, 8}); got != "1-3,5,7,8" {
		t.Errorf("joinPorts = %s", got)
	}
}
