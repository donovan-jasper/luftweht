package discover

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/nmapx"
)

func ip4(b, c byte) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, b, c}) }

// slow makes every job last long enough for canary checks to happen.
func slow(context.Context, nmapx.Job) error {
	time.Sleep(20 * time.Millisecond)
	return nil
}

// A link that drops and a run that is stopped while the end-of-group canary
// probe is still waiting prove nothing.
func TestCancelDuringCanaryProbeProvesNothing(t *testing.T) {
	target := addr("10.0.0.3")
	f := newFixture(t, map[netip.Addr]*machine{target: {tcp: []int{445, 1500}}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	dropped := false
	f.w.during = func(_ context.Context, j nmapx.Job) error {
		mu.Lock()
		defer mu.Unlock()
		if tp, _ := jobPorts(j); slices.Contains(tp, 445) {
			f.w.hosts = nil // the link drops after the top 100
		} else if slices.Contains(tp, 1500) {
			dropped = true
		}
		return nil
	}
	f.sys.Probe = func(context.Context, netip.AddrPort) error {
		mu.Lock()
		defer mu.Unlock()
		if dropped {
			cancel()
			return errors.New("timeout")
		}
		return nil
	}
	c := base()
	c.NoUDP = true
	if err := f.engine(c).Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if f.done("ports:top1000:noudp", "10.0.0.3") || f.done("ports:top1000:noudp", "10.0.0.2") {
		t.Error("silence trusted although the canary check never finished")
	}
	f.w.hosts = map[netip.Addr]*machine{target: {tcp: []int{445, 1500}}}
	f.w.during, dropped = nil, false
	if err := f.runFor(c); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if got := openPorts(f, "10.0.0.3"); !slices.Contains(got, "1500/tcp") {
		t.Errorf("1500 never probed again: %v", got)
	}
}

// The first eight known hosts being off must not stall a subnet in which other
// known hosts still answer.
func TestManyDeadCanaryCandidates(t *testing.T) {
	hosts := map[netip.Addr]*machine{}
	for i := byte(1); i <= 12; i++ {
		hosts[ip4(0, i)] = &machine{tcp: []int{80}}
	}
	f := newFixture(t, hosts)
	c := Config{Targets: []string{"10.0.0.0/28"}, NoPassive: true, NoNXC: true, NoUDP: true}
	f.run(c)

	for i := byte(1); i <= 8; i++ {
		delete(f.w.hosts, ip4(0, i))
	}
	f.sys.Probe = func(_ context.Context, target netip.AddrPort) error {
		if target.Addr().As4()[3] <= 8 {
			return errors.New("timeout")
		}
		return nil
	}
	f.sys.CanaryEvery = 2 * time.Millisecond
	f.w.during = slow
	c.NoUDP, c.Resume = false, true
	if err := f.runFor(c); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if paused, _ := f.store.Paused(); paused || !f.done("sweep", "10.0.0.13") || !f.done("ports:top1000", "10.0.0.13") {
		t.Errorf("paused=%v; live subnet never proven\n%s", paused, f.out)
	}
}

// An attached host first heard after the ARP steps is asked again and scanned.
func TestAttachedHostHeardLateIsScanned(t *testing.T) {
	late := addr("10.0.0.5")
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{80}, mac: "00:11:22:33:44:01"}})
	f.sys.Links = func() ([]Link, []netip.Addr, error) {
		return []Link{{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/29")}}}, nil, nil
	}
	emitter := make(chan func(core.Evidence), 1)
	f.sys.Listen = func(ctx context.Context, _ string, emit func(core.Evidence)) error {
		emitter <- emit
		<-ctx.Done()
		return nil
	}
	var once sync.Once
	f.w.during = func(_ context.Context, j nmapx.Job) error {
		if !has(j.Args, "-sn") {
			once.Do(func() {
				f.w.mu.Lock()
				f.w.hosts[late] = &machine{tcp: []int{445}, mac: "00:11:22:33:44:05"}
				f.w.mu.Unlock()
				(<-emitter)(core.Evidence{Addr: late, Source: "passive:mdns", Kind: core.KindSeen,
					MAC: "00:11:22:33:44:05", Time: time.Now()})
			})
		}
		return nil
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

// One canary machine going away is not the link going down.
func TestDeadCanaryDoesNotPauseTheOtherSubnets(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{ip4(0, 1): {tcp: []int{445}}, ip4(1, 1): {tcp: []int{445}}})
	c := Config{Targets: []string{"10.0.0.0/23"}, NoPassive: true, NoNXC: true, NoUDP: true}
	f.run(c)

	delete(f.w.hosts, ip4(0, 1))
	f.sys.Probe = func(_ context.Context, target netip.AddrPort) error {
		if target.Addr() == ip4(0, 1) {
			return errors.New("timeout")
		}
		return nil
	}
	f.sys.CanaryEvery = 2 * time.Millisecond
	f.w.during = slow
	c.NoUDP = false
	if err := f.runFor(c); err != nil && !errors.Is(err, ErrIncomplete) {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if paused, _ := f.store.Paused(); paused {
		t.Errorf("paused by one dead machine\n%s", f.out)
	}
	if !f.done("ports:top1000", "10.0.1.9") {
		t.Error("the live subnet was not proven")
	}
	if f.done("ports:top1000", "10.0.0.9") {
		t.Error("silence without a canary was called proven")
	}
}

// With nothing else to compare with, the run pauses, but only once: resuming
// says the link was looked at.
func TestResumeDoesNotPauseAgainForTheSameCanary(t *testing.T) {
	for _, restart := range []bool{false, true} {
		f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{80}}})
		c := base()
		c.NoUDP = true
		f.run(c)

		delete(f.w.hosts, addr("10.0.0.1"))
		f.sys.Probe = func(context.Context, netip.AddrPort) error { return errors.New("timeout") }
		f.sys.CanaryEvery = 2 * time.Millisecond
		f.w.during = slow
		c.NoUDP = false
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		result := make(chan error, 1)
		go func() { result <- f.engine(c).Run(ctx) }()
		for paused := false; !paused; paused, _ = f.store.Paused() {
			if ctx.Err() != nil {
				t.Fatalf("never paused\n%s", f.out)
			}
			time.Sleep(time.Millisecond)
		}
		if restart {
			cancel()
			<-result
			c.Resume = true
			ctx, cancel = context.WithTimeout(context.Background(), 20*time.Second)
			go func() { result <- f.engine(c).Run(ctx) }()
		} else if err := f.store.SetPaused(false, ""); err != nil {
			t.Fatal(err)
		}
		err := <-result
		cancel()
		if err != nil && !errors.Is(err, ErrIncomplete) {
			t.Fatalf("restart=%v: %v\n%s", restart, err, f.out)
		}
		if paused, _ := f.store.Paused(); paused {
			t.Errorf("restart=%v: paused again", restart)
		}
		if f.done("ports:top1000", "10.0.0.3") {
			t.Errorf("restart=%v: unvouched silence called proven", restart)
		}
	}
}

// Silence nothing vouched for is kept apart, shown, and sent again by the next run.
func TestSilenceWithoutACanaryIsNotProven(t *testing.T) {
	f := newFixture(t, nil)
	f.run(base())
	for _, step := range []string{"sweep", "ports:top100", "ports:top1000"} {
		if f.done(step, "10.0.0.2") {
			t.Errorf("%s: unvouched silence called proven", step)
		}
		if s := f.step(step); !strings.Contains(s.Note, "unverified") {
			t.Errorf("%s note %q", step, s.Note)
		}
	}
	if nets, err := f.store.Subnets(); err != nil || nets[0].Covered != 0 {
		t.Errorf("covered %+v, %v", nets, err)
	}
	jobs := f.run(base())
	ping, port := pingJobs(jobs)
	if len(ping) != 1 || len(port) != 2 {
		t.Errorf("second run: %d sweeps and %d port jobs, want 1 and 2", len(ping), len(port))
	}
	if s := f.step("ports:top100"); !strings.Contains(s.Note, "unverified") {
		t.Errorf("note lost: %q", s.Note)
	}
}

// A subnet with no canary is not believed while canaries elsewhere are silent.
func TestLinkIsCheckedForSubnetsWithoutACanary(t *testing.T) {
	f := newFixture(t, nil)
	f.sys.Probe = func(context.Context, netip.AddrPort) error { return errors.New("timeout") }
	f.sys.CanaryEvery = 2 * time.Millisecond
	f.w.during = slow
	c := Config{Targets: []string{"10.0.1.0/29", "10.0.2.1"}, Known: []string{"10.0.2.1:80"},
		NoPassive: true, NoNXC: true, GroupSize: 1, Parallel: 1}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- f.engine(c).Run(ctx) }()
	for paused := false; !paused; paused, _ = f.store.Paused() {
		select {
		case err := <-result:
			t.Fatalf("finished without pausing: %v\n%s", err, f.out)
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	<-result
	if f.done("sweep", "10.0.1.0") {
		t.Error("silence believed with the link down")
	}
}

// nmap failing again and again pauses the run instead of using up the work.
func TestRepeatedNmapFailuresPause(t *testing.T) {
	f := newFixture(t, nil)
	var mu sync.Mutex
	jobs, down := 0, true
	f.w.during = func(context.Context, nmapx.Job) error {
		mu.Lock()
		defer mu.Unlock()
		if jobs++; down && jobs > 5 {
			return errors.New("nmap failed: network is unreachable")
		}
		return nil
	}
	c := Config{Targets: []string{"10.0.0.0/24"}, NoPassive: true, NoNXC: true, GroupSize: 4, Parallel: 2}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- f.engine(c).Run(ctx) }()
	for paused := false; !paused; paused, _ = f.store.Paused() {
		select {
		case err := <-result:
			t.Fatalf("burned through %d jobs: %v", jobs, err)
		case <-time.After(time.Millisecond):
		}
	}
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	if jobs > 20 {
		t.Errorf("%d jobs started before the pause held", jobs)
	}
	down = false
	mu.Unlock()
	if err := f.store.SetPaused(false, ""); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatalf("after the link returned: %v\n%s", err, f.out)
	}
}

// A blip ends by itself: the run waits and carries on, without a pause.
func TestShortOutageIsRetried(t *testing.T) {
	f := newFixture(t, nil)
	f.sys.RetryAfter = []time.Duration{time.Millisecond, 5 * time.Millisecond, 20 * time.Millisecond}
	var mu sync.Mutex
	jobs := 0
	f.w.during = func(context.Context, nmapx.Job) error {
		mu.Lock()
		defer mu.Unlock()
		if jobs++; jobs > 3 && jobs <= 12 {
			return errors.New("nmap failed: network is unreachable")
		}
		return nil
	}
	if err := f.runFor(Config{Targets: []string{"10.0.0.0/26"}, NoPassive: true, NoNXC: true, GroupSize: 4, Parallel: 2}); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if paused, _ := f.store.Paused(); paused {
		t.Error("paused for a blip")
	}
}
