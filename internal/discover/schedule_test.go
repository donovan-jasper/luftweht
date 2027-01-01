package discover

import (
	"context"
	"errors"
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
)

// what is the part of a job that says which slice it belongs to: the probes,
// without the targets, the controls and the pacing.
func what(j nmapx.Job) string {
	var out []string
	if has(j.Args, "-sn") {
		for _, a := range j.Args {
			if strings.HasPrefix(a, "-P") {
				out = append(out, a)
			}
		}
		return strings.Join(out, " ")
	}
	tp, up := jobPorts(j)
	tp = slices.DeleteFunc(tp, func(p int) bool { return p >= 30000 })
	return "tcp:" + joinPorts(tp) + " udp:" + joinPorts(up)
}

// knownIn names a canary in each of n subnets, so that silence can be proven.
func knownIn(n int) (out []string) {
	for i := range n {
		out = append(out, ip4(byte(i), 1).String()+":80")
	}
	return out
}

// flight records the jobs of a run and refuses two processes on one machine.
type flight struct {
	t    *testing.T
	mu   sync.Mutex
	busy map[netip.Addr]bool
	most int // addresses being worked at once
}

func (f *flight) during(_ context.Context, j nmapx.Job) error {
	f.mu.Lock()
	for _, a := range j.Targets {
		if f.busy[a] {
			f.t.Errorf("two processes against %s", a)
		}
		f.busy[a] = true
	}
	f.most = max(f.most, len(f.busy))
	f.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	f.mu.Lock()
	for _, a := range j.Targets {
		delete(f.busy, a)
	}
	f.mu.Unlock()
	return nil
}

// The size of the scope does not decide when a machine's results appear: every
// address is in flight in every slice, so the last subnet is heard as early as
// the first.
func TestTheLastSubnetAppearsAsEarlyAsTheFirst(t *testing.T) {
	const size = 2048
	first, last := ip4(0, 5), ip4(7, 250)
	open := func() *machine { return &machine{tcp: []int{445, 1500}} }
	f := newFixture(t, map[netip.Addr]*machine{first: open(), last: open()})
	fl := &flight{t: t, busy: map[netip.Addr]bool{}}
	f.w.during = fl.during
	jobs := f.run(Config{Targets: []string{"10.0.0.0/21"}, Known: knownIn(8), Ceiling: 2500,
		NoPassive: true, NoNXC: true, NoUDP: true})

	if fl.most != size {
		t.Errorf("at most %d addresses were worked at once, want %d", fl.most, size)
	}
	for _, j := range jobs {
		if n := value(j.Args, "--min-hostgroup"); len(j.Targets) > 1 && n != strconv.Itoa(len(j.Targets)) {
			t.Fatalf("%d targets, --min-hostgroup %q", len(j.Targets), n)
		}
	}
	// The sweep comes first, to everyone.
	swept := map[netip.Addr]bool{}
	var opening int
	for opening = 0; opening < len(jobs) && what(jobs[opening]) == what(jobs[0]); opening++ {
		for _, a := range jobs[opening].Targets {
			swept[a] = true
		}
	}
	if !has(jobs[0].Args, "-sn") || len(swept) != size || opening > defaultParallel {
		t.Fatalf("first slice: %d jobs over %d addresses", opening, len(swept))
	}
	// The two machines then get their ports together, in the same jobs or in
	// neighbouring ones, long before the silent space.
	seen := map[netip.Addr]int{}
	silent := -1
	for i, j := range jobs {
		if has(j.Args, "-sn") {
			continue
		}
		for _, a := range []netip.Addr{first, last} {
			if _, ok := seen[a]; !ok && slices.Contains(j.Targets, a) {
				seen[a] = i
			}
		}
		if silent < 0 && len(j.Targets) > 2 {
			silent = i
		}
	}
	if len(seen) != 2 || seen[first] != seen[last] || silent >= 0 && silent < seen[last] {
		t.Errorf("first port jobs %v, silent space from %d", seen, silent)
	}
	// The silent space is scanned in slices of ports, each over all of it.
	slicesOf := map[string]int{}
	var order []string
	for _, j := range jobs {
		if has(j.Args, "-sn") || slices.Contains(j.Targets, first) {
			continue
		}
		if slicesOf[what(j)] == 0 {
			order = append(order, what(j))
		}
		slicesOf[what(j)] += len(j.Targets)
	}
	if len(order) < 5 {
		t.Fatalf("%d port slices", len(order))
	}
	for _, s := range order {
		if slicesOf[s] != size-2 {
			t.Errorf("slice %.40s... went to %d addresses, want %d", s, slicesOf[s], size-2)
		}
	}
	for _, step := range []string{"sweep:noudp", "ports:top100:noudp", "ports:top1000:noudp"} {
		if s := f.step(step); s.Status != "done" || s.Done != size {
			t.Errorf("%s = %+v", step, s)
		}
	}
	for _, a := range []netip.Addr{first, last} {
		if got := openPorts(f, a.String()); !slices.Equal(got, []string{"445/tcp", "1500/tcp"}) {
			t.Errorf("%s open %v", a, got)
		}
	}
}

type sent struct {
	a     netip.Addr
	proto string
	port  int
}

// sentBy lists the ports jobs probed, controls aside.
func sentBy(jobs []nmapx.Job) map[sent]int {
	out := map[sent]int{}
	for _, j := range jobs {
		if has(j.Args, "-sn") {
			continue
		}
		tp, up := jobPorts(j)
		for _, a := range j.Targets {
			for _, p := range tp {
				if p < 30000 {
					out[sent{a, tcp, p}]++
				}
			}
			for _, p := range up {
				out[sent{a, udp, p}]++
			}
		}
	}
	return out
}

func TestAnInterruptLosesAtMostOneSlice(t *testing.T) {
	c := Config{Targets: []string{"10.0.0.0/24"}, Known: knownIn(1), Ceiling: 200,
		NoPassive: true, NoNXC: true, Parallel: 4}
	whole := newFixture(t, nil)
	need := sentBy(whole.run(c))

	f := newFixture(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var slicesSeen []string
	largest := 0
	f.w.during = func(ctx context.Context, j nmapx.Job) error {
		if has(j.Args, "-sn") {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		if !slices.Contains(slicesSeen, what(j)) {
			slicesSeen = append(slicesSeen, what(j))
			tp, up := jobPorts(j)
			largest = max(largest, (len(tp)+len(up))*256)
		}
		if len(slicesSeen) == 10 {
			cancel()
			return ctx.Err()
		}
		return nil
	}
	if err := f.engine(c).Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	before := sentBy(f.w.take())
	f.w.during = nil
	after := sentBy(f.run(c))

	twice := 0
	for x := range need {
		switch {
		case before[x] > 0 && after[x] > 0:
			twice++
		case before[x] == 0 && after[x] == 0:
			t.Fatalf("never sent: %v", x)
		}
	}
	for x, n := range after {
		if n > 1 {
			t.Fatalf("%v sent %d times on resume", x, n)
		}
	}
	if twice > largest || twice == len(before) {
		t.Errorf("%d of %d sent again, a slice is %d", twice, len(before), largest)
	}
}

// The top 100 goes to answered machines, then named ones, then silent ones, and
// only then the rest of the 1000; what a router cannot reach goes last.
func TestOrderIsLifeThenSilenceThenUnreachable(t *testing.T) {
	answering, named, gone := ip4(1, 250), ip4(1, 200), ip4(0, 7)
	f := newFixture(t, map[netip.Addr]*machine{answering: {tcp: []int{445}}, gone: {gone: true}})
	file := filepath.Join(t.TempDir(), "hosts.csv")
	if err := os.WriteFile(file, []byte("ip,name\n"+named.String()+",printer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	jobs := f.run(Config{Targets: []string{"10.0.0.0/23"}, Known: knownIn(2), Imports: []string{file + ":csv"},
		NoPassive: true, NoNXC: true, NoUDP: true, Parallel: 2, Ceiling: 20000})
	var order []string
	var silent, unreached int
	for _, j := range jobs {
		if has(j.Args, "-sn") {
			continue
		}
		tp, _ := jobPorts(j)
		list := "top100"
		if slices.Contains(tp, 1500) {
			list = "top1000"
		}
		who := "silent"
		switch {
		case slices.Contains(j.Targets, gone):
			who = "unreachable"
			unreached += len(j.Targets)
		case slices.Contains(j.Targets, answering):
			who = "alive"
			if len(j.Targets) != 1 {
				t.Errorf("alive job over %v", j.Targets)
			}
		case slices.Contains(j.Targets, named):
			who = "named"
		default:
			silent += len(j.Targets)
		}
		if step := who + " " + list; !slices.Contains(order, step) {
			order = append(order, step)
		}
	}
	want := []string{"alive top100", "named top100", "silent top100", "unreachable top100",
		"alive top1000", "named top1000", "silent top1000", "unreachable top1000"}
	if !slices.Equal(order, want) {
		t.Errorf("order %v", order)
	}
	if unreached != 2 || silent != 2*(512-3) {
		t.Errorf("%d unreachable, %d silent", unreached, silent)
	}
	if !f.done("ports:top1000:noudp", gone.String()) {
		t.Error("the unreachable address was dropped")
	}
}

// A machine that shows itself in the silent space goes ahead of the rest.
func TestAWokenMachineGoesAheadOfTheSilentSpace(t *testing.T) {
	late := ip4(1, 9)
	f := newFixture(t, map[netip.Addr]*machine{})
	woke := false
	f.w.during = func(_ context.Context, j nmapx.Job) error {
		if !has(j.Args, "-sn") && !woke {
			woke = true
			f.w.hosts[late] = &machine{tcp: []int{80, 445, 1500}}
		}
		return nil
	}
	jobs := f.run(Config{Targets: []string{"10.0.0.0/23"}, Known: knownIn(2), NoPassive: true, NoNXC: true,
		NoUDP: true, Parallel: 1, Ceiling: 250})
	// It wakes as the first port job ends, so it answers in the second.
	firstPort, alone, lastSilent := -1, -1, -1
	for i, j := range jobs {
		if has(j.Args, "-sn") {
			continue
		}
		if firstPort < 0 {
			firstPort = i
		}
		if slices.Equal(j.Targets, []netip.Addr{late}) && alone < 0 {
			alone = i
		}
		if !slices.Contains(j.Targets, late) {
			lastSilent = i
		}
	}
	if alone != firstPort+2 || lastSilent < alone {
		t.Errorf("first port job %d, its own scan %d, silent space until %d", firstPort, alone, lastSilent)
	}
	if !f.done("ports:top1000:noudp", late.String()) {
		t.Error("woken machine not proven")
	}
}

// A proof already in the database is not sent again, whatever part of a step it
// covers.
func TestOnlyWhatIsMissingIsSent(t *testing.T) {
	f := newFixture(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{80, 445}}})
	c := base()
	c.Known = []string{"10.0.0.1:80"}
	c.ExcludePorts = "445"
	f.run(c)
	c.ExcludePorts = ""
	jobs := f.run(c)
	for x := range sentBy(jobs) {
		if x.port != 445 {
			t.Fatalf("sent again: %v", x)
		}
	}
	for _, j := range jobs {
		if has(j.Args, "-sn") && (has(j.Args, "-PE") || prefixed(j.Args, "-PS") != "-PS445") {
			t.Errorf("sweep resent: %v", j.Args)
		}
	}
	if !slices.Contains(openPorts(f, "10.0.0.1"), "445/tcp") || !f.done("ports:top100", "10.0.0.2") {
		t.Error("445 not scanned")
	}
}

// The estimate is of what is sent: every probe twice at silent addresses, at
// the ceiling.
func TestTheEstimateMatchesWhatIsSent(t *testing.T) {
	f := newFixture(t, nil)
	c := Config{Targets: []string{"10.0.0.0/24"}, Known: knownIn(1), Ceiling: 100, NoPassive: true, NoNXC: true}
	jobs := f.run(c)
	packets := 0
	for _, j := range jobs {
		n := 0
		if has(j.Args, "-sn") {
			for _, a := range j.Args {
				switch {
				case a == "-PO":
					n += 3
				case a == "-PE" || a == "-PP" || a == "-PM" || a == "-PY":
					n++
				case strings.HasPrefix(a, "-P"):
					set, err := parsePorts(a[3:], tcp)
					if err != nil {
						t.Fatal(err)
					}
					n += len(set[tcp])
				}
			}
		} else {
			tp, up := jobPorts(j)
			n = len(tp) + len(up)
		}
		packets += 2 * n * len(j.Targets)
	}
	took := time.Duration(packets) * time.Second / 100
	want := "all of discovery about " + strings.TrimSuffix(took.Round(time.Minute).String(), "0s")
	if !strings.Contains(f.out.String(), want) {
		t.Errorf("%d packets sent, want %q in:\n%s", packets, want, f.out)
	}
	events, err := f.store.Events(0, 1000)
	if err != nil || !slices.ContainsFunc(events, func(e core.Event) bool { return strings.Contains(e.Message, "a slice of") }) {
		t.Errorf("slices are not logged: %v", err)
	}
}
