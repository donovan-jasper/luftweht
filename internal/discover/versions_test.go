package discover

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/nmapx"
)

// identifier is the world's nmap, which also answers version jobs.
type identifier struct {
	w *world
	// fail makes version jobs die; gone makes their ports come back not open.
	fail, gone bool

	mu        sync.Mutex
	jobs      []nmapx.Job
	versiondb []string // what each version job was told to probe with
}

func isVersionJob(j nmapx.Job) bool { return has(j.Args, "-sV") }

func (r *identifier) Run(ctx context.Context, job nmapx.Job, onOpen func(core.Port)) (nmapx.Result, error) {
	r.mu.Lock()
	r.jobs = append(r.jobs, nmapx.Job{Args: slices.Clone(job.Args), Targets: slices.Clone(job.Targets)})
	r.mu.Unlock()
	if !isVersionJob(job) {
		return r.w.Run(ctx, job, onOpen)
	}
	probes, _ := os.ReadFile(value(job.Args, "--versiondb"))
	r.mu.Lock()
	r.versiondb = append(r.versiondb, string(probes))
	fail, gone := r.fail, r.gone
	r.mu.Unlock()
	if r.w.during != nil {
		if err := r.w.during(ctx, job); err != nil {
			return nmapx.Result{}, err
		}
	}
	if fail {
		return nmapx.Result{}, errors.New("nmap failed: exit status 1")
	}
	var res nmapx.Result
	tp, up := jobPorts(job)
	for _, a := range job.Targets {
		for proto, ports := range map[string][]int{tcp: tp, udp: up} {
			for _, n := range ports {
				p := core.Port{Addr: a, Proto: proto, Number: n, State: core.StateOpen, Reason: "syn-ack", Time: time.Now(),
					Service: "http", Product: "FakeD", Version: "1.2", Scripts: []core.Script{{ID: "http-title", Output: "=1+1"}}}
				if gone {
					p = core.Port{Addr: a, Proto: proto, Number: n, State: core.StateFiltered, Reason: "no-response", Time: time.Now()}
				}
				res.Ports = append(res.Ports, p)
			}
		}
	}
	return res, nil
}

func (r *identifier) take() (all, versions []nmapx.Job) {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, r.jobs = r.jobs, nil
	for _, j := range all {
		if isVersionJob(j) {
			versions = append(versions, j)
		}
	}
	return all, versions
}

const testProbes = `Exclude T:9100-9107
Probe TCP NULL q||
match one m/x/
Probe UDP SNMPv1public q|public|
match snmp m/y/
Probe UDP BackOrifice q|z|
# a comment
match BackOrifice m/z/
Probe TCP GetRequest q|GET|
`

// identifying is a fixture with a probe file, so that versions are asked for.
func identifying(t *testing.T, hosts map[netip.Addr]*machine) (*fixture, *identifier) {
	t.Helper()
	f := newFixture(t, hosts)
	path := filepath.Join(filepath.Dir(f.file), "nmap-service-probes")
	if err := os.WriteFile(path, []byte(testProbes), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &identifier{w: f.w}
	f.sys.Runner = r
	return f, r
}

// portsAsked lists what version jobs asked of each address.
func portsAsked(jobs []nmapx.Job) map[string]string {
	out := map[string]string{}
	for _, j := range jobs {
		tp, up := jobPorts(j)
		for _, a := range j.Targets {
			out[a.String()] += "tcp:" + joinPorts(tp) + " udp:" + joinPorts(up)
		}
	}
	return out
}

func TestOpenPortsAreIdentifiedSoonAfterTheyAreFound(t *testing.T) {
	f, r := identifying(t, map[netip.Addr]*machine{
		addr("10.0.0.1"): {tcp: []int{445, 9100}, udp: []int{161}},
		addr("10.0.0.2"): {tcp: []int{80, 1500}},
	})
	fl := &flight{t: t, busy: map[netip.Addr]bool{}}
	f.w.during = fl.during
	c := base()
	c.Known = []string{"10.0.0.1:445"}
	f.run(c)
	all, versions := r.take()
	if len(versions) == 0 {
		t.Fatalf("no version job\n%s", f.out)
	}
	asked := portsAsked(versions)
	// 1500 is found later, by the top 1000.
	if asked["10.0.0.1"] != "tcp:445 udp:161" || asked["10.0.0.2"] != "tcp:80 udp:tcp:1500 udp:" || len(asked) != 2 {
		t.Errorf("asked %q", asked)
	}
	first := slices.IndexFunc(all, isVersionJob)
	last := -1
	for i, j := range all {
		if has(j.Args, "-Pn") && !isVersionJob(j) {
			last = i
		}
	}
	if first < 0 || first > last {
		t.Errorf("the first version job is %d, the last port job %d: versions waited for the end", first, last)
	}
	for _, j := range versions {
		for _, want := range []string{"-Pn", "-n", "-sV", "-T3", "--reason"} {
			if !has(j.Args, want) {
				t.Errorf("version job lacks %s: %v", want, j.Args)
			}
		}
		if got := value(j.Args, "--script"); got != "default and safe and not (intrusive or brute or external or snmp-* or backorifice-info or netbus-info or ftp-bounce or dns-recursion)" {
			t.Errorf("--script %q", got)
		}
		if value(j.Args, "--max-retries") != "2" || value(j.Args, "--max-rate") == "" || value(j.Args, "--max-parallelism") == "" {
			t.Errorf("version job args %v", j.Args)
		}
		for _, banned := range []string{"-T4", "-T5", "--min-rate", "--host-timeout", "--defeat-icmp-ratelimit"} {
			if has(j.Args, banned) {
				t.Errorf("version job has %s", banned)
			}
		}
	}
	for _, db := range r.versiondb {
		if strings.Contains(db, "SNMPv1public") || strings.Contains(db, "BackOrifice") ||
			!strings.Contains(db, "Probe TCP GetRequest") || !strings.Contains(db, "Exclude T:9100-9107") {
			t.Errorf("probe file:\n%s", db)
		}
	}
	if _, err := os.Stat(value(versions[0].Args, "--versiondb")); !os.IsNotExist(err) {
		t.Error("the probe file was left behind")
	}
	for _, p := range f.detail("10.0.0.2").Ports {
		if p.State == core.StateOpen && (p.Product != "FakeD" || p.Version != "1.2" || p.Service != "http" || len(p.Scripts) != 1) {
			t.Errorf("port %+v", p)
		}
	}
	if s := f.step("versions"); s.Status != "done" || s.Done != 4 || s.Total != 4 {
		t.Errorf("step %+v", s)
	}

	f.run(c)
	if _, versions := r.take(); len(versions) != 0 {
		t.Errorf("identified again: %q", portsAsked(versions))
	}
}

// Ports an earlier run left in the database are identified, except on OT
// targets, printers' raw ports, implausible machines and UDP not proven open.
func TestOpenPortsOfAnEarlierRunAreIdentified(t *testing.T) {
	f, r := identifying(t, nil)
	now := time.Now()
	open := func(a, proto string, n int, provisional bool) core.Port {
		return core.Port{Addr: addr(a), Proto: proto, Number: n, State: core.StateOpen, Time: now, Provisional: provisional}
	}
	ports := []core.Port{
		open("10.0.0.2", tcp, 22, false), open("10.0.0.2", tcp, 9100, false), open("10.0.0.2", tcp, 9107, false),
		open("10.0.0.2", udp, 53, true), open("10.0.0.3", tcp, 80, true), open("10.0.0.4", tcp, 502, false),
		open("10.9.9.9", tcp, 22, false),
	}
	for n := range manyPorts + 1 {
		ports = append(ports, open("10.0.0.5", tcp, 2000+n, false))
	}
	if err := f.store.SavePorts(ports...); err != nil {
		t.Fatal(err)
	}
	c := base()
	c.OT = []string{"10.0.0.4/32"}
	c.OTPorts = "502"
	f.run(c)
	_, versions := r.take()
	asked := portsAsked(versions)
	want := map[string]string{"10.0.0.2": "tcp:22 udp:", "10.0.0.3": "tcp:80 udp:"}
	if len(asked) != len(want) || asked["10.0.0.2"] != want["10.0.0.2"] || asked["10.0.0.3"] != want["10.0.0.3"] {
		t.Errorf("asked %q", asked)
	}
	s := f.step("versions")
	if s.Status != "done" || s.Total != 2 || !strings.Contains(s.Note, "OT") || !strings.Contains(s.Note, "9100") ||
		!strings.Contains(s.Note, "implausibly") {
		t.Errorf("step %+v", s)
	}
}

func TestAFailedVersionScanIsRunAgainNextTime(t *testing.T) {
	f, r := identifying(t, map[netip.Addr]*machine{addr("10.0.0.1"): {tcp: []int{445}}})
	r.fail = true
	if err := f.runFor(base()); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("Run: %v", err)
	}
	if _, versions := r.take(); len(versions) != 1 {
		t.Errorf("%d version jobs, want one a run", len(versions))
	}
	if s := f.step("versions"); s.Status != "failed" || s.Done != 0 || s.Total != 1 {
		t.Errorf("step %+v", s)
	}
	// A port that no longer answers is not called identified either.
	r.fail, r.gone = false, true
	f.run(base())
	if s := f.step("versions"); s.Status != "pending" || s.Done != 0 {
		t.Errorf("step %+v", s)
	}
	r.take()
	r.gone = false
	f.run(base())
	if _, versions := r.take(); portsAsked(versions)["10.0.0.1"] != "tcp:445 udp:" {
		t.Errorf("asked %q", portsAsked(versions))
	}
	if s := f.step("versions"); s.Status != "done" || s.Done != 1 {
		t.Errorf("step %+v", s)
	}
}
