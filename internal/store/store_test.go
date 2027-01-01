package store

import (
	"database/sql"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
)

var (
	a1 = netip.MustParseAddr("192.0.2.1")
	a2 = netip.MustParseAddr("192.0.2.2")
	a9 = netip.MustParseAddr("192.0.2.9")
	t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
)

func openAt(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func newStore(t *testing.T) *Store {
	t.Helper()
	return openAt(t, filepath.Join(t.TempDir(), "scan.db"))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func ev(a netip.Addr, kind core.Kind, source string) core.Evidence {
	return core.Evidence{Addr: a, Kind: kind, Source: source, Time: t0}
}

func port(a netip.Addr, n int, state string) core.Port {
	return core.Port{Addr: a, Proto: "tcp", Number: n, State: state, Time: t0}
}

func detail(t *testing.T, s *Store, a netip.Addr) core.HostDetail {
	t.Helper()
	d, err := s.HostDetail(a)
	must(t, err)
	return d
}

func addrsOf(hosts []core.Host) []netip.Addr {
	out := []netip.Addr{}
	for _, h := range hosts {
		out = append(out, h.Addr)
	}
	return out
}

func summary(t *testing.T, s *Store) core.Summary {
	t.Helper()
	sum, err := s.Summary()
	must(t, err)
	return sum
}

func pending(t *testing.T, s *Store, step string, addrs ...netip.Addr) []netip.Addr {
	t.Helper()
	got, err := s.Pending(step, addrs)
	must(t, err)
	return got
}

func TestOpenPortNotDowngraded(t *testing.T) {
	s := newStore(t)
	p := port(a1, 445, core.StateOpen)
	p.Service, p.Version, p.Reason = "microsoft-ds", "Samba 4", "syn-ack"
	must(t, s.SavePorts(p))
	for _, state := range []string{core.StateFiltered, core.StateClosed, core.StateOpenFiltered} {
		q := port(a1, 445, state)
		q.Time = t0.Add(time.Hour)
		must(t, s.SavePorts(q))
	}
	got := detail(t, s, a1).Ports
	if len(got) != 1 || got[0].State != core.StateOpen || got[0].Reason != "syn-ack" || got[0].Version != "Samba 4" {
		t.Fatalf("open port changed: %+v", got)
	}
	// A later port-number guess does not replace a detected service.
	g := port(a1, 445, core.StateOpen)
	g.Service = "guess"
	must(t, s.SavePorts(g))
	if got = detail(t, s, a1).Ports; got[0].Service != "microsoft-ds" || got[0].Version != "Samba 4" {
		t.Fatalf("service lost: %+v", got)
	}
	// Silence does not replace a real reply; a reply replaces silence.
	must(t, s.SavePorts(port(a1, 80, core.StateClosed)))
	must(t, s.SavePorts(port(a1, 80, core.StateFiltered)))
	must(t, s.SavePorts(port(a1, 81, core.StateFiltered)))
	must(t, s.SavePorts(port(a1, 81, core.StateOpen)))
	got = detail(t, s, a1).Ports
	if got[0].State != core.StateClosed || got[1].State != core.StateOpen {
		t.Fatalf("states: %+v", got)
	}
}

func TestDuplicateEvidenceOnlyMovesTime(t *testing.T) {
	s := newStore(t)
	e := ev(a1, core.KindSeen, "passive:arp")
	e.MAC, e.Name, e.Detail = "AA:BB:CC:00:00:01", "printer", "who-has"
	must(t, s.AddEvidence(false, e))
	later := e
	later.Time = t0.Add(time.Hour)
	must(t, s.AddEvidence(false, later))
	older := e
	older.Time = t0.Add(-time.Hour)
	must(t, s.AddEvidence(false, older))
	d := detail(t, s, a1)
	if len(d.Evidence) != 1 || !d.Evidence[0].Time.Equal(later.Time) || d.Evidence[0].MAC != "aa:bb:cc:00:00:01" {
		t.Fatalf("evidence: %+v", d.Evidence)
	}
	if !d.Host.FirstSeen.Equal(older.Time) || !d.Host.LastSeen.Equal(later.Time) {
		t.Fatalf("times: %v %v", d.Host.FirstSeen, d.Host.LastSeen)
	}
	other := e
	other.Detail = "is-at"
	must(t, s.AddEvidence(false, other))
	if n := len(detail(t, s, a1).Evidence); n != 2 {
		t.Fatalf("got %d rows", n)
	}
}

func TestLabelAndRevisionFollowWrites(t *testing.T) {
	s := newStore(t)
	last := summary(t, s).Revision
	grew := func(what string) {
		t.Helper()
		now := summary(t, s).Revision
		if now <= last {
			t.Errorf("%s: revision did not grow (%d then %d)", what, last, now)
		}
		last = now
	}
	label := func(want core.Label) {
		t.Helper()
		if got := detail(t, s, a1).Host.Label; got != want {
			t.Errorf("label %s, want %s", got, want)
		}
	}
	must(t, s.AddEvidence(false, ev(a1, core.KindRecorded, "dns:ptr")))
	grew("evidence")
	label(core.LabelRecordedSilent)
	must(t, s.SavePorts(port(a1, 22, core.StateOpen)))
	grew("port")
	label(core.LabelConfirmed)
	must(t, s.SetFlags(a1, []string{core.FlagAllPortsOpen}))
	grew("flags")
	label(core.LabelLikelyFalse)
	must(t, s.SetFlags(a1, nil))
	grew("flags cleared")
	label(core.LabelConfirmed)
	must(t, s.SetCoverage("sweep", core.CoverageDone, []netip.Addr{a1}))
	grew("coverage")
	must(t, s.SetStep(core.StepProgress{ID: "sweep", Status: "running"}))
	grew("step")
	must(t, s.Log("info", "x"))
	grew("event")
	must(t, s.SetPaused(true, "canary"))
	grew("pause")
	must(t, s.AddNote(a1, "sam", "x"))
	grew("note")
	must(t, s.SetMeta("acme", 1, nil, nil))
	grew("meta")
}

func TestPendingOmitsOnlyDone(t *testing.T) {
	s := newStore(t)
	a3 := netip.MustParseAddr("192.0.2.3")
	must(t, s.SetCoverage("sweep", core.CoverageDone, []netip.Addr{a1}))
	must(t, s.SetCoverage("sweep", core.CoverageUnproven, []netip.Addr{a2}))
	if got := pending(t, s, "sweep", a3, a1, a2); !slices.Equal(got, []netip.Addr{a3, a2}) {
		t.Fatalf("pending %v", got)
	}
	if got := pending(t, s, "ports:top100", a1); !slices.Equal(got, []netip.Addr{a1}) {
		t.Fatalf("pending other step %v", got)
	}
	must(t, s.SetCoverage("sweep", core.CoverageUnproven, []netip.Addr{a1}))
	if got := pending(t, s, "sweep", a1); len(got) != 1 {
		t.Fatalf("unproven did not replace done: %v", got)
	}
	if err := s.SetCoverage("sweep", "maybe", []netip.Addr{a1}); err == nil {
		t.Fatal("bad state accepted")
	}
}

func cover(t *testing.T, s *Store, a netip.Addr, steps ...string) {
	t.Helper()
	for _, step := range steps {
		must(t, s.SetCoverage(step, core.CoverageDone, []netip.Addr{a}))
	}
}

func TestNewMACDeletesCoverage(t *testing.T) {
	s := newStore(t)
	e := ev(a1, core.KindRecorded, "file:dhcp")
	e.MAC = "aa:bb:cc:00:00:01"
	must(t, s.AddEvidence(false, e))
	cover(t, s, a1, "sweep", "ports:top100")
	cover(t, s, a2, "sweep")

	again := e
	again.Source, again.MAC = "file:arp", "AA:BB:CC:00:00:01"
	must(t, s.AddEvidence(false, again))
	if len(pending(t, s, "sweep", a1)) != 0 || len(pending(t, s, "ports:top100", a1)) != 0 {
		t.Fatal("known MAC deleted coverage")
	}
	e.MAC = "aa:bb:cc:00:00:02"
	must(t, s.AddEvidence(false, e))
	if len(pending(t, s, "sweep", a1)) != 1 || len(pending(t, s, "ports:top100", a1)) != 1 {
		t.Fatal("new MAC kept coverage")
	}
	if len(pending(t, s, "sweep", a2)) != 0 {
		t.Fatal("other address lost coverage")
	}
}

func TestFirstSignOfLifeDeletesPortCoverage(t *testing.T) {
	for _, kind := range []core.Kind{core.KindAnswered, core.KindSeen} {
		s := newStore(t)
		must(t, s.AddEvidence(false, ev(a1, core.KindRecorded, "dns:ptr")))
		cover(t, s, a1, "sweep", "ports:top100", "ports:top1000")
		must(t, s.AddEvidence(false, ev(a1, kind, "first")))
		if len(pending(t, s, "ports:top100", a1)) != 1 || len(pending(t, s, "ports:top1000", a1)) != 1 {
			t.Fatalf("%s: port coverage kept", kind)
		}
		if len(pending(t, s, "sweep", a1)) != 0 {
			t.Fatalf("%s: sweep coverage deleted", kind)
		}
		cover(t, s, a1, "ports:top100")
		must(t, s.AddEvidence(false, ev(a1, core.KindAnswered, "second")))
		must(t, s.AddEvidence(false, ev(a1, core.KindSeen, "third")))
		if len(pending(t, s, "ports:top100", a1)) != 0 {
			t.Fatalf("%s: later evidence deleted coverage", kind)
		}
	}
}

func seed(t *testing.T, s *Store) {
	t.Helper()
	dc := ev(a1, core.KindAnswered, "nxc:smb")
	dc.Name, dc.MAC = "DC01.Corp.Local", "aa:bb:cc:00:00:01"
	must(t, s.AddEvidence(false, dc, ev(a1, core.KindRecorded, "ad:computer")))
	must(t, s.AddEvidence(false, ev(a2, core.KindRecorded, "file:dhcp"))) // recorded, silent
	a10 := netip.MustParseAddr("192.0.2.10")
	must(t, s.AddEvidence(false, ev(a10, core.KindSeen, "passive:arp"))) // seen, unrecorded
	must(t, s.AddEvidence(false, ev(a9, core.KindAnswered, "nmap:ping")))
	must(t, s.SetFlags(a9, []string{core.FlagAllPortsOpen}))
	must(t, s.AddEvidence(true, ev(netip.MustParseAddr("198.51.100.1"), core.KindRecorded, "ad:computer")))
	p := port(a1, 445, core.StateOpen)
	p.Service = "microsoft-ds"
	must(t, s.SavePorts(p, port(a1, 88, core.StateOpen), port(a1, 23, core.StateClosed),
		port(a9, 445, core.StateOpen), port(a10, 445, core.StateOpen)))
}

func TestOutOfScopeAndDefaultFilters(t *testing.T) {
	s := newStore(t)
	seed(t, s)
	out := netip.MustParseAddr("198.51.100.1")
	a10 := netip.MustParseAddr("192.0.2.10")

	in, err := s.Addresses()
	must(t, err)
	if !slices.Equal(in, []netip.Addr{a1, a2, a9, a10}) {
		t.Fatalf("addresses %v", in)
	}
	check := func(f core.HostFilter, total int, want ...netip.Addr) {
		t.Helper()
		hosts, n, err := s.Hosts(f)
		must(t, err)
		if n != total || !slices.Equal(addrsOf(hosts), want) {
			t.Errorf("%+v: total %d hosts %v, want %d %v", f, n, addrsOf(hosts), total, want)
		}
	}
	check(core.HostFilter{}, 3, a1, a2, a10) // numeric order, a9 hidden as likely false
	check(core.HostFilter{Label: core.LabelLikelyFalse}, 1, a9)
	check(core.HostFilter{OutOfScope: true}, 1, out)
	check(core.HostFilter{Mismatch: "recorded_silent"}, 1, a2)
	check(core.HostFilter{Mismatch: "seen_unrecorded"}, 1, a10)
	check(core.HostFilter{OpenPort: "445/tcp"}, 2, a1, a10)
	check(core.HostFilter{OpenPort: "45/tcp"}, 0)
	check(core.HostFilter{OpenPort: "23/tcp"}, 0)
	check(core.HostFilter{Query: "dc01.corp"}, 1, a1)
	check(core.HostFilter{Query: "CC:00:00:01"}, 1, a1)
	check(core.HostFilter{Query: "88/tcp"}, 1, a1)
	check(core.HostFilter{Query: "2.10"}, 1, a10)
	check(core.HostFilter{Query: "%"}, 0)
	check(core.HostFilter{Subnet: netip.MustParsePrefix("192.0.2.0/29")}, 2, a1, a2)
	check(core.HostFilter{Limit: 1, Offset: 1}, 3, a2)
	check(core.HostFilter{Offset: 5}, 3)
	if _, _, err := s.Hosts(core.HostFilter{Mismatch: "nonsense"}); err == nil {
		t.Error("unknown mismatch accepted")
	}

	hosts, _, err := s.Hosts(core.HostFilter{Query: "dc01"})
	must(t, err)
	h := hosts[0]
	if !h.Answered || h.Seen || !h.Recorded || h.Label != core.LabelConfirmed ||
		!slices.Equal(h.OpenPorts, []string{"88/tcp", "445/tcp"}) ||
		!slices.Equal(h.Sources, []string{"ad:computer", "nxc:smb"}) ||
		!slices.Equal(h.Names, []string{"DC01.Corp.Local"}) ||
		!slices.Equal(h.MACs, []string{"aa:bb:cc:00:00:01"}) || h.Flags == nil {
		t.Errorf("host %+v", h)
	}

	sum := summary(t, s)
	want := map[core.Label]int{core.LabelConfirmed: 2, core.LabelRecordedSilent: 1, core.LabelLikelyFalse: 1}
	if len(sum.Labels) != len(want) || sum.OutOfScope != 1 {
		t.Errorf("summary %+v", sum)
	}
	for k, v := range want {
		if sum.Labels[k] != v {
			t.Errorf("label %s: %d, want %d", k, sum.Labels[k], v)
		}
	}

	// Approval of a new range moves the address into scope.
	must(t, s.AddEvidence(false, ev(out, core.KindRecorded, "ad:computer")))
	check(core.HostFilter{OutOfScope: true}, 0)
}

func TestSilentPortResultsAreNotHosts(t *testing.T) {
	s := newStore(t)
	must(t, s.SavePorts(port(a1, 80, core.StateFiltered)))
	must(t, s.SetFlags(a2, nil))
	_, n, err := s.Hosts(core.HostFilter{})
	must(t, err)
	in, err := s.Addresses()
	must(t, err)
	if n != 0 || len(in) != 0 || len(summary(t, s).Labels) != 0 {
		t.Fatalf("silent address counted as host: %d %v", n, in)
	}
	if got := detail(t, s, a1).Ports; len(got) != 1 {
		t.Fatalf("port not kept: %+v", got)
	}
	_, err = s.HostDetail(a2)
	if !errors.Is(err, ErrNotFound) || !errors.Is(err, sql.ErrNoRows) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing host: %v", err)
	}
}

func TestServices(t *testing.T) {
	s := newStore(t)
	seed(t, s)
	got, err := s.Services()
	must(t, err)
	want := []core.Service{{Port: "445/tcp", Service: "microsoft-ds", Hosts: 2}, {Port: "88/tcp", Hosts: 1}}
	if !slices.Equal(got, want) {
		t.Fatalf("services %+v", got)
	}
}

func TestSubnets(t *testing.T) {
	s := newStore(t)
	n1, n2 := netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/64")
	must(t, s.SetMeta("acme", 260, []netip.Prefix{n2, n1}, []int{4, 256}))
	seed(t, s)
	subnets := func() []core.SubnetSummary {
		t.Helper()
		got, err := s.Subnets()
		must(t, err)
		return got
	}
	got := subnets()
	if len(got) != 2 || got[0].Prefix != n1 || got[1].Prefix != n2 || got[0].Total != 256 || got[1].Total != 4 {
		t.Fatalf("subnets %+v", got)
	}
	if got[0].Labels[core.LabelConfirmed] != 2 || got[0].Labels[core.LabelLikelyFalse] != 1 || got[0].Covered != 0 {
		t.Fatalf("subnet %+v", got[0])
	}
	cover(t, s, a1, "local", "sweep", "ports:top100", "smb")
	cover(t, s, a2, "sweep")
	if c := subnets()[0].Covered; c != 1 { // local and smb do not apply to every address
		t.Fatalf("covered %d, want 1", c)
	}
	must(t, s.SetStep(core.StepProgress{ID: "ports:top1000", Status: "running"}))
	if c := subnets()[0].Covered; c != 0 {
		t.Fatalf("covered %d, want 0 while a started step is missing", c)
	}
	cover(t, s, a1, "ports:top1000")
	if c := subnets()[0].Covered; c != 1 {
		t.Fatalf("covered %d, want 1", c)
	}
	must(t, s.SetCoverage("smb", core.CoverageUnproven, []netip.Addr{a1}))
	if c := subnets()[0].Covered; c != 0 {
		t.Fatalf("covered %d, want 0 with an unproven step", c)
	}
	sum := summary(t, s)
	if sum.Engagement != "acme" || sum.InScope != 260 {
		t.Fatalf("meta %+v", sum)
	}
	if err := s.SetMeta("acme", 1, []netip.Prefix{n1}, nil); err == nil {
		t.Fatal("mismatched totals accepted")
	}
}

func TestStepsEventsNotesPauseUsers(t *testing.T) {
	s := newStore(t)
	must(t, s.SetStep(core.StepProgress{ID: "sweep", Title: "Sweep", Order: 2, Status: "pending", Total: 10}))
	must(t, s.SetStep(core.StepProgress{ID: "dns", Title: "DNS", Order: 1, Status: "done"}))
	must(t, s.SetStep(core.StepProgress{ID: "sweep", Title: "Sweep", Order: 2, Status: "running", Total: 10, Done: 4, Found: 3, Note: "n"}))
	must(t, s.Log("info", "one"))
	must(t, s.Log("warn", "two"))
	must(t, s.Log("error", "three"))
	must(t, s.SetPaused(true, "canary failed"))

	sum := summary(t, s)
	if len(sum.Steps) != 2 || sum.Steps[0].ID != "dns" || sum.Steps[1].Done != 4 || sum.Steps[1].Found != 3 ||
		sum.Steps[1].Note != "n" || sum.Steps[1].UpdatedAt.IsZero() || !sum.Paused || sum.PauseNote != "canary failed" {
		t.Fatalf("summary %+v", sum)
	}
	if p, err := s.Paused(); err != nil || !p {
		t.Fatal("not paused", err)
	}
	all, err := s.Events(0, 0)
	must(t, err)
	if len(all) != 3 || all[0].Message != "one" {
		t.Fatalf("events %+v", all)
	}
	next, err := s.Events(all[0].ID, 1)
	must(t, err)
	if len(next) != 1 || next[0].Message != "two" || next[0].Level != "warn" {
		t.Fatalf("events after %+v", next)
	}

	must(t, s.AddNote(a1, "sam", "first"))
	must(t, s.AddNote(a1, "kim", "second"))
	notes, err := s.Notes(a1)
	must(t, err)
	if len(notes) != 2 || notes[0].User != "sam" || notes[1].Text != "second" || notes[0].Time.IsZero() {
		t.Fatalf("notes %+v", notes)
	}

	if _, _, ok, err := s.User("sam"); ok || err != nil {
		t.Fatal("unknown user", ok, err)
	}
	must(t, s.CreateUser("sam", "h1", "member"))
	must(t, s.CreateUser("sam", "h2", "admin"))
	hash, role, ok, err := s.User("sam")
	must(t, err)
	n, err := s.UserCount()
	must(t, err)
	if !ok || hash != "h2" || role != "admin" || n != 1 {
		t.Fatal(ok, hash, role, n)
	}
	must(t, s.Audit("sam", "login"))
}

func TestInputNormalisedAndRejected(t *testing.T) {
	s := newStore(t)
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	must(t, s.AddEvidence(false, ev(mapped, core.KindSeen, "x")))
	if d := detail(t, s, a1); d.Host.Addr != a1 {
		t.Fatalf("mapped address stored as %v", d.Host.Addr)
	}
	zoned := netip.MustParseAddr("fe80::1%eth0")
	must(t, s.AddEvidence(false, ev(zoned, core.KindSeen, "x")))
	hosts, _, err := s.Hosts(core.HostFilter{Subnet: netip.MustParsePrefix("fe80::/64")})
	must(t, err)
	if !slices.Equal(addrsOf(hosts), []netip.Addr{zoned}) {
		t.Fatalf("zoned %v", addrsOf(hosts))
	}
	// A bad item rejects the whole batch.
	if err := s.AddEvidence(false, ev(a2, core.KindSeen, "x"), ev(netip.Addr{}, core.KindSeen, "x")); err == nil {
		t.Fatal("invalid address accepted")
	}
	if _, err := s.HostDetail(a2); err == nil {
		t.Fatal("half a batch stored")
	}
	if err := s.AddEvidence(false, ev(a2, "guess", "x")); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if err := s.SavePorts(core.Port{Addr: a1, Proto: "tcp", Number: 70000, State: core.StateOpen}); err == nil {
		t.Fatal("bad port accepted")
	}
}

func TestReopenKeepsCoverage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "odd ?name#.db")
	s, err := Open(path)
	must(t, err)
	cover(t, s, a1, "sweep")
	seed(t, s)
	cover(t, s, a1, "sweep")
	must(t, s.Close())
	info, err := os.Stat(path)
	must(t, err)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode().Perm())
	}
	s = openAt(t, path)
	if len(pending(t, s, "sweep", a1)) != 0 {
		t.Fatal("coverage lost")
	}
	var mode string
	must(t, s.r.QueryRow("PRAGMA journal_mode").Scan(&mode))
	if mode != "wal" {
		t.Fatalf("journal mode %s", mode)
	}
}

func TestRefusesForeignDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	must(t, err)
	_, err = db.Exec("CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip TEXT)")
	must(t, err)
	must(t, db.Close())
	if s, err := Open(path); err == nil {
		s.Close()
		t.Fatal("opened another program's database")
	}
	if _, err := Open(""); err == nil {
		t.Fatal("empty path accepted")
	}
}

// Two Stores on one file stand in for the scanner and dashboard processes.
func TestTwoWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.db")
	var wg sync.WaitGroup
	for w := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := Open(path)
			if err != nil {
				t.Error(err)
				return
			}
			defer s.Close()
			for i := range 40 {
				a := netip.AddrFrom4([4]byte{10, 0, byte(w), byte(i)})
				if err := errors.Join(
					s.AddEvidence(false, ev(a, core.KindAnswered, "x")),
					s.SavePorts(port(a, 22, core.StateOpen)),
					s.AddNote(a, "u", "n"),
				); err != nil {
					t.Error(err)
					return
				}
				if _, _, err := s.Hosts(core.HostFilter{}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	s := openAt(t, path)
	if _, n, err := s.Hosts(core.HostFilter{}); err != nil || n != 80 {
		t.Fatal(n, err)
	}
}

// A run without UDP covers under its own step ids; a later run with UDP does
// the full work, and records both.
func TestCoveredWithUDPSkippedSteps(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addrs := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}
	if err := s.SetMeta("e", 2, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, []int{2}); err != nil {
		t.Fatal(err)
	}
	set := func(step, state string, a ...netip.Addr) {
		t.Helper()
		if err := s.SetCoverage(step, state, a); err != nil {
			t.Fatal(err)
		}
	}
	covered := func(want int) {
		t.Helper()
		nets, err := s.Subnets()
		if err != nil {
			t.Fatal(err)
		}
		if nets[0].Covered != want {
			t.Errorf("covered = %d, want %d", nets[0].Covered, want)
		}
	}
	set("sweep:noudp", core.CoverageDone, addrs...)
	set("ports:top100:noudp", core.CoverageDone, addrs[0])
	covered(1)
	// A run with UDP has started: the address done only without UDP is not covered.
	set("sweep", core.CoverageDone, addrs[1])
	set("sweep:noudp", core.CoverageDone, addrs[1])
	covered(0)
	set("ports:top100", core.CoverageDone, addrs[1])
	set("ports:top100:noudp", core.CoverageDone, addrs[1])
	covered(1)
}

// A step interrupted before its first group is set back to pending. The map
// must not call addresses covered then.
func TestSubnetsCountsPendingSteps(t *testing.T) {
	for _, status := range []string{"pending", "failed"} {
		s := newStore(t)
		must(t, s.SetMeta("acme", 256, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, []int{256}))
		seed(t, s)
		cover(t, s, a1, "sweep")
		must(t, s.SetStep(core.StepProgress{ID: "ports:top100", Status: status}))
		got, err := s.Subnets()
		must(t, err)
		if got[0].Covered != 0 {
			t.Errorf("%s step: covered %d", status, got[0].Covered)
		}
	}
}

// Done coverage holds only for what was sent, and gathers what later runs send.
func TestCoverageProof(t *testing.T) {
	s := newStore(t)
	must(t, s.SetCoverage("ports:top100|tcp:22,80-90 udp:53", core.CoverageDone, []netip.Addr{a1}))
	left := func(step string) bool { return len(pending(t, s, step, a1)) == 1 }
	for _, held := range []string{"ports:top100", "ports:top100|tcp:80,85", "ports:top100|udp:53 tcp:22"} {
		if left(held) {
			t.Errorf("%s pending", held)
		}
	}
	for _, missing := range []string{"ports:top100|tcp:23", "ports:top100|udp:161", "ports:top100|E"} {
		if !left(missing) {
			t.Errorf("%s not pending", missing)
		}
	}
	must(t, s.SetCoverage("ports:top100|tcp:23 E", core.CoverageDone, []netip.Addr{a1}))
	if left("ports:top100|tcp:22-23,80-90 udp:53 E") {
		t.Error("earlier proof lost")
	}
	// A run that proved nothing leaves no proof behind.
	must(t, s.SetCoverage("ports:top100", core.CoverageUnproven, []netip.Addr{a1}))
	must(t, s.SetCoverage("ports:top100|tcp:23", core.CoverageDone, []netip.Addr{a1}))
	if !left("ports:top100|tcp:22") {
		t.Error("voided proof kept")
	}
}

func TestOpenUpgradesCoverageWithoutProofs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path)
	must(t, err)
	cover(t, s, a1, "ports:top100")
	_, err = s.w.Exec(downgradeFrom4 + "ALTER TABLE coverage DROP COLUMN proof; ALTER TABLE coverage DROP COLUMN silent; PRAGMA user_version = 1")
	must(t, err)
	must(t, s.Close())
	s, err = Open(path)
	must(t, err)
	defer s.Close()
	if len(pending(t, s, "ports:top100", a1)) != 0 || len(pending(t, s, "ports:top100|tcp:22", a1)) != 1 {
		t.Error("old coverage proves ports it does not name")
	}
}

// Slices of a step add up: it is done when all of it is proven, unverified when
// all of it was sent, and partial until then.
func TestProofAddsUp(t *testing.T) {
	s := newStore(t)
	const step, need = "ports:top100", "tcp:22,80,443 udp:53"
	add := func(sent string, vouched bool, also ...string) {
		t.Helper()
		must(t, s.AddProof(step, need, sent, vouched, []netip.Addr{a1}, also...))
	}
	state := func(done, unverified bool) {
		t.Helper()
		isDone := len(pending(t, s, step+"|"+need, a1)) == 0
		silent, err := s.Unverified(step+"|"+need, []netip.Addr{a1})
		must(t, err)
		if isDone != done || (len(silent) == 1) != unverified {
			t.Errorf("done %v, unverified %v", isDone, len(silent) == 1)
		}
	}
	add("tcp:22", true)
	add("tcp:80", false)
	state(false, false)
	// Marking a failed slice, or a stale proof, keeps what was sent.
	must(t, s.SetCoverage(step, core.CoveragePartial, []netip.Addr{a1}))
	proven, silent, err := s.Sent([]string{step}, []netip.Addr{a1, a2})
	must(t, err)
	if !slices.Equal(proven, []string{"tcp:22", ""}) || !slices.Equal(silent, []string{"tcp:80", ""}) {
		t.Errorf("proven %q, silent %q", proven, silent)
	}
	// What a run without UDP proved counts.
	must(t, s.AddProof(step+":noudp", "tcp:443", "tcp:443", true, []netip.Addr{a1}))
	add("udp:53", true, step+":noudp")
	state(false, true)
	add("tcp:80", true)
	state(true, false)
	add("tcp:80", false) // silence sent again never takes a proof away
	state(true, false)
}

// A database of version 2 kept unvouched silence in the proof column.
func TestOpenUpgradesUnverifiedCoverage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path)
	must(t, err)
	must(t, s.SetCoverage("sweep|E S:22", core.CoverageDone, []netip.Addr{a1}))
	_, err = s.w.Exec(downgradeFrom4+`ALTER TABLE coverage DROP COLUMN silent;
		INSERT INTO coverage (step, addr, key, state, proof) VALUES ('sweep', ?, x'', 'unverified', 'E S:22');
		PRAGMA user_version = 2`, a2.String())
	must(t, err)
	must(t, s.Close())
	s, err = Open(path)
	must(t, err)
	defer s.Close()
	if len(pending(t, s, "sweep|E S:22", a1)) != 0 || len(pending(t, s, "sweep|E S:22", a2)) != 1 {
		t.Error("wrong proofs after upgrade")
	}
	silent, err := s.Unverified("sweep|E S:22", []netip.Addr{a1, a2})
	must(t, err)
	proven, sent, err := s.Sent([]string{"sweep"}, []netip.Addr{a2})
	must(t, err)
	if !slices.Equal(silent, []netip.Addr{a2}) || proven[0] != "" || sent[0] != "E S:22" {
		t.Errorf("unverified %v, proven %q, silent %q", silent, proven, sent)
	}
}

// downgradeFrom4 takes away what version 4 added.
const downgradeFrom4 = `DROP TABLE activity;
	ALTER TABLE hosts DROP COLUMN provisional; ALTER TABLE hosts DROP COLUMN provisional_ports;
	ALTER TABLE ports DROP COLUMN provisional; ALTER TABLE meta DROP COLUMN pulse;
`

// A database of the version before this one opens with everything in it, and
// takes what this one stores.
func TestOpenUpgradesVersion3(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path)
	must(t, err)
	cover(t, s, a1, "ports:top100")
	must(t, s.SavePorts(core.Port{Addr: a1, Proto: "tcp", Number: 22, State: core.StateOpen, Time: time.Now()}))
	_, err = s.w.Exec(downgradeFrom4 + "PRAGMA user_version = 3")
	must(t, err)
	must(t, s.Close())
	s, err = Open(path)
	must(t, err)
	defer s.Close()
	d, err := s.HostDetail(a1)
	must(t, err)
	if len(pending(t, s, "ports:top100", a1)) != 0 || len(d.Ports) != 1 || d.Ports[0].Provisional || d.Host.Provisional {
		t.Errorf("after upgrade: %+v", d)
	}
	must(t, s.SavePorts(core.Port{Addr: a1, Proto: "tcp", Number: 80, State: core.StateOpen, Provisional: true}))
	must(t, s.SetActivity("ports:top100", &core.Activity{Sent: 1}))
	d, err = s.HostDetail(a1)
	must(t, err)
	if !slices.Equal(d.Host.ProvisionalPorts, []string{"80/tcp"}) {
		t.Errorf("provisional ports %v", d.Host.ProvisionalPorts)
	}
}

func TestProvisionalUntilAResultConfirms(t *testing.T) {
	s := newStore(t)
	port := func(provisional bool, state, reason string) {
		t.Helper()
		must(t, s.SavePorts(core.Port{Addr: a1, Proto: "tcp", Number: 445, State: state, Reason: reason, Provisional: provisional}))
	}
	host := func() core.Host {
		t.Helper()
		d, err := s.HostDetail(a1)
		must(t, err)
		return d.Host
	}
	must(t, s.AddEvidence(false, core.Evidence{Addr: a1, Source: core.SourceLive, Kind: core.KindAnswered, Detail: "reply"}))
	port(true, core.StateOpen, "")
	if h := host(); !h.Provisional || !slices.Equal(h.ProvisionalPorts, []string{"445/tcp"}) || h.Label != core.LabelConfirmed {
		t.Errorf("live only: %+v", h)
	}
	port(false, core.StateOpen, "syn-ack")
	if h := host(); h.Provisional || len(h.ProvisionalPorts) != 0 {
		t.Errorf("confirmed: %+v", h)
	}
	// A later run printing it again does not put the confirmation in doubt.
	port(true, core.StateOpen, "")
	if h := host(); h.Provisional || len(h.ProvisionalPorts) != 0 {
		t.Errorf("printed again: %+v", h)
	}
	// A result confirms a host that was only heard, by its evidence.
	must(t, s.AddEvidence(false, core.Evidence{Addr: a2, Source: core.SourceLive, Kind: core.KindAnswered, Detail: "reply"}))
	must(t, s.AddEvidence(false, core.Evidence{Addr: a2, Source: "nmap:ping", Kind: core.KindAnswered, Detail: "echo-reply"}))
	d, err := s.HostDetail(a2)
	must(t, err)
	if d.Host.Provisional {
		t.Errorf("confirmed by evidence: %+v", d.Host)
	}
}

// Activity moves the pulse and shows only while its step runs. Writes by
// another handle on the file, as another process has, are seen.
func TestActivityAndVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.db")
	s, err := Open(path)
	must(t, err)
	defer s.Close()
	reader, err := Open(path)
	must(t, err)
	defer reader.Close()
	version := func() core.Version {
		t.Helper()
		v, err := reader.Version()
		must(t, err)
		return v
	}
	activity := func() *core.Activity {
		t.Helper()
		sum, err := reader.Summary()
		must(t, err)
		return sum.Steps[0].Activity
	}
	step := core.StepProgress{ID: "sweep", Title: "Sweep", Status: "running"}
	must(t, s.SetStep(step))
	before := version()
	must(t, s.SetActivity("sweep", &core.Activity{Sent: 40, Rate: 12.5}))
	after := version()
	if after.Revision != before.Revision || after.Pulse <= before.Pulse {
		t.Errorf("version %+v after %+v", after, before)
	}
	if a := activity(); a == nil || a.Sent != 40 || a.Rate != 12.5 {
		t.Errorf("activity %+v", a)
	}
	step.Status = "done"
	must(t, s.SetStep(step))
	if a := activity(); a != nil {
		t.Errorf("activity of a step that is done: %+v", a)
	}
	must(t, s.SetActivity("", nil))
	last := version()
	must(t, s.SetActivity("sweep", nil)) // nothing left to remove
	if last.Pulse <= after.Pulse || version() != last {
		t.Errorf("versions %+v, %+v", after, last)
	}
}

// A database an earlier build wrote has no table for identified ports: opening
// it adds one and changes nothing else.
func TestVersionsOfADatabaseWrittenWithoutThem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("10.0.0.1")
	port := core.Port{Addr: a, Proto: "tcp", Number: 445, State: core.StateOpen, Service: "microsoft-ds"}
	if err := s.SavePorts(port, core.Port{Addr: a, Proto: "udp", Number: 53, State: core.StateOpen, Provisional: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.Exec("DROP TABLE versions"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pending, _, identified, err := s.Unidentified(100)
	if err != nil || identified != 0 || len(pending) != 1 || pending[0].Number != 445 {
		t.Fatalf("pending %+v, %d identified, %v", pending, identified, err)
	}
	port.Service, port.Product, port.Version = "", "Samba", "4.1"
	port.Scripts = []core.Script{{ID: "smb2-time", Output: "now"}}
	if err := s.SaveVersions(port); err != nil {
		t.Fatal(err)
	}
	// A later port scan's guess replaces nothing that was identified.
	if err := s.SavePorts(core.Port{Addr: a, Proto: "tcp", Number: 445, State: core.StateOpen, Service: "guess"}); err != nil {
		t.Fatal(err)
	}
	d, err := s.HostDetail(a)
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Ports[0]; got.Product != "Samba" || got.Version != "4.1" || got.Service != "guess" || len(got.Scripts) != 1 {
		t.Errorf("port %+v", got)
	}
	if pending, _, identified, err = s.Unidentified(100); err != nil || len(pending) != 0 || identified != 1 {
		t.Errorf("pending %+v, %d identified, %v", pending, identified, err)
	}
}
