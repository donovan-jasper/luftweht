package discover

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/nmapx"
)

// soon waits for what another goroutine is about to write.
func soon(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
	}
}

// A reply is stored while its nmap run is still going, marked as provisional,
// and covers nothing. The run's result confirms it.
func TestAReplyIsStoredAtOnceAndConfirmedByTheResult(t *testing.T) {
	a := addr("10.0.0.2")
	f := newFixture(t, map[netip.Addr]*machine{a: {}})
	seen := false
	f.w.during = func(_ context.Context, job nmapx.Job) error {
		if !has(job.Args, "-sn") || seen {
			return nil
		}
		seen = true
		job.OnReply(a)
		job.OnReply(addr("10.9.9.9")) // out of scope
		soon(t, "the host appears", func() bool {
			_, err := f.store.HostDetail(a)
			return err == nil
		})
		if d := f.detail("10.0.0.2"); !d.Host.Provisional || !d.Host.Answered || d.Evidence[0].Source != core.SourceLive {
			t.Errorf("during the run: %+v", d)
		}
		if f.done("sweep", "10.0.0.2") {
			t.Error("covered by a reply alone")
		}
		if _, err := f.store.HostDetail(addr("10.9.9.9")); err == nil {
			t.Error("an address outside the scope was stored")
		}
		soon(t, "the step counts it", func() bool { return f.step("sweep").Found == 1 })
		return nil
	}
	f.run(base())
	if !seen {
		t.Fatal("no sweep ran")
	}
	if d := f.detail("10.0.0.2"); d.Host.Provisional {
		t.Errorf("after the run: %+v", d.Host)
	}
}

// What was only read while nmap ran stays provisional when the run is stopped,
// and the address is still to be scanned.
func TestAnInterruptedRunLeavesProvisionalResultsUnproven(t *testing.T) {
	a := addr("10.0.0.2")
	f := newFixture(t, map[netip.Addr]*machine{a: {tcp: []int{445}}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.w.during = func(ctx context.Context, job nmapx.Job) error {
		job.OnReply(a)
		cancel()
		return errors.New("killed")
	}
	// The fake reports a finished result even so; drop it, as a killed nmap does.
	f.sys.Runner = killed{f.w}
	if err := f.engine(base()).Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run: %v", err)
	}
	d := f.detail("10.0.0.2")
	if !d.Host.Provisional {
		t.Errorf("host %+v", d.Host)
	}
	if f.done("sweep", "10.0.0.2") || f.done("ports:top100", "10.0.0.2") {
		t.Error("covered by a reply alone")
	}
	sum, err := f.store.Summary()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sum.Steps {
		if s.Activity != nil {
			t.Errorf("%s still shows activity", s.ID)
		}
	}
}

// killed is a runner whose nmap dies before it writes a result.
type killed struct{ w *world }

func (k killed) Run(ctx context.Context, job nmapx.Job, onOpen func(core.Port)) (nmapx.Result, error) {
	_, err := k.w.Run(ctx, job, nil)
	return nmapx.Result{}, err
}

// An open port nmap prints is provisional until the result has it.
func TestALiveOpenPortIsProvisional(t *testing.T) {
	a := addr("10.0.0.2")
	f := newFixture(t, map[netip.Addr]*machine{a: {tcp: []int{445}}})
	checked := false
	f.w.during = func(_ context.Context, job nmapx.Job) error {
		if tp, _ := jobPorts(job); has(job.Args, "-sn") || checked || !slices.Contains(tp, 445) {
			return nil
		}
		checked = true
		soon(t, "the port appears", func() bool {
			d, err := f.store.HostDetail(a)
			return err == nil && slices.Contains(d.Host.OpenPorts, "445/tcp")
		})
		if d := f.detail("10.0.0.2"); !slices.Equal(d.Host.ProvisionalPorts, []string{"445/tcp"}) {
			t.Errorf("during the run: %+v", d.Host)
		}
		return nil
	}
	f.run(base())
	if d := f.detail("10.0.0.2"); !checked || len(d.Host.ProvisionalPorts) != 0 {
		t.Errorf("checked %v, after the run: %+v", checked, d.Host)
	}
}

// A running step says what is in flight and what has been measured of it, and
// says nothing once it is over.
func TestARunningStepShowsMeasuredActivity(t *testing.T) {
	f := newFixture(t, nil)
	var got core.Activity
	f.w.during = func(_ context.Context, job nmapx.Job) error {
		if !has(job.Args, "-sn") || got.Sent > 0 {
			return nil
		}
		for range 300 {
			job.OnSent()
		}
		soon(t, "a rate is measured", func() bool {
			a := f.step("sweep").Activity
			if a == nil || a.Rate == 0 {
				return false
			}
			got = *a
			return true
		})
		return nil
	}
	c := base()
	c.Known = []string{"10.0.0.1:80"}
	f.run(c)
	if got.Sent != 300 || got.Addresses != 8 || got.Probes < 20 || got.Processes < 1 || got.Slice != 1 || got.Slices != 1 {
		t.Errorf("activity %+v", got)
	}
	if got.Expected < 300 || got.Rate <= 0 || got.Rate > 300 || got.Since.IsZero() || got.UpdatedAt.Before(got.Since) {
		t.Errorf("measurements %+v", got)
	}
	sum, err := f.store.Summary()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sum.Steps {
		if s.Activity != nil {
			t.Errorf("%s still shows activity", s.ID)
		}
	}
}

func TestMeasuredRateAndRemaining(t *testing.T) {
	var m meter
	start := time.Now()
	m.planned, m.later, m.samples = 1000, 500, []sample{{start, 0}}
	if a := m.read(start); a.Rate != 0 || a.Remaining != 0 || a.Expected != 2000 {
		t.Errorf("unmeasured: %+v", a)
	}
	m.sent.Store(400)
	// 400 packets in 4s, and 1600 of this slice and 1000 of later ones to go.
	if a := m.read(start.Add(4 * time.Second)); a.Rate != 100 || a.Remaining != 26 {
		t.Errorf("measured: %+v", a)
	}
	// A minute on, the rate is that of the last while, not of the whole slice.
	m.sent.Store(1000)
	m.read(start.Add(60 * time.Second))
	m.sent.Store(1100)
	if a := m.read(start.Add(80 * time.Second)); a.Rate != 5 {
		t.Errorf("rate %v, want that since the sample 20s before", a.Rate)
	}
	// What a slice took says how many packets a probe is.
	m.finished()
	m.sent.Store(0)
	m.planned, m.later = 100, 0
	if a := m.read(start.Add(81 * time.Second)); a.Expected != 110 {
		t.Errorf("expected %d packets, want 110", a.Expected)
	}
}

// A reply read while nmap ran is the one its result holds: it is no second sign
// of life that would clear a doubt.
func TestLiveEvidenceDoesNotHideADoubt(t *testing.T) {
	a := addr("10.0.0.2")
	f := newFixture(t, map[netip.Addr]*machine{a: {resets: true, quiet: true}})
	f.w.during = func(_ context.Context, job nmapx.Job) error {
		if has(job.Args, "-sn") && slices.Contains(job.Targets, a) {
			job.OnReply(a)
		}
		return nil
	}
	f.run(base())
	d := f.detail("10.0.0.2")
	if !slices.Contains(d.Host.Flags, core.FlagResetOnlyAnswer) || d.Host.Provisional {
		var ev []string
		for _, e := range d.Evidence {
			ev = append(ev, e.Source+" "+e.Detail)
		}
		t.Errorf("flags %v, evidence %s", d.Host.Flags, strings.Join(ev, "; "))
	}
}
