package discover

// What a running step is doing is measured, not predicted: the packets nmap
// prints as it sends them, the processes running, and the clock.

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
)

const (
	activityEvery = time.Second      // between writes while a slice runs
	rateWindow    = 15 * time.Second // the packet rate is that of about this long
	rateAfter     = time.Second      // and is not given from less than this
	// An address that stays silent is sent each probe again, and one that
	// answers is not, so a slice takes between these many packets a probe.
	sendsLeast, sendsMost = 1.0, 3.0
	sendsSilent           = 2.0 // assumed until a slice has been measured
)

// meter is what is measured of one step. packet, port and process are called
// while nmap runs.
type meter struct {
	sent, open atomic.Int64 // in the slice under way
	running    atomic.Int64

	mu      sync.Mutex
	since   time.Time
	now     core.Activity // the slice under way
	planned int64         // probes the slice sends, once each
	later   int64         // probes of the slices that follow it in this pass
	samples []sample
	// Of the slices this run has finished: what they planned and what it took.
	donePlanned, doneSent int64
}

type sample struct {
	at   time.Time
	sent int64
}

func (m *meter) packet()       { m.sent.Add(1) }
func (m *meter) port()         { m.open.Add(1) }
func (m *meter) process(d int) { m.running.Add(int64(d)) }

// planned counts the probes batches send, each to each address once.
func (e *Engine) planned(s *scanStep, batches []*batch) (n int64) {
	for _, b := range batches {
		each := weigh(b.probes)
		switch {
		case s.kind == kindLocal:
			each = 1
		case e.controlled(s, b.class, b.probes):
			each += controlCount
		}
		n += int64(each) * int64(len(b.addrs))
	}
	return n
}

// slice starts measuring slice k of cut, of which sl is what is left to send.
func (m *meter) slice(e *Engine, s *scanStep, k int, cut [][]*batch, sl []*batch) {
	addresses, probes := 0, 0
	for _, b := range sl {
		addresses += len(b.addrs)
		probes = max(probes, len(b.probes))
	}
	var later int64
	for _, next := range cut[k+1:] {
		later += e.planned(s, next)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.since = time.Now()
	m.now = core.Activity{Since: m.since, Slice: k + 1, Slices: len(cut), Addresses: addresses, Probes: probes}
	m.planned, m.later = e.planned(s, sl), later
	m.sent.Store(0)
	m.open.Store(0)
	m.samples = []sample{{m.since, 0}}
}

// read is the activity as it stands at now.
func (m *meter) read(now time.Time) core.Activity {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.now
	a.UpdatedAt = now
	a.Processes = int(m.running.Load())
	a.Open = int(m.open.Load())
	a.Sent = m.sent.Load()

	m.samples = append(m.samples, sample{now, a.Sent})
	for len(m.samples) > 2 && now.Sub(m.samples[1].at) >= rateWindow {
		m.samples = m.samples[1:]
	}
	first := m.samples[0]
	if took := now.Sub(first.at); took >= rateAfter && a.Sent > first.sent {
		a.Rate = float64(a.Sent-first.sent) / took.Seconds()
	}

	sends := sendsSilent
	if m.donePlanned > 0 {
		sends = min(sendsMost, max(sendsLeast, float64(m.doneSent)/float64(m.donePlanned)))
	}
	a.Expected = max(a.Sent, int64(sends*float64(m.planned)))
	if a.Rate > 0 {
		left := float64(a.Expected-a.Sent) + sends*float64(m.later)
		a.Remaining = int64(left/a.Rate + 0.5)
	}
	return a
}

// finished adds the slice under way to what has been measured.
func (m *meter) finished() {
	m.mu.Lock()
	defer m.mu.Unlock()
	// A runner that reports no packets has measured nothing.
	if sent := m.sent.Load(); sent > 0 {
		m.donePlanned += m.planned
		m.doneSent += sent
	}
}

// publish writes the step's activity while its slice runs, until the returned
// function removes it.
func (e *Engine) publish(p *progress) (stop func()) {
	write := func() {
		a := p.meter.read(time.Now())
		e.check(e.store.SetActivity(p.s.id, &a))
	}
	write()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(activityEvery)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				write()
			}
		}
	}()
	return func() {
		close(done)
		wg.Wait()
		p.meter.finished()
		e.check(e.store.SetActivity(p.s.id, nil))
	}
}
