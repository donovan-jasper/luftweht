package discover

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/nmapx"
)

const (
	skippedUDP   = ":noudp" // ends the id of a step run without UDP
	controlCount = 3
	arpRate      = 10 // ARP requests a second
	carefulWait  = 400 * time.Millisecond
	carefulDelay = "400ms"
)

type stepKind int

const (
	kindLocal stepKind = iota // ARP and neighbor discovery
	kindSweep                 // discovery probes over IP
	kindPorts
)

type scanStep struct {
	id, title string
	order     int
	kind      stepKind
	udp       bool // UDP is part of this run
	tcp, udps []int
	controls  bool
	approved  bool // scans the approved OT ports
}

func (e *Engine) localStep() *scanStep {
	return &scanStep{id: "local", title: "Local segments", order: 5, kind: kindLocal}
}

// scanSteps are the steps that apply to every address.
func (e *Engine) scanSteps() []*scanStep {
	steps := []*scanStep{
		{id: "sweep", title: "Sweep", order: 6, kind: kindSweep},
		{id: "ports:top100", title: "Top 100 ports", order: 7, kind: kindPorts, tcp: e.top100TCP, udps: e.top100UDP, controls: true, approved: true},
		{id: "ports:top1000", title: "Top 1000 ports", order: 8, kind: kindPorts, tcp: e.top1000TCP, udps: e.top1000UDP},
	}
	for _, s := range steps {
		s.udp = !e.cfg.NoUDP
		if !s.udp {
			s.id += skippedUDP
		}
	}
	return steps
}

// class is what addresses must share to be probed by one nmap process.
type class struct{ attached, careful, ot, v6 bool }

func (e *Engine) classOf(a netip.Addr) class {
	_, attached := e.attached(a)
	return class{attached: attached, careful: e.scope.Careful(a), ot: e.scope.OT(a), v6: a.Is6()}
}

// ports returns the ports one job of a port step probes. In an OT range the
// approved list is the whole scan, done by the first port step.
func (e *Engine) ports(s *scanStep, c class) (tcpPorts, udpPorts []int) {
	tcpPorts, udpPorts = s.tcp, s.udps
	if c.ot {
		tcpPorts, udpPorts = nil, nil
		if s.approved {
			tcpPorts = sorted(e.otPorts[tcp])
			if s.udp {
				udpPorts = sorted(e.otPorts[udp])
			}
		}
	}
	return without(tcpPorts, e.excludedPorts[tcp]), without(udpPorts, e.excludedPorts[udp])
}

// need says what a step now sends to a class of address, in the form the store
// keeps as proof. Coverage that lacks any of it is pending again.
func (e *Engine) need(s *scanStep, c class) string { return encode(e.probesOf(s, c)) }

// byNeed groups addresses by what the step now sends to them.
func (e *Engine) byNeed(s *scanStep, addrs []netip.Addr) map[string][]netip.Addr {
	needs := map[class]string{}
	out := map[string][]netip.Addr{}
	for _, a := range addrs {
		c := e.classOf(a)
		need, ok := needs[c]
		if !ok {
			need = e.need(s, c)
			needs[c] = need
		}
		out[need] = append(out[need], a)
	}
	return out
}

// proofStep names a step's coverage together with its proof.
func proofStep(id, need string) string {
	if need == "" {
		return id
	}
	return id + "|" + need
}

// pending returns those of addrs, in order, that the step has not proven for
// everything it would now send them.
func (e *Engine) pending(s *scanStep, addrs []netip.Addr) ([]netip.Addr, error) {
	return e.byProof(s, addrs, e.store.Pending)
}

// unverified returns those of addrs, in order, that were sent everything the
// step would now send and whose silence nothing vouched for.
func (e *Engine) unverified(s *scanStep, addrs []netip.Addr) ([]netip.Addr, error) {
	return e.byProof(s, addrs, e.store.Unverified)
}

// unprobed returns those of addrs, in order, that are pending and not merely
// unverified.
func (e *Engine) unprobed(s *scanStep, addrs []netip.Addr) ([]netip.Addr, error) {
	pending, err := e.pending(s, addrs)
	if err != nil {
		return nil, err
	}
	silent, err := e.unverified(s, pending)
	if err != nil {
		return nil, err
	}
	sent := map[netip.Addr]bool{}
	for _, a := range silent {
		sent[a] = true
	}
	return slices.DeleteFunc(pending, func(a netip.Addr) bool { return sent[a] }), nil
}

// byProof asks the store about each group of addresses with the same proof.
func (e *Engine) byProof(s *scanStep, addrs []netip.Addr, ask func(string, []netip.Addr) ([]netip.Addr, error)) ([]netip.Addr, error) {
	left := map[netip.Addr]bool{}
	for need, group := range e.byNeed(s, addrs) {
		some, err := ask(proofStep(s.id, need), group)
		if err != nil {
			return nil, fmt.Errorf("database: %w", err)
		}
		for _, a := range some {
			left[a] = true
		}
	}
	var out []netip.Addr
	for _, a := range addrs {
		if left[a] {
			out = append(out, a)
		}
	}
	return out, nil
}

// jobArgs returns the nmap arguments for a group of hosts addresses that are
// owed probes, or nil if there is nothing to send them. rate 0 means no ceiling.
func (e *Engine) jobArgs(s *scanStep, c class, probes []probe, controls []int, rate, hosts int) []string {
	var args []string
	switch s.kind {
	case kindLocal:
		args = []string{"-sn", "-n", "-v", "-PR"}
		rate = arpRate
	case kindSweep:
		if len(probes) == 0 {
			return nil
		}
		args = []string{"-sn", "-n", "-v"}
		// An OT address gets an echo request and SYNs to approved ports only.
		for _, kind := range []string{"E", "P", "M", "S", "A", "U", "Y", "O"} {
			ports := portsOf(probes, kind)
			switch {
			case len(ports) == 0:
			case ports[0] == 0:
				args = append(args, "-P"+kind)
			default:
				args = append(args, "-P"+kind+joinPorts(ports))
			}
		}
	case kindPorts:
		tcpPorts, udpPorts := portsOf(probes, tcp), portsOf(probes, udp)
		args = []string{"-Pn", "-n", "-v"}
		var spec []string
		if len(tcpPorts) > 0 {
			args = append(args, "-sS")
			spec = append(spec, joinPorts(append(tcpPorts, controls...)))
		}
		if len(udpPorts) > 0 {
			args = append(args, "-sU")
			spec = append(spec, joinPorts(udpPorts))
		}
		if len(spec) == 0 {
			return nil
		}
		if len(spec) == 2 {
			spec[0], spec[1] = "T:"+spec[0], "U:"+spec[1]
		}
		args = append(args, "--reason", "-p", strings.Join(spec, ","))
	}
	args = append(args, "--max-retries", "2", "-T3")
	if c.careful {
		args = append(args, "--scan-delay", carefulDelay)
	}
	if rate > 0 {
		args = append(args, "--max-rate", strconv.Itoa(rate))
	}
	// nmap works at least this many targets together, so that none waits for
	// another to finish.
	if hosts > 1 {
		args = append(args, "--min-hostgroup", strconv.Itoa(hosts))
	}
	return args
}

// arpAnswered reports whether an address on a link has shown its MAC.
func (e *Engine) arpAnswered(a netip.Addr) (bool, error) {
	d, err := e.store.HostDetail(a)
	if err != nil {
		if isNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("database: %w", err)
	}
	return slices.ContainsFunc(d.Evidence, func(x core.Evidence) bool {
		return x.Source == "neighbor" || x.Source == "passive:arp" ||
			strings.HasPrefix(x.Detail, "arp-response") || strings.HasPrefix(x.Detail, "nd-response")
	}), nil
}

// skips counts the addresses a step leaves alone, and why.
type skips struct{ own, noARP, ot int }

// sort splits addresses into those a step can scan now and those it cannot.
func (e *Engine) sort(s *scanStep, addrs []netip.Addr) (scan map[class][]netip.Addr, skipped skips, err error) {
	scan = map[class][]netip.Addr{}
	for _, a := range addrs {
		c := e.classOf(a)
		switch {
		case e.own[a]:
			skipped.own++
			continue
		case s.kind == kindLocal && !c.attached, s.kind == kindSweep && c.attached:
			continue // the other of the two steps covers it
		case s.kind == kindPorts && c.attached:
			ok, err := e.arpAnswered(a)
			if err != nil {
				return nil, skipped, err
			}
			if !ok {
				skipped.noARP++
				continue
			}
		}
		if s.kind == kindPorts && c.ot && len(e.otPorts) == 0 {
			skipped.ot++
			continue
		}
		scan[c] = append(scan[c], a)
	}
	return scan, skipped, nil
}

// progress is the dashboard row of a step and what has been counted for it.
type progress struct {
	e           *Engine
	s           *scanStep
	mu          sync.Mutex
	total, done int
	found       map[netip.Addr]bool // addresses this step got an answer from
	unverified  int                 // addresses whose silence no canary vouched for
	noARP, ot   int                 // addresses left alone, and why
	own         bool
	now         string // the slice under way
	closed      bool   // finish has written it, and nothing has started since

	meter meter // what is measured of the slice under way
}

func (p *progress) write(status string, extra ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var notes []string
	if p.s.kind != kindLocal && !p.s.udp {
		notes = append(notes, "UDP skipped (--no-udp)")
	}
	if p.noARP > 0 {
		notes = append(notes, fmt.Sprintf("no ARP reply from %s, so no port scan", count(p.noARP, "attached address")))
	}
	if p.ot > 0 {
		notes = append(notes, fmt.Sprintf("%s in OT ranges not port scanned: no approved ports (--ot-ports)", count(p.ot, "address")))
	}
	if p.s.kind == kindPorts && !p.s.approved && len(p.e.otPorts) > 0 {
		if n := p.e.countOT(); n > 0 {
			notes = append(notes, fmt.Sprintf("%s in OT ranges: the approved ports only, none of these", count(n, "address")))
		}
	}
	if p.own {
		notes = append(notes, "this machine is not probed")
	}
	if p.unverified > 0 {
		notes = append(notes, unverifiedNote(p.unverified))
	}
	if status == "running" && p.now != "" {
		notes = append(notes, p.now)
	}
	notes = append(notes, extra...)
	p.closed = status == "done" || status == "failed"
	p.e.setStep(p.s.id, p.s.title, p.s.order, status, strings.Join(notes, "; "), p.total, p.done, len(p.found))
}

func unverifiedNote(n int) string {
	return fmt.Sprintf("no canary for %s: silence there is unverified", count(n, "probed address"))
}

// slice says which slice is starting, and how many more of its kind follow:
// sl stands for cut[k], less what has been settled since.
func (p *progress) slice(k int, cut [][]*batch, sl []*batch) {
	p.meter.slice(p.e, p.s, k, cut, sl)
	of := len(cut)
	hosts, probes := 0, 0
	for _, b := range sl {
		hosts += len(b.addrs)
		probes = max(probes, len(b.probes))
	}
	now := ""
	if of > 1 {
		now = fmt.Sprintf("a slice of %s each to %s; %d to follow", count(probes, "probe"), count(hosts, "address"), of-k-1)
		p.e.log("info", "%s: %s", p.s.title, now)
	}
	p.mu.Lock()
	p.now = now
	p.mu.Unlock()
	p.write("running")
}

func (p *progress) add(done int, found []netip.Addr, unverified int) {
	p.mu.Lock()
	p.done += done
	for _, a := range found {
		p.found[a] = true
	}
	p.unverified += unverified
	p.mu.Unlock()
	p.write("running")
}

// local runs ARP and neighbor discovery on attached links, and repeats it once
// for addresses that did not reply.
func (e *Engine) local(ctx context.Context, addrs []netip.Addr, forced bool) error {
	s := e.localStep()
	var attached []netip.Addr
	for _, a := range e.addrs {
		if _, ok := e.attached(a); ok {
			attached = append(attached, a)
		}
	}
	if len(attached) == 0 {
		e.setStep(s.id, s.title, s.order, "skipped", "no attached segment in scope", 0, 0, 0)
		return nil
	}
	m := fresh
	if forced {
		m = force
	}
	if err := e.scan(ctx, s, addrs, m); err != nil {
		return err
	}
	if forced {
		return nil
	}
	var silent []netip.Addr
	for _, a := range addrs {
		if _, ok := e.attached(a); !ok || e.own[a] {
			continue
		}
		ok, err := e.arpAnswered(a)
		if err != nil {
			return err
		}
		if !ok {
			silent = append(silent, a)
		}
	}
	if len(silent) == 0 {
		return nil
	}
	// A busy or sleeping machine can miss the first request.
	return e.scan(ctx, s, silent, force)
}

// countOT counts the in-scope addresses in OT ranges.
func (e *Engine) countOT() (n int) {
	for _, a := range e.addrs {
		if e.scope.OT(a) {
			n++
		}
	}
	return n
}

// scan runs one step over those of addrs that need it. force probes them
// whether or not they are covered, and records no failure against earlier
// proofs.
func (e *Engine) scan(ctx context.Context, s *scanStep, addrs []netip.Addr, m mode) error {
	p, err := e.begin(s)
	if err != nil {
		return err
	}
	if err := e.part(ctx, p, addrs, m); err != nil {
		return err
	}
	return e.finish(p)
}

// begin starts the row of a step.
func (e *Engine) begin(s *scanStep) (*progress, error) {
	p := &progress{e: e, s: s, found: map[netip.Addr]bool{}}
	e.rows[s.id] = p
	return p, e.recount(p)
}

// recount reads from the database where a step stands.
func (e *Engine) recount(p *progress) error {
	s, all := p.s, e.addrs
	if s.kind == kindLocal {
		all = nil
		for _, a := range e.addrs {
			if _, ok := e.attached(a); ok {
				all = append(all, a)
			}
		}
	}
	left, err := e.unprobed(s, all)
	if err != nil {
		return err
	}
	silent, err := e.unverified(s, all)
	if err != nil {
		return err
	}
	_, skipped, err := e.sort(s, left)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total, p.done, p.unverified = len(all), len(all)-len(left), len(silent)
	p.noARP, p.ot = skipped.noARP, skipped.ot
	p.own = s.kind != kindLocal && slices.ContainsFunc(all, func(a netip.Addr) bool { return e.own[a] })
	return nil
}

// finish writes how a step ended.
func (e *Engine) finish(p *progress) error {
	// Signs of life since the row began may have voided proofs it counted.
	if err := e.recount(p); err != nil {
		return err
	}
	s := p.s
	// A later slice or pass may have proven what an earlier one could not.
	e.mu.Lock()
	var failed []netip.Addr
	for a := range e.unproven[s.id] {
		failed = append(failed, a)
	}
	e.mu.Unlock()
	pending, err := e.pending(s, failed)
	if err != nil {
		return err
	}
	e.mu.Lock()
	for _, a := range failed {
		if !slices.Contains(pending, a) {
			delete(e.unproven[s.id], a)
		}
	}
	unproven := len(e.unproven[s.id])
	e.mu.Unlock()
	if unproven > 0 {
		note := count(unproven, "address") + " unproven; run again"
		p.write("failed", note)
		e.logOnce("warn", s.title+": "+note)
		return nil
	}
	p.write("done")
	return nil
}

// cover marks addresses for which a step has nothing left to send.
func (e *Engine) cover(s *scanStep, addrs []netip.Addr) {
	e.mark(s, "", true, addrs)
}

// mark records that addresses were sent sent, and whether something vouched for
// their silence. A run with UDP also records what a run without it would, and
// ARP is the sweep of an attached segment. Unverified never replaces a proof.
func (e *Engine) mark(s *scanStep, sent string, vouched bool, addrs []netip.Addr) {
	if len(addrs) == 0 {
		return
	}
	ids := rows(s)
	if s.kind == kindLocal {
		sweep := e.scanSteps()[0]
		ids = append(ids, sweep.id)
		if sweep.udp {
			ids = append(ids, sweep.id+skippedUDP)
		}
	}
	for need, group := range e.byNeed(s, addrs) {
		for _, id := range ids {
			asked, also := need, []string(nil)
			if s.udp && s.kind != kindLocal {
				if id == s.id {
					also = []string{s.id + skippedUDP}
				} else {
					asked = withoutUDPItems(need)
				}
			}
			e.check(e.store.AddProof(id, asked, sent, vouched, group, also...))
		}
	}
}

const (
	// failuresToRetry nmap runs in a row that fail, after others worked, mean
	// the path is gone rather than the targets.
	failuresToRetry = 5
	nmapPauseNote   = "nmap failed %d times in a row; check the link, then resume"
)

// outcome is what one nmap process left behind.
type outcome struct {
	group  group
	lost   []netip.Addr // not proven
	woken  []netip.Addr // heard while it ran, so to be sent again
	failed bool         // nmap could not do its work
	start  time.Time
}

// lane is the groups that run under one limit.
type lane struct {
	queue               []group
	side, rate, running int
	paced               bool // starts are held to the ARP pace
}

// runGroups runs the groups of a slice and returns what it could not prove.
// Groups that fail while the path is gone go back in the queue, so the outage
// costs no passes.
func (e *Engine) runGroups(ctx context.Context, s *scanStep, groups []group, p *progress, forced bool) (lost, woken []group, err error) {
	record := func(o outcome) {
		for _, x := range []struct {
			addrs []netip.Addr
			into  *[]group
		}{{o.lost, &lost}, {o.woken, &woken}} {
			if len(x.addrs) > 0 {
				*x.into = append(*x.into, group{o.group.class, o.group.probes, x.addrs})
			}
		}
	}

	stopCanaries := e.canaries.monitor(ctx)
	defer stopCanaries()
	if s.kind != kindLocal {
		if err := e.canaries.load(); err != nil {
			return nil, nil, err
		}
	}

	// ARP scans of a link run one at a time, so that ARP stays slow. Port scans
	// there have no ceiling and run side by side, started at the ARP pace.
	links := &lane{side: e.linkSide, paced: s.kind == kindPorts}
	if s.kind == kindLocal {
		links.side = 1
	}
	routed := &lane{}
	for _, g := range groups {
		if g.attached {
			links.queue = append(links.queue, g)
		} else {
			routed.queue = append(routed.queue, g)
		}
	}
	// The ceiling, less what reverse lookups are using, is split between the
	// processes that can run side by side.
	routed.side = max(1, min(e.cfg.Parallel, len(routed.queue), e.ceilingLeft()))
	routed.rate = max(1, e.ceilingLeft()/routed.side)
	lanes := []*lane{routed, links}

	var stop error
	var held []outcome // failed, waiting to see whether the path is the reason
	results := make(chan outcome, routed.side+links.side)
	running := 0
	for {
		if stop == nil {
			stop = ctx.Err()
		}
		var pace <-chan time.Time
		for started := true; stop == nil && started; {
			started = false
			for _, l := range lanes {
				if len(l.queue) == 0 || l.running >= l.side {
					continue
				}
				if wait := time.Until(e.nextARP); l.paced && wait > 0 {
					pace = time.After(wait)
					continue
				}
				if stop = e.wait(ctx); stop != nil {
					break
				}
				if wait := time.Until(e.retryAt); wait > 0 {
					select {
					case <-ctx.Done():
					case <-time.After(wait):
					}
					started = true
					break
				}
				g := l.queue[0]
				l.queue = l.queue[1:]
				if l.paced {
					e.nextARP = time.Now().Add(e.sys.ARPEvery)
				}
				l.running++
				running++
				started = true
				rate := l.rate
				go func() {
					start := time.Now()
					lost, woken, failed := e.runGroup(ctx, s, g, rate, p, forced)
					results <- outcome{g, lost, woken, failed, start}
				}()
			}
		}
		done := ctx.Done()
		if stop != nil {
			pace, done = nil, nil
		}
		if running == 0 && pace == nil {
			break
		}
		var o outcome
		select {
		case o = <-results:
		case <-pace:
			continue
		case <-done:
			continue
		}
		running--
		from := routed
		if o.group.attached {
			from = links
		}
		from.running--
		switch {
		case !o.failed:
			e.nmapWorked, e.nmapPaused, e.nmapGaveUp = true, false, false
			e.streak, e.waits = 0, 0
			for _, h := range held {
				record(h)
			}
			held = nil
			record(o)
		case !e.nmapWorked || e.nmapGaveUp || stop != nil || ctx.Err() != nil:
			// nmap never worked, which waiting does not mend.
			record(o)
		default:
			held = append(held, o)
			if e.streak++; e.streak < failuresToRetry {
				continue
			}
			others, _ := e.canaries.elsewhere(netip.Prefix{})
			if _, up := e.canaries.firstAnswering(ctx, others); up {
				// The path works: it is these addresses.
				e.streak = 0
				for _, h := range held {
					record(h)
				}
				held = nil
				continue
			}
			for _, h := range held {
				addrs := slices.Concat(h.lost, h.woken)
				if len(addrs) == 0 {
					continue
				}
				into := routed
				if h.group.attached {
					into = links
				}
				into.queue = append(into.queue, group{h.group.class, h.group.probes, addrs})
			}
			held = nil
			e.backOff(o.start)
		}
	}
	for _, h := range held {
		record(h)
	}
	if stop == nil {
		stop = ctx.Err()
	}
	if stop == nil {
		stop = e.failed()
	}
	return lost, woken, stop
}

// backOff waits longer after each round of failures, then pauses the run, and
// gives up if that did not help either. start is when the last failure began:
// processes already running at the last wait are part of the same round.
func (e *Engine) backOff(start time.Time) {
	if start.Before(e.retryAt) {
		return
	}
	switch {
	case e.waits < len(e.sys.RetryAfter):
		wait := e.sys.RetryAfter[e.waits]
		e.waits++
		e.log("warn", "nmap keeps failing; trying again in %s", wait)
		e.retryAt = time.Now().Add(wait)
	case !e.nmapPaused:
		note := fmt.Sprintf(nmapPauseNote, e.streak)
		e.check(e.store.SetPaused(true, note))
		e.log("error", "%s", note)
		e.nmapPaused, e.waits, e.retryAt = true, 0, time.Now()
	default:
		e.log("error", "nmap still fails; what fails now stays unproven")
		e.nmapGaveUp = true
	}
}

// runGroup runs one nmap process, records what it found and returns the
// addresses whose result cannot be trusted, those heard while it ran, and
// whether nmap failed to run.
func (e *Engine) runGroup(ctx context.Context, s *scanStep, g group, rate int, p *progress, forced bool) (lost, woken []netip.Addr, failed bool) {
	var controls []int
	if e.controlled(s, g.class, g.probes) {
		tcpPorts, _ := e.ports(s, g.class)
		controls = controlPorts(controlCount, tcpPorts, e.excludedPorts[tcp])
	}
	isControl := func(x core.Port) bool { return x.Proto == tcp && slices.Contains(controls, x.Number) }

	var subnets []netip.Prefix
	if !g.attached && s.kind != kindLocal {
		for _, a := range g.addrs {
			if n := subnetOf(a); !slices.Contains(subnets, n) {
				subnets = append(subnets, n)
			}
		}
	}
	e.canaries.enter(subnets, 1)
	defer e.canaries.enter(subnets, -1)

	live := e.liveResults(p)
	onOpen := func(x core.Port) {
		if isControl(x) || !e.scope.Contains(x.Addr) {
			return
		}
		e.signOfLife(x.Addr)
		live.add(x)
		if x.Proto == tcp {
			e.canaries.offer(netip.AddrPortFrom(x.Addr, uint16(x.Number)))
		}
	}

	start := time.Now()
	job := nmapx.Job{Args: e.jobArgs(s, g.class, g.probes, controls, rate, len(g.addrs)), Targets: g.addrs,
		OnSent: p.meter.packet,
		// Every reply surfaces a machine at once, long before the group ends.
		OnReply: func(a netip.Addr) {
			if e.scope.Contains(a) && !e.own[a] && !e.heardFrom(a) {
				live.heard(a)
			}
		},
	}
	p.meter.process(1)
	res, err := e.sys.Runner.Run(ctx, job, onOpen)
	p.meter.process(-1)
	live.close()
	if err != nil && ctx.Err() == nil {
		e.logOnce("error", s.title+": "+err.Error())
	}
	for i, w := range res.Warnings {
		// The per-address lines are many; the step's note counts them.
		if i < 20 && !strings.Contains(w, ": unproven: ") {
			e.logOnce("warn", s.title+": "+w)
		}
	}
	finished := time.Now()
	verdicts := map[netip.Prefix]verdict{} // a subnet not in it is vouched for
	for _, n := range subnets {
		target, v := e.canaries.judge(ctx, n, start, finished)
		verdicts[n] = v
		if v == broken {
			e.log("warn", "%s: canary %s failed; silence in %s is not trusted", s.title, target, n)
		}
	}
	// Read after the checks, which take time: a run stopped during them has
	// vouched for nothing.
	interrupted := ctx.Err() != nil
	failed = !interrupted && (err != nil || !g.attached && res.Unsent && len(res.Proven) == 0)

	// Controls: an address that accepts connections on random ports accepts all.
	opened := map[netip.Addr]int{}
	var ports []core.Port
	for _, x := range res.Ports {
		if isControl(x) {
			if x.State == core.StateOpen {
				opened[x.Addr]++
			}
			continue
		}
		if x.State != core.StateOpen && verdicts[subnetOf(x.Addr)] == broken {
			continue
		}
		ports = append(ports, x)
	}

	e.order.Lock()
	defer e.order.Unlock()
	found := map[netip.Addr]bool{}
	for _, x := range res.Evidence {
		found[x.Addr] = true
		e.signOfLife(x.Addr)
	}
	// Evidence goes in before coverage: a new sign of life voids older proofs.
	e.record(res.Evidence...)
	e.check(e.store.SavePorts(ports...))
	for a, n := range opened {
		if n == controlCount {
			e.allPortsOpen(a)
		}
	}

	var done, silent, answered, unreached []netip.Addr
	for _, a := range g.addrs {
		proven := res.Proven[a]
		v := verdicts[subnetOf(a)]
		if v == broken {
			// An answer to the sweep is a result whatever the link did since.
			proven = s.kind == kindSweep && found[a]
		}
		switch {
		case s.kind == kindPorts && e.wokenSince(a, start):
			// Heard while this group ran: send it again.
			woken = append(woken, a)
		case !proven:
			lost = append(lost, a)
		case s.kind == kindSweep && found[a]:
			answered = append(answered, a)
		case v == unvouched && !found[a]:
			silent = append(silent, a)
		default:
			done = append(done, a)
		}
		if res.Unreachable[a] && !found[a] {
			unreached = append(unreached, a)
		}
	}
	var heard []netip.Addr
	for a := range found {
		heard = append(heard, a)
	}
	if interrupted {
		// Nothing is marked: the canary check may not have finished.
		p.add(0, heard, 0)
		return nil, nil, false
	}
	was, uerr := e.unverified(s, g.addrs)
	e.check(uerr)
	var before []netip.Addr
	if !forced {
		before, uerr = e.unprobed(s, g.addrs)
		e.check(uerr)
	}
	sent := encode(g.probes)
	e.mark(s, sent, true, done)
	e.mark(s, sent, false, silent)
	// A machine that answered the sweep is found: nmap sends it no more of it.
	if len(answered) > 0 {
		e.mark(s, e.need(s, g.class), true, answered)
	}
	e.check(e.store.SetCoverage(unreachableStep, core.CoverageDone, unreached))
	var newly int
	if !forced {
		after, uerr := e.unprobed(s, before)
		e.check(uerr)
		newly = len(before) - len(after)
	}
	now, uerr := e.unverified(s, g.addrs)
	e.check(uerr)
	p.add(newly, heard, len(now)-len(was))
	return lost, woken, failed
}

// liveResults stores what nmap prints while it runs, as provisional: the ports
// it says are open and the machines it has heard. The first of either is written
// at once; what arrives meanwhile goes in the next batch, since a subnet that
// accepts everything prints hundreds of thousands.
type liveResults struct {
	e *Engine
	p *progress

	mu    sync.Mutex
	ports []core.Port
	ev    []core.Evidence
	told  map[netip.Addr]bool // addresses that have had their one port evidence row

	kick, stop chan struct{}
	done       sync.WaitGroup
}

// liveGap is the least time between two writes of live results.
const liveGap = 100 * time.Millisecond

func (e *Engine) liveResults(p *progress) *liveResults {
	l := &liveResults{e: e, p: p, told: map[netip.Addr]bool{}, kick: make(chan struct{}, 1), stop: make(chan struct{})}
	l.done.Add(1)
	go func() {
		defer l.done.Done()
		for {
			select {
			case <-l.stop:
				l.flush()
				return
			case <-l.kick:
				l.flush()
				select {
				case <-l.stop:
					l.flush()
					return
				case <-time.After(liveGap):
				}
			}
		}
	}()
	return l
}

func (l *liveResults) add(x core.Port) {
	x.Provisional = true
	l.p.meter.port()
	l.mu.Lock()
	l.ports = append(l.ports, x)
	if !l.told[x.Addr] {
		l.told[x.Addr] = true
		l.ev = append(l.ev, core.Evidence{Addr: x.Addr, Source: core.SourceLive, Kind: core.KindAnswered,
			Detail: "open " + strconv.Itoa(x.Number) + "/" + x.Proto, Time: x.Time})
	}
	l.mu.Unlock()
	l.wake()
}

// heard records the first reply of a machine nothing had been heard from. It is
// no proof of anything: the run's result is.
func (l *liveResults) heard(a netip.Addr) {
	l.mu.Lock()
	l.ev = append(l.ev, core.Evidence{Addr: a, Source: core.SourceLive, Kind: core.KindAnswered,
		Detail: "reply", Time: time.Now()})
	l.mu.Unlock()
	l.wake()
}

func (l *liveResults) wake() {
	select {
	case l.kick <- struct{}{}:
	default:
	}
}

func (l *liveResults) flush() {
	l.mu.Lock()
	ports, ev := l.ports, l.ev
	l.ports, l.ev = nil, nil
	l.mu.Unlock()
	if len(ports) == 0 && len(ev) == 0 {
		return
	}
	l.e.order.Lock()
	defer l.e.order.Unlock()
	l.e.record(ev...)
	l.e.check(l.e.store.SavePorts(ports...))
	if len(ev) > 0 {
		var found []netip.Addr
		for _, x := range ev {
			found = append(found, x.Addr)
		}
		l.p.add(0, found, 0)
	}
}

// close writes what is left.
func (l *liveResults) close() {
	close(l.stop)
	l.done.Wait()
}

// signOfLife records that an address has answered or been seen. The caller
// holds e.order.
func (e *Engine) signOfLife(a netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.heard[a] = true
}

// heardFrom says whether an address had a sign of life before. A reply read
// while nmap runs does not count as one here: if the same reply is also heard
// passively, that still sends the address's ports again.
func (e *Engine) heardFrom(a netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.heard[a]
}

func (e *Engine) wokenSince(a netip.Addr, t time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	at, ok := e.woken[a]
	return ok && !at.Before(t)
}
