package discover

// Every address a step still owes something is in flight at once. A step is
// therefore not cut by address but by what is sent: each slice takes a few
// minutes of traffic, sends a part of the step's ports (or sweep probes) to all
// of them, and is proven on its own. An interrupt loses one slice.

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
)

const (
	sliceSeconds = 180 // of traffic; about the most an interruption loses
	// machinePace is the probes a second nmap is assumed to sustain against one
	// machine at T3, which bounds the slice of a small scope.
	machinePace = 100
	// A process is not started for fewer addresses than this while one can take
	// them all: nmap works them together anyway.
	minGroup = 16
	// unreachableStep marks the addresses a router says it cannot reach.
	unreachableStep = "unreachable"
)

// probe is one thing sent to an address: a port of a protocol, or a probe of the
// sweep. kind is the name a proof keeps it under.
type probe struct {
	kind string
	port int // 0 for a probe without one
}

// weight is the packets nmap sends for a probe, before any retry.
func (p probe) weight() int {
	if p.kind == "O" {
		return 3 // IP protocols 1, 2 and 4
	}
	return 1
}

func weigh(probes []probe) (n int) {
	for _, p := range probes {
		n += p.weight()
	}
	return n
}

// portsOf returns the ports probes holds of one kind.
func portsOf(probes []probe, kind string) (ports []int) {
	for _, p := range probes {
		if p.kind == kind {
			ports = append(ports, p.port)
		}
	}
	return ports
}

// encode writes probes in the form the store keeps as proof.
func encode(probes []probe) string {
	var kinds []string
	ports := map[string][]int{}
	for _, p := range probes {
		if _, ok := ports[p.kind]; !ok {
			kinds = append(kinds, p.kind)
			ports[p.kind] = nil
		}
		if p.port > 0 {
			ports[p.kind] = append(ports[p.kind], p.port)
		}
	}
	for i, k := range kinds {
		if len(ports[k]) > 0 {
			kinds[i] = k + ":" + joinPorts(ports[k])
		}
	}
	return strings.Join(kinds, " ")
}

// decode reads a proof.
func (e *Engine) decode(proof string) map[probe]bool {
	set := map[probe]bool{}
	for _, item := range strings.Fields(proof) {
		kind, list, ok := strings.Cut(item, ":")
		if !ok {
			set[probe{kind: kind}] = true
			continue
		}
		ports, err := parsePorts(list, tcp)
		e.check(err)
		for p := range ports[tcp] {
			set[probe{kind, p}] = true
		}
	}
	return set
}

// withoutUDPItems is what a run without UDP asks of a proof.
func withoutUDPItems(need string) string {
	return strings.Join(slices.DeleteFunc(strings.Fields(need), func(item string) bool {
		return item == "U" || strings.HasPrefix(item, "U:") || strings.HasPrefix(item, udp+":")
	}), " ")
}

// mix spreads b through a, so that every slice has its share of both.
func mix(a, b []probe) []probe {
	out := make([]probe, 0, len(a)+len(b))
	for i, j := 0, 0; i < len(a) || j < len(b); {
		if j >= len(b) || i < len(a) && (2*i+1)*len(b) <= (2*j+1)*len(a) {
			out = append(out, a[i])
			i++
		} else {
			out = append(out, b[j])
			j++
		}
	}
	return out
}

// probesOf is all a step sends a class of address, in the order it is sent, the
// likeliest to be answered first.
func (e *Engine) probesOf(s *scanStep, c class) (out []probe) {
	add := func(kind string, ports ...int) {
		for _, p := range ports {
			out = append(out, probe{kind, p})
		}
	}
	switch s.kind {
	case kindPorts:
		tcpPorts, udpPorts := e.ports(s, c)
		add(tcp, tcpPorts...)
		first := out
		out = nil
		add(udp, udpPorts...)
		return mix(first, out)
	case kindSweep:
		if c.attached {
			return nil // ARP is the sweep of a link
		}
		var udpPorts []int
		if s.udp && !c.ot {
			udpPorts = without(sweepUDP, e.excludedPorts[udp])
		}
		add("E", 0)
		if c.ot {
			add("S", without(sorted(e.otPorts[tcp]), e.excludedPorts[tcp])...)
			return out
		}
		tcpPorts := e.likeliestFirst(without(sweepTCP, e.excludedPorts[tcp]))
		add("S", tcpPorts...)
		add("A", tcpPorts...)
		if !c.v6 {
			add("P", 0)
			add("M", 0)
		}
		add("U", udpPorts...)
		if !e.excludedPorts.has(sctp, sctpPingPort) {
			add("Y", 0)
		}
		add("O", 0)
	}
	return out
}

// likeliestFirst orders TCP ports by how often they are open.
func (e *Engine) likeliestFirst(ports []int) []int {
	rank := map[int]int{}
	for i, p := range e.top100TCP {
		rank[p] = i + 1
	}
	slices.SortStableFunc(ports, func(a, b int) int {
		at := func(p int) int {
			if r := rank[p]; r > 0 {
				return r
			}
			return math.MaxInt
		}
		return at(a) - at(b)
	})
	return ports
}

// controlled reports whether a process sending probes also sends the control
// ports: the one that sends a step's first TCP port.
func (e *Engine) controlled(s *scanStep, c class, probes []probe) bool {
	if !s.controls || c.ot {
		return false
	}
	tcpPorts, _ := e.ports(s, c)
	return len(tcpPorts) > 0 && slices.Contains(probes, probe{tcp, tcpPorts[0]})
}

// batch is the addresses of one class that are owed the same probes.
type batch struct {
	class
	probes []probe // none for ARP
	addrs  []netip.Addr
}

// mode says what a pass over addresses owes them.
type mode int

const (
	fresh mode = iota // what was never sent
	again             // also what was sent with nothing to vouch for its silence
	force             // everything, proven or not
)

// rows are the coverage rows that count toward a step.
func rows(s *scanStep) []string {
	if s.udp && s.kind != kindLocal {
		return []string{s.id, s.id + skippedUDP}
	}
	return []string{s.id}
}

// batches says what a step still has to send to those of addrs it can scan.
// vacuous are those for which nothing is left, though not recorded as such.
func (e *Engine) batches(s *scanStep, addrs []netip.Addr, m mode) (out []*batch, vacuous []netip.Addr, err error) {
	if m == fresh {
		if addrs, err = e.unprobed(s, addrs); err != nil {
			return nil, nil, err
		}
	}
	byClass, _, err := e.sort(s, addrs)
	if err != nil {
		return nil, nil, err
	}
	for _, c := range inOrder(byClass) {
		addrs := byClass[c]
		if s.kind == kindLocal {
			out = append(out, &batch{class: c, addrs: addrs})
			continue
		}
		all := e.probesOf(s, c)
		if len(all) == 0 {
			vacuous = append(vacuous, addrs...)
			continue
		}
		if m == force {
			out = append(out, &batch{c, all, addrs})
			continue
		}
		proven, silent, err := e.store.Sent(rows(s), addrs)
		if err != nil {
			return nil, nil, fmt.Errorf("database: %w", err)
		}
		type owed struct {
			b       *batch // nil: nothing to send
			nothing bool   // all of it was sent before
		}
		// Most addresses were sent the same, so the difference is taken once.
		known := map[[3]string]owed{}
		same := map[string]*batch{}
		for i, a := range addrs {
			if m == again {
				silent[i] = ""
			}
			lost := e.lostBy(s.id, a)
			key := [3]string{proven[i], silent[i], lost}
			o, ok := known[key]
			if !ok {
				have := e.decode(proven[i] + " " + silent[i])
				missing := slices.DeleteFunc(slices.Clone(all), func(p probe) bool { return have[p] })
				o.nothing = len(missing) == 0
				failed := e.decode(lost)
				missing = slices.DeleteFunc(missing, func(p probe) bool { return failed[p] })
				if len(missing) > 0 {
					name := encode(missing)
					if same[name] == nil {
						same[name] = &batch{class: c, probes: missing}
						out = append(out, same[name])
					}
					o.b = same[name]
				}
				known[key] = o
			}
			switch {
			case o.b != nil:
				o.b.addrs = append(o.b.addrs, a)
			case o.nothing && m == fresh:
				vacuous = append(vacuous, a)
			}
		}
	}
	return out, vacuous, nil
}

// inOrder lists classes by their first address.
func inOrder(byClass map[class][]netip.Addr) []class {
	var out []class
	for c := range byClass {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b class) int { return byClass[a][0].Compare(byClass[b][0]) })
	return out
}

// ceilingLeft is what of the ceiling nmap may use now.
func (e *Engine) ceilingLeft() int { return max(1, e.cfg.Ceiling-int(e.reserved.Load())) }

// pace is the probes a second assumed against one machine of a class.
func pace(c class) float64 {
	if c.careful {
		return float64(time.Second) / float64(carefulWait)
	}
	return machinePace
}

// cut divides batches into slices of a few minutes: on a shared path by the
// ceiling that all the addresses divide between them, and anywhere by the pace
// of one machine. The k-th slice holds the k-th part of every batch.
func (e *Engine) cut(batches []*batch) (out [][]*batch) {
	routed := 0
	for _, b := range batches {
		if !b.attached {
			routed += len(b.addrs)
		}
	}
	for _, b := range batches {
		size := int(pace(b.class) * sliceSeconds / 2) // two sends a probe
		if !b.attached {
			size = min(size, e.ceilingLeft()*sliceSeconds/(2*routed))
		}
		k, part := 0, []probe(nil)
		put := func() {
			if k == len(out) {
				out = append(out, nil)
			}
			out[k] = append(out[k], &batch{b.class, part, b.addrs})
			k, part = k+1, nil
		}
		for _, p := range b.probes {
			if len(part) > 0 && weigh(part)+p.weight() > size {
				put()
			}
			part = append(part, p)
		}
		if len(part) > 0 || len(b.probes) == 0 {
			put()
		}
	}
	return out
}

// group is what one nmap process is given.
type group struct {
	class
	probes []probe
	addrs  []netip.Addr
}

// split divides every address of a slice among the processes that run side by
// side, so that all are worked at once and none by two processes.
func (e *Engine) split(s *scanStep, sl []*batch) (out []group) {
	routed := 0
	for _, b := range sl {
		if !b.attached {
			routed += len(b.addrs)
		}
	}
	side := max(1, min(e.cfg.Parallel, routed, e.ceilingLeft()))
	// Each batch gets processes in proportion to its addresses.
	share := make([]int, len(sl))
	total := 0
	for i, b := range sl {
		if !b.attached {
			share[i] = max(1, min(side*len(b.addrs)/max(1, routed), (len(b.addrs)+minGroup-1)/minGroup))
			total += share[i]
		}
	}
	for total > side {
		most := 0
		for i := range share {
			if share[i] > share[most] {
				most = i
			}
		}
		if share[most] <= 1 {
			break // more batches than processes: some wait
		}
		share[most]--
		total--
	}
	for i, b := range sl {
		var size int
		switch {
		case s.kind == kindLocal:
			// ARP is one process at a time, at arpRate.
			size = arpRate * sliceSeconds
		case b.attached:
			// A port scan on a link gets a process to itself: nmap sends the
			// ARP of one process at its own speed, so processes are started at
			// the ARP pace.
			size = 1
		default:
			size = (len(b.addrs) + share[i] - 1) / share[i]
		}
		if e.cfg.GroupSize > 0 {
			size = min(size, e.cfg.GroupSize)
		}
		for part := range slices.Chunk(b.addrs, size) {
			out = append(out, group{b.class, b.probes, part})
		}
	}
	slices.SortStableFunc(out, func(a, b group) int { return a.addrs[0].Compare(b.addrs[0]) })
	return out
}

// regroup gathers what groups left into batches to be sent again.
func regroup(groups []group) (out []*batch) {
	type key struct {
		class
		probes string
	}
	same := map[key]*batch{}
	for _, g := range groups {
		k := key{g.class, encode(g.probes)}
		if same[k] == nil {
			same[k] = &batch{class: g.class, probes: g.probes}
			out = append(out, same[k])
		}
		same[k].addrs = append(same[k].addrs, g.addrs...)
	}
	for _, b := range out {
		slices.SortFunc(b.addrs, netip.Addr.Compare)
		b.addrs = slices.Compact(b.addrs)
	}
	return out
}

// lostBy is what nmap could not prove of an address in this run.
func (e *Engine) lostBy(step string, a netip.Addr) string { return e.lost[step][a] }

// runSlice sends one slice, and once more what could not be proven. What fails
// twice stays unproven for the rest of the run.
func (e *Engine) runSlice(ctx context.Context, s *scanStep, sl []*batch, p *progress, m mode) error {
	defer e.publish(p)()
	for pass := 0; pass < 2 && len(sl) > 0; pass++ {
		if err := e.wait(ctx); err != nil {
			return err
		}
		lost, woken, err := e.runGroups(ctx, s, e.split(s, sl), p, m == force)
		if err != nil {
			if ctx.Err() != nil {
				p.write("pending", "interrupted; run again to continue")
			}
			return err
		}
		if pass == 0 {
			sl = regroup(append(lost, woken...))
			continue
		}
		// What woke during the pass is sent again later.
		if m != force {
			e.unprove(s, lost)
		}
	}
	p.mu.Lock()
	p.now = ""
	p.mu.Unlock()
	p.write("running")
	return nil
}

// unprove records that groups could not be proven.
func (e *Engine) unprove(s *scanStep, groups []group) {
	var addrs []netip.Addr
	e.mu.Lock()
	for _, g := range groups {
		sent := encode(g.probes)
		for _, a := range g.addrs {
			if e.unproven[s.id] == nil {
				e.unproven[s.id] = map[netip.Addr]bool{}
				e.lost[s.id] = map[netip.Addr]string{}
			}
			e.unproven[s.id][a] = true
			e.lost[s.id][a] = strings.TrimSpace(e.lost[s.id][a] + " " + sent)
			addrs = append(addrs, a)
		}
	}
	e.mu.Unlock()
	e.check(e.store.SetCoverage(s.id, core.CoveragePartial, addrs))
}

// part runs a step over some of its addresses, slice by slice.
func (e *Engine) part(ctx context.Context, p *progress, addrs []netip.Addr, m mode) error {
	s := p.s
	if err := e.wait(ctx); err != nil {
		return err
	}
	batches, vacuous, err := e.batches(s, addrs, m)
	if err != nil {
		return err
	}
	if err := e.coverVacuous(p, vacuous, m); err != nil {
		return err
	}
	p.write("running")
	cut := e.cut(batches)
	for k, sl := range cut {
		p.slice(k, cut, sl)
		if err := e.runSlice(ctx, s, sl, p, m); err != nil {
			return err
		}
		if s.kind != kindLocal {
			if err := e.identify(ctx, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// coverVacuous records the addresses a step has nothing left to send.
func (e *Engine) coverVacuous(p *progress, addrs []netip.Addr, m mode) error {
	if m == force || len(addrs) == 0 {
		return nil
	}
	before, err := e.unprobed(p.s, addrs)
	if err != nil {
		return err
	}
	e.cover(p.s, addrs)
	after, err := e.unprobed(p.s, addrs)
	if err != nil {
		return err
	}
	p.add(len(before)-len(after), nil, 0)
	return nil
}

// phase is a step over some of the addresses.
type phase struct {
	step int
	who  func(netip.Addr) bool
}

// schedule sends everything the scan steps still owe, in this order: one slice
// of the sweep to everyone; the top 100 ports of the machines that answered or
// were seen, then of those only named by DNS or a client file; the rest of the
// sweep; the top 100 ports of the silent space, and of what a router says it
// cannot reach; and only then the rest of the 1000, in the same order. After
// each slice, a machine that has just shown itself goes ahead again, and one
// just found unreachable goes behind, and the ports found open are identified.
// It reports whether anything was sent.
func (e *Engine) schedule(ctx context.Context) (sent bool, err error) {
	steps := e.scanSteps()
	var shown []*progress
	for _, s := range steps {
		p := e.rows[s.id]
		if p == nil {
			if p, err = e.begin(s); err != nil {
				return false, err
			}
		} else if err = e.recount(p); err != nil {
			return false, err
		}
		shown = append(shown, p)
	}
	const sweep, top100, top1000 = 0, 1, 2
	for opening := true; ; opening = false {
		if err := e.wait(ctx); err != nil {
			return sent, err
		}
		known, err := e.knownAddresses()
		if err != nil {
			return sent, err
		}
		unreached, err := e.unreached()
		if err != nil {
			return sent, err
		}
		answering, err := e.answering()
		if err != nil {
			return sent, err
		}
		everyone := func(netip.Addr) bool { return true }
		alive := func(a netip.Addr) bool { return answering[a] }
		named := func(a netip.Addr) bool { return known[a] && !answering[a] }
		silent := func(a netip.Addr) bool { return !known[a] && !unreached[a] }
		reachable := func(a netip.Addr) bool { return known[a] || !unreached[a] }
		last := func(a netip.Addr) bool { return !known[a] && unreached[a] }
		phases := []phase{
			{sweep, everyone},
			{top100, alive}, {top100, named},
			{sweep, reachable},
			{top100, silent},
			{sweep, last}, {top100, last},
			{top1000, alive}, {top1000, named}, {top1000, silent}, {top1000, last},
		}
		if !opening {
			phases = phases[1:]
		}

		var next []*batch
		var p *progress
		first := false
		// What each step had left as this round began.
		left := map[int][]netip.Addr{}
		for i, ph := range phases {
			if _, ok := left[ph.step]; !ok {
				if left[ph.step], err = e.unprobed(shown[ph.step].s, e.addrs); err != nil {
					return sent, err
				}
			}
			addrs := slices.DeleteFunc(slices.Clone(left[ph.step]), func(a netip.Addr) bool { return !ph.who(a) })
			if len(addrs) == 0 {
				continue
			}
			p = shown[ph.step]
			batches, vacuous, err := e.batches(p.s, addrs, fresh)
			if err != nil {
				return sent, err
			}
			if err := e.coverVacuous(p, vacuous, fresh); err != nil {
				return sent, err
			}
			if len(batches) > 0 {
				next, first = batches, opening && i == 0
				break
			}
		}
		if next == nil {
			break
		}

		cut := e.cut(next)
		for k, sl := range cut {
			if k > 0 {
				// An answer to an earlier slice may have settled an address.
				var left []*batch
				for _, b := range sl {
					addrs, err := e.unprobed(p.s, b.addrs)
					if err != nil {
						return sent, err
					}
					if len(addrs) > 0 {
						left = append(left, &batch{b.class, b.probes, addrs})
					}
				}
				sl = left
			}
			if len(sl) == 0 {
				continue
			}
			p.write("running")
			p.slice(k, cut, sl)
			if err := e.runSlice(ctx, p.s, sl, p, fresh); err != nil {
				return sent, err
			}
			sent = true
			e.analyze()
			if err := e.identify(ctx, false); err != nil {
				return sent, err
			}
			if row := shown[sweep]; !row.closed && row.done == row.total {
				if err := e.finish(row); err != nil {
					return sent, err
				}
			}
			now, err := e.knownAddresses()
			if err != nil {
				return sent, err
			}
			gone, err := e.unreached()
			if err != nil {
				return sent, err
			}
			answers, err := e.answering()
			if err != nil {
				return sent, err
			}
			// Ports follow the first slice of the sweep. A machine that has
			// just shown itself does not wait for the silent ones, and one
			// found unreachable goes to the back.
			if first || len(now) != len(known) || len(answers) != len(answering) || len(gone) != len(unreached) {
				break
			}
		}
	}
	for _, p := range shown {
		if err := e.finish(p); err != nil {
			return sent, err
		}
	}
	return sent, nil
}

// knownAddresses are those with anything recorded about them.
func (e *Engine) knownAddresses() (map[netip.Addr]bool, error) {
	addrs, err := e.store.Addresses()
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	known := map[netip.Addr]bool{}
	for _, a := range addrs {
		known[a] = true
	}
	return known, nil
}

// answering are the addresses that answered or were seen.
func (e *Engine) answering() (map[netip.Addr]bool, error) {
	addrs, err := e.alive()
	if err != nil {
		return nil, err
	}
	out := map[netip.Addr]bool{}
	for _, a := range addrs {
		out[a] = true
	}
	return out, nil
}

// unreached are the addresses a router has said it cannot reach.
func (e *Engine) unreached() (map[netip.Addr]bool, error) {
	rest, err := e.store.Pending(unreachableStep, e.addrs)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	out := map[netip.Addr]bool{}
	i := 0
	for _, a := range e.addrs {
		if i < len(rest) && rest[i] == a {
			i++
			continue
		}
		out[a] = true
	}
	return out, nil
}
