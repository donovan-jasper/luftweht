package discover

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Plan prints the steps, targets and nmap arguments of a first run. It sends
// nothing and does not open the database. A later run leaves out what is proven.
func (e *Engine) Plan() error {
	p := func(format string, args ...any) { fmt.Fprintf(e.out, format+"\n", args...) }
	p("Plan only: nothing is sent.")
	p("Targets: %s (%s)", strings.Join(e.cfg.Targets, " "), count(len(e.addrs), "address"))
	for _, n := range e.scope.Subnets() {
		p("  subnet %s", n)
	}
	for _, list := range []struct {
		name  string
		specs []string
	}{{"Excluded", e.cfg.Exclude}, {"Careful", e.cfg.Careful}, {"OT", e.cfg.OT}} {
		if len(list.specs) > 0 {
			p("%s: %s", list.name, strings.Join(list.specs, " "))
		}
	}
	if e.cfg.ExcludePorts != "" {
		p("Excluded ports: %s", e.cfg.ExcludePorts)
	}
	if len(e.otPorts) > 0 {
		p("Approved OT ports: %s", e.cfg.OTPorts)
	}
	p("Ceiling on shared paths: %d probes a second, split with --max-rate between up to %d nmap processes", e.cfg.Ceiling, e.cfg.Parallel)
	if e.cfg.NoUDP {
		p("UDP skipped (--no-udp).")
	}

	p("\nlisten:")
	if e.cfg.NoPassive {
		p("  skipped (--no-passive)")
	} else {
		p("  tcpdump -l -n -e and the neighbor table; receive only")
	}
	p("files:")
	if len(e.imports) == 0 {
		p("  none")
	}
	for _, f := range e.imports {
		p("  %s: %s", f.path, count(len(f.ev), "record"))
	}
	p("dns:")
	server, domain, why := e.resolver()
	if why != "" {
		p("  skipped: %s", why)
	} else {
		p("  reverse lookups of every address at %s beside the scans, at most %d a second", server, e.lookupRate())
		if !e.scope.Contains(server.Addr()) {
			p("  %s is outside the targets; asked because --dns names it", server)
		}
		if domain != "" {
			p("  SRV lookup of the domain controllers of %s", domain)
			if e.cfg.ZoneTransfer {
				p("  zone transfer of %s", domain)
			}
		}
	}
	p("ad:")
	if e.dc.IsValid() {
		target, _, why := e.directoryAddress()
		p("  anonymous rootDSE of %s%s", target, why)
	} else {
		p("  anonymous rootDSE of the first domain controller in scope that DNS names")
	}
	if e.cfg.ADUser != "" {
		check := "the certificate checked against --ad-ca"
		if e.cfg.ADRoots == nil {
			check = "the certificate NOT checked"
		}
		p("  one sign-in as %s, %s", e.cfg.ADUser, check)
	}

	var work []stepWork
	for _, s := range append([]*scanStep{e.localStep()}, e.scanSteps()...) {
		p("%s:", s.id)
		// Which attached addresses answer ARP is not known yet.
		byClass := map[class][]netip.Addr{}
		otSkipped := 0
		for _, a := range e.addrs {
			c := e.classOf(a)
			switch {
			case e.own[a], s.kind == kindLocal && !c.attached, s.kind == kindSweep && c.attached:
			case s.kind == kindPorts && c.ot && len(e.otPorts) == 0:
				otSkipped++
			default:
				byClass[c] = append(byClass[c], a)
			}
		}
		if len(byClass) == 0 {
			p("  nothing to send")
		}
		if otSkipped > 0 {
			p("  %s in OT ranges not port scanned: no approved ports", count(otSkipped, "address"))
		}
		var batches, routed []*batch
		for _, c := range inOrder(byClass) {
			b := &batch{class: c, addrs: byClass[c], probes: e.probesOf(s, c)}
			if s.kind != kindLocal && len(b.probes) == 0 {
				p("  %s: nothing this step may send", count(len(b.addrs), "address"))
				continue
			}
			batches = append(batches, b)
			if !c.attached {
				routed = append(routed, b)
			}
		}
		if s.kind != kindLocal {
			work = append(work, stepWork{s, routed})
		}
		cut := e.cut(batches)
		if len(cut) == 0 {
			continue
		}
		side := 0
		groups := e.split(s, cut[0])
		for _, g := range groups {
			if !g.attached {
				side++
			}
		}
		rate := max(1, e.cfg.Ceiling/max(1, min(e.cfg.Parallel, side, e.cfg.Ceiling)))
		for _, b := range batches {
			processes, size := 0, 0
			for _, g := range groups {
				if g.class == b.class {
					processes++
					size = max(size, len(g.addrs))
				}
			}
			slices := 0
			for _, sl := range cut {
				for _, part := range sl {
					if part.class == b.class {
						slices++
					}
				}
			}
			for _, g := range groups {
				if g.class != b.class {
					continue
				}
				r := rate
				if g.attached {
					r = 0
				}
				args := e.jobArgs(s, g.class, g.probes, nil, r, len(g.addrs))
				if g.v6 {
					args = append(args, "-6")
				}
				p("  %s from %s, all at once in %s of up to %d, %s%s", count(len(b.addrs), "address"), b.addrs[0],
					count(processes, "process"), size, count(slices, "slice"), describe(b.class, s.kind))
				p("    nmap %s", strings.Join(args, " "))
				break
			}
		}
		if s.controls {
			p("  plus %d random high TCP ports per address as controls, outside OT ranges", controlCount)
		}
	}
	if estimate := e.estimate(work); estimate != "" {
		p("%s", estimate)
	}
	p("versions:")
	p("  after each slice, on every open port outside OT ranges and 9100-9107:")
	p("  nmap -sV --script %q --max-retries 2 -T3", versionScripts)
	p("  without the %s probes", strings.Join(droppedProbes, " and "))
	p("smb:")
	if e.cfg.NoNXC {
		p("  skipped (--no-nxc)")
	} else if bin, ok := e.sys.NXC(); ok {
		p("  %s smb on hosts with 445 open outside OT ranges; no credentials", bin)
	} else {
		p("  skipped: NetExec is not installed")
	}
	return nil
}

// stepWork is what a step still has to send on shared paths.
type stepWork struct {
	step    *scanStep
	batches []*batch
}

// seconds is how long sending batches takes if every address is silent, so that
// each probe is sent twice: the ceiling binds, or the pace of one machine.
func (e *Engine) seconds(s *scanStep, batches []*batch) float64 {
	sends, slowest := 0, 0.0
	for _, b := range batches {
		each := weigh(b.probes)
		if e.controlled(s, b.class, b.probes) {
			each += controlCount
		}
		sends += 2 * each * len(b.addrs)
		slowest = max(slowest, float64(2*each)/pace(b.class))
	}
	return max(slowest, float64(sends)/float64(e.cfg.Ceiling))
}

// estimate says how long what is left on shared paths takes if every address is
// silent. It is empty with nothing to say.
func (e *Engine) estimate(work []stepWork) string {
	took := func(seconds float64) string {
		d := time.Duration(seconds * float64(time.Second))
		if d < time.Minute {
			return "under a minute"
		}
		return "about " + strings.TrimSuffix(d.Round(time.Minute).String(), "0s")
	}
	var first, early, all float64
	for _, w := range work {
		if cut := e.cut(w.batches); len(cut) > 0 && all == 0 {
			first = e.seconds(w.step, cut[0])
		}
		n := e.seconds(w.step, w.batches)
		all += n
		if w.step.kind == kindSweep || w.step.approved {
			early += n
		}
	}
	if all == 0 {
		return ""
	}
	return fmt.Sprintf("estimate for routed addresses, if all are silent, at %d probes a second: every address is probed at once, the first slice ends after %s, sweep and top 100 ports take %s, all of discovery %s; silence heard before its subnet had a canary is sent again",
		e.cfg.Ceiling, took(first), took(early), took(all))
}

func describe(c class, kind stepKind) string {
	var notes []string
	if c.ot {
		notes = append(notes, "OT")
	} else if c.careful {
		notes = append(notes, "careful")
	}
	if c.attached && kind == kindPorts {
		notes = append(notes, "attached: only those that answer ARP")
	} else if c.attached {
		notes = append(notes, "attached")
	}
	if len(notes) == 0 {
		return ""
	}
	return " (" + strings.Join(notes, "; ") + ")"
}
