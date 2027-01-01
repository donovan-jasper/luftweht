package discover

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/donovan-jasper/luftweht/internal/addisc"
	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/dnsdisc"
	"github.com/donovan-jasper/luftweht/internal/nxc"
)

const (
	dnsChunk   = 256
	dnsQPS     = 50
	smbChunk   = 64
	smbThreads = 16
)

// listen hears the segment for as long as the scan runs. It sends nothing.
func (e *Engine) listen(ctx context.Context) (stop func()) {
	const id, title, order = "listen", "Listen", 1
	if e.cfg.NoPassive {
		e.setStep(id, title, order, "skipped", "--no-passive", 0, 0, 0)
		return func() {}
	}
	var mu sync.Mutex
	found := map[netip.Addr]bool{}
	hear := func(ev core.Evidence) {
		if e.own[ev.Addr] {
			return
		}
		e.order.Lock()
		defer e.order.Unlock()
		if e.scope.Contains(ev.Addr) {
			e.mu.Lock()
			if !e.heard[ev.Addr] {
				e.woken[ev.Addr] = time.Now()
				e.heard[ev.Addr] = true
			}
			e.mu.Unlock()
		}
		e.record(ev)
		mu.Lock()
		defer mu.Unlock()
		found[ev.Addr] = true
	}
	neighbors := func(ctx context.Context) {
		list, err := e.sys.Neighbors(ctx)
		if err != nil && ctx.Err() == nil {
			e.logOnce("warn", "neighbor table: "+err.Error())
		}
		for _, ev := range list {
			hear(ev)
		}
	}
	total := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(found)
	}
	e.setStep(id, title, order, "running", "", 0, 0, 0)
	neighbors(ctx)
	listenCtx, cancel := context.WithCancel(ctx)
	result := make(chan bool, 1)
	go func() {
		err := e.sys.Listen(listenCtx, e.cfg.Iface, hear)
		failed := err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
		if failed {
			e.log("warn", "listening stopped: %v", err)
			e.setStep(id, title, order, "failed", err.Error(), 0, 0, total())
		}
		result <- failed
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			failed := <-result
			last, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer done()
			neighbors(last)
			if !failed {
				e.setStep(id, title, order, "done", "heard while the scan ran", 0, 0, total())
			}
		})
	}
}

// files stores what the client's exports say.
func (e *Engine) files() {
	const id, title, order = "files", "Client files", 2
	if len(e.imports) == 0 {
		e.setStep(id, title, order, "skipped", "no --import", 0, 0, 0)
		return
	}
	found := map[netip.Addr]bool{}
	for _, f := range e.imports {
		e.record(f.ev...)
		for _, x := range f.ev {
			found[x.Addr] = true
		}
		e.log("info", "%s: %s", f.path, count(len(f.ev), "record"))
	}
	e.setStep(id, title, order, "done", "", len(e.imports), len(e.imports), len(found))
}

// resolver picks the DNS server and domain. why says why there is none.
func (e *Engine) resolver() (server netip.AddrPort, domain, why string) {
	domain = e.cfg.Domain
	system, found, err := e.sys.Resolver()
	if domain == "" {
		domain = found
	}
	server = e.dns
	if !server.IsValid() {
		if err != nil {
			return server, domain, "no system resolver (" + err.Error() + "); name a DNS server with --dns"
		}
		system = system.Unmap()
		// Asking a resolver outside the scope would tell it the client's addresses.
		if !e.scope.Contains(system) {
			return server, domain, fmt.Sprintf("the system resolver %s is outside the targets; name a DNS server with --dns", system)
		}
		server = netip.AddrPortFrom(system, 53)
	}
	a, port := server.Addr(), int(server.Port())
	if e.scope.Excluded(a) || e.excludedPorts.has(udp, port) || e.excludedPorts.has(tcp, port) ||
		!e.allowed(a, udp, port) {
		return netip.AddrPort{}, domain, fmt.Sprintf("DNS server %s is excluded or not an approved OT port", server)
	}
	return server, domain, ""
}

// lookupRate is the reverse lookups a second: beside a scan, they leave most of
// the ceiling to it.
func (e *Engine) lookupRate() int {
	return min(dnsQPS, max(1, e.cfg.Ceiling/4))
}

// askDNS finds the domain controllers, and returns what looks up the name of
// every address, which may run beside the scans. It is nil if DNS is not asked.
func (e *Engine) askDNS(ctx context.Context) (lookups func(ctx context.Context, qps int) error, err error) {
	const id, title, order = "dns", "DNS", 3
	if err := e.wait(ctx); err != nil {
		return nil, err
	}
	server, domain, why := e.resolver()
	if why != "" {
		e.setStep(id, title, order, "skipped", why, 0, 0, 0)
		e.log("warn", "DNS: %s", why)
		return nil, nil
	}
	pending, err := e.store.Pending(id, e.addrs)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	total, done := len(e.addrs), len(e.addrs)-len(pending)
	found := map[netip.Addr]bool{}
	var problems []string
	problem := func(err error) {
		if err == nil || ctx.Err() != nil {
			return
		}
		e.log("warn", "DNS: %v", err)
		if len(problems) < 3 {
			problems = append(problems, err.Error())
		}
	}
	take := func(ev []core.Evidence) {
		e.record(ev...)
		for _, x := range ev {
			found[x.Addr] = true
		}
	}
	if e.dns.IsValid() && !e.scope.Contains(server.Addr()) {
		e.log("warn", "DNS server %s is outside the targets; asking it because --dns names it", server)
	}
	e.setStep(id, title, order, "running", "", total, done, 0)

	if domain != "" {
		ev, err := dnsdisc.DomainControllers(ctx, server, domain)
		take(ev)
		problem(err)
		for _, x := range ev {
			if e.scope.Contains(x.Addr) && !slices.Contains(e.dcs, x.Addr) {
				e.dcs = append(e.dcs, x.Addr)
				if e.cfg.ADUser != "" && e.cfg.ADRoots != nil && e.cfg.DCName == "" {
					e.log("warn", "DNS calls the controller at %s %q. A name from DNS is not checked against its certificate; pass --dc-name if that is right", x.Addr, x.Name)
				}
			}
		}
		if e.cfg.ZoneTransfer {
			if err := e.wait(ctx); err != nil {
				return nil, err
			}
			ev, err := dnsdisc.ZoneTransfer(ctx, server, domain)
			take(ev)
			problem(err)
		}
	}

	return func(ctx context.Context, qps int) error {
		for chunk := range slices.Chunk(pending, dnsChunk) {
			if err := e.wait(ctx); err != nil {
				return err
			}
			var ev []core.Evidence
			err := dnsdisc.Reverse(ctx, server, chunk, qps, func(x core.Evidence) { ev = append(ev, x) })
			take(ev)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				problem(err)
				if strings.Contains(err.Error(), "not answering") {
					break
				}
				continue
			}
			e.check(e.store.SetCoverage(id, core.CoverageDone, chunk))
			done += len(chunk)
			e.setStep(id, title, order, "running", "", total, done, len(found))
		}
		status := "done"
		if len(problems) > 0 {
			status = "failed"
		}
		e.setStep(id, title, order, status, strings.Join(problems, "; "), total, done, len(found))
		return nil
	}, nil
}

// directoryAddress chooses the domain controller and how it may be reached.
func (e *Engine) directoryAddress() (target string, dc netip.Addr, why string) {
	// reachable reports whether a port of the controller may be used.
	reachable := func(a netip.Addr, port int) bool {
		return !e.scope.Excluded(a) && e.allowed(a, tcp, port)
	}
	candidates := e.dcs
	if e.dc.IsValid() {
		candidates = []netip.Addr{e.dc.Addr()}
	}
	for _, a := range candidates {
		if port := int(e.dc.Port()); e.dc.IsValid() && port != 0 {
			if reachable(a, port) {
				return e.dc.String(), a, ""
			}
			continue
		}
		plain, secure := reachable(a, 389), reachable(a, 636)
		switch {
		case plain && secure:
			return a.String(), a, ""
		case plain:
			return "ldap://" + a.String(), a, ""
		case secure:
			return "ldaps://" + a.String(), a, ""
		}
	}
	if len(candidates) > 0 {
		return "", dc, "the domain controller's LDAP ports are excluded or not approved"
	}
	return "", dc, "no domain controller in scope is known; name one with --dc"
}

// askDirectory reads what a domain controller tells anyone and, with an
// account, its computers, DNS zones and subnets. It binds once.
func (e *Engine) askDirectory(ctx context.Context) error {
	const id, title, order = "ad", "Active Directory", 4
	if err := e.wait(ctx); err != nil {
		return err
	}
	target, dc, why := e.directoryAddress()
	if why != "" {
		e.setStep(id, title, order, "skipped", why, 0, 0, 0)
		return nil
	}
	e.setStep(id, title, order, "running", "", 0, 0, 0)
	status, note := "done", "no account given: basic domain details only"
	found := map[netip.Addr]bool{}

	info, err := addisc.RootDSE(ctx, target)
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		status, note = "failed", err.Error()
		e.log("warn", "directory: %v", err)
	default:
		found[dc] = true
		e.log("info", "directory: domain %s, controller %s", info.Domain, info.DCName)
		e.record(core.Evidence{Addr: dc, Source: "ad:rootdse", Kind: core.KindAnswered,
			Detail: "domain controller of " + info.Domain, Name: strings.ToLower(info.DCName), Time: time.Now()})
	}

	if e.cfg.ADUser != "" {
		server, _, _ := e.resolver()
		var opts []addisc.Option
		if e.cfg.ADRoots != nil {
			opts = append(opts, addisc.VerifyTLS(e.cfg.ADRoots), addisc.ServerName(e.cfg.DCName))
		} else {
			e.log("warn", "directory: signing in without checking the certificate of %s (--ad-insecure): whoever answers there gets the password", dc)
		}
		res, err := addisc.Query(ctx, target, e.cfg.ADUser, e.cfg.ADPassword, server, opts...)
		e.record(res.Evidence...)
		for _, x := range res.Evidence {
			found[x.Addr] = true
		}
		for _, p := range res.Subnets {
			if !slices.ContainsFunc(e.addrs, p.Contains) {
				e.log("warn", "the directory lists subnet %s, which is not in scope and is not probed", p)
			}
		}
		if n := len(res.Unresolved); n > 0 {
			e.log("warn", "directory: no address found for %s, such as %s", count(n, "computer"), res.Unresolved[0])
		}
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, addisc.ErrBadCredentials):
			status, note = "failed", "the account was rejected; it is not tried again"
			e.log("error", "directory: %v", err)
		case err != nil:
			status, note = "failed", err.Error()
			e.log("warn", "directory: %v", err)
		default:
			status, note = "done", "read with the account "+e.cfg.ADUser
		}
	}
	e.setStep(id, title, order, status, note, 1, 1, len(found))
	return nil
}

// smb asks hosts with SMB open to describe themselves, anonymously.
func (e *Engine) smb(ctx context.Context) error {
	const id, title, order = "smb", "SMB identification", 9
	if err := e.wait(ctx); err != nil {
		return err
	}
	skip := func(why string) error {
		e.setStep(id, title, order, "skipped", why, 0, 0, 0)
		return nil
	}
	if e.cfg.NoNXC {
		return skip("--no-nxc")
	}
	bin, ok := e.sys.NXC()
	if !ok {
		return skip("NetExec is not installed")
	}
	if e.excludedPorts.has(tcp, 445) {
		return skip("port 445 is excluded")
	}
	known, err := e.store.Addresses()
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	var open []netip.Addr
	ot := 0 // signing in and identifying is more than the approved-port probe
	for _, a := range known {
		if !e.scope.Contains(a) || e.own[a] || !e.allowed(a, tcp, 445) {
			continue
		}
		d, err := e.store.HostDetail(a)
		if err != nil {
			return fmt.Errorf("database: %w", err)
		}
		if slices.Contains(d.Host.OpenPorts, "445/tcp") && !slices.Contains(d.Host.Flags, core.FlagAllPortsOpen) {
			if e.scope.OT(a) {
				ot++
			} else {
				open = append(open, a)
			}
		}
	}
	var otNote string
	if ot > 0 {
		otNote = count(ot, "address") + " in OT ranges with SMB open not asked"
	}
	if len(open) == 0 {
		if ot > 0 {
			return skip(otNote + "; no other host with SMB open")
		}
		return skip("no host with SMB open")
	}
	pending, err := e.store.Pending(id, open)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	total, done := len(open), len(open)-len(pending)
	var careful, normal []netip.Addr
	for _, a := range pending {
		if e.scope.Careful(a) {
			careful = append(careful, a)
		} else {
			normal = append(normal, a)
		}
	}
	found := 0
	status, note := "done", otNote
	e.setStep(id, title, order, "running", note, total, done, 0)
	for _, set := range []struct {
		addrs   []netip.Addr
		threads int
	}{{normal, min(smbThreads, e.cfg.Ceiling)}, {careful, 1}} {
		for chunk := range slices.Chunk(set.addrs, smbChunk) {
			if err := e.wait(ctx); err != nil {
				return err
			}
			ev, err := nxc.SMB(ctx, bin, chunk, set.threads)
			e.record(ev...)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var answered []netip.Addr
			for _, x := range ev {
				if !slices.Contains(answered, x.Addr) {
					answered = append(answered, x.Addr)
				}
			}
			e.check(e.store.SetCoverage(id, core.CoverageDone, answered))
			done += len(answered)
			found += len(answered)
			if err != nil {
				status, note = "failed", err.Error()
				e.log("warn", "SMB: %v", err)
			}
		}
	}
	e.setStep(id, title, order, status, note, total, done, found)
	return nil
}
