// Package discover runs the discovery steps in order, cheapest first, and
// records what each one proved so that no proven work is repeated.
package discover

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/imports"
	"github.com/donovan-jasper/luftweht/internal/nmapx"
	"github.com/donovan-jasper/luftweht/internal/scope"
)

const (
	defaultParallel = 16
	maxParallel     = 256
	ceilingDirect   = 1000 // probes a second on a shared path
	ceilingVPN      = 200
)

// ErrIncomplete means the run finished with work that could not be proven.
var ErrIncomplete = errors.New("discovery is incomplete: some results could not be proven; run the same command again")

// Config says what to scan and how.
type Config struct {
	Engagement                string
	Targets, Exclude, Careful []string
	OT                        []string
	ExcludePorts, OTPorts     string
	Known                     []string // canaries, IP:PORT
	Ceiling                   int      // probes a second on shared paths; 0 means the default
	VPN                       bool
	NoUDP, NoNXC, NoPassive   bool
	Iface                     string
	Imports                   []string // FILE[:FORMAT[:DATE]]
	DNS                       string   // IP or IP:PORT
	Domain                    string
	DC                        string // domain controller, IP or IP:PORT
	ADUser, ADPassword        string
	ADRoots                   *x509.CertPool
	ADInsecure                bool   // sign in without checking the controller's certificate
	DCName                    string // the name on that certificate
	ZoneTransfer              bool
	Parallel                  int // nmap processes side by side
	GroupSize                 int // addresses per nmap process; 0 chooses
	Repeat                    int
	Every                     time.Duration
	Resume                    bool   // clear a pause left by an earlier run
	NmapBin, ServicesFile     string // ServicesFile is found from NmapBin when empty
}

// Engine runs one discovery.
type Engine struct {
	cfg   Config
	sys   System
	store core.Writer
	scope *scope.Scope

	excludedPorts, otPorts portSet
	top100TCP, top100UDP   []int
	top1000TCP, top1000UDP []int

	imports []imported
	known   []netip.AddrPort
	dns     netip.AddrPort // --dns
	dc      netip.AddrPort // --dc; port 0 means the usual ones

	links []Link
	own   map[netip.Addr]bool

	addrs    []netip.Addr
	canaries *canaries
	nextARP  time.Time    // when the next port scan on a link may start
	reserved atomic.Int64 // probes a second of the ceiling used beside nmap

	// How nmap has been doing. Only the goroutine that starts it uses these.
	nmapWorked, nmapPaused, nmapGaveUp bool
	streak, waits                      int       // failures in a row, and waits for them
	retryAt                            time.Time // no process starts before this

	// linkSide is the port scans of attached addresses that may run side by side.
	linkSide int

	// What identifying open ports has tried and done in this run. Written under
	// mu; probes is the filtered probe file, once written.
	probes          string
	tried           map[portID]bool
	identifiedSet   map[netip.Addr]bool
	identifiedHosts int
	versionFailed   int

	// lost is what nmap could not prove in this run, by step and address; it is
	// not sent again before the next run. Written under mu.
	lost map[string]map[netip.Addr]string

	// Addresses whose silence an earlier run left unverified, and those sent
	// again in this one, by step.
	inherited, resent map[string]map[netip.Addr]bool
	rows              map[string]*progress // the latest dashboard row of each scan

	inSubnet map[netip.Prefix]int // in-scope addresses of each subnet

	outMu sync.Mutex
	out   io.Writer

	// order serializes the recording of results with what is heard passively,
	// so that coverage is never written over a newer sign of life.
	order sync.Mutex

	mu       sync.Mutex
	woken    map[netip.Addr]time.Time // first sign of life heard passively
	heard    map[netip.Addr]bool      // addresses with a sign of life
	logged   map[string]bool
	dcs      []netip.Addr // domain controllers DNS named
	unproven map[string]map[netip.Addr]bool
	steps    map[string]core.StepProgress
	storeErr error
}

type imported struct {
	path string
	ev   []core.Evidence
}

// New checks everything that can be checked before the first packet.
func New(store core.Writer, cfg Config, sys System, out io.Writer) (*Engine, error) {
	e := &Engine{cfg: cfg, sys: sys, store: store, out: out,
		own: map[netip.Addr]bool{}, woken: map[netip.Addr]time.Time{}, heard: map[netip.Addr]bool{},
		logged: map[string]bool{}, unproven: map[string]map[netip.Addr]bool{},
		lost:      map[string]map[netip.Addr]string{},
		inSubnet:  map[netip.Prefix]int{},
		inherited: map[string]map[netip.Addr]bool{}, resent: map[string]map[netip.Addr]bool{},
		tried: map[portID]bool{}, identifiedSet: map[netip.Addr]bool{},
		rows:  map[string]*progress{},
		steps: map[string]core.StepProgress{}}
	var err error
	e.scope, err = scope.Parse(scope.Options{Targets: cfg.Targets, Exclude: cfg.Exclude, Careful: cfg.Careful, OT: cfg.OT})
	if err != nil {
		return nil, err
	}
	switch {
	case cfg.Ceiling < 0:
		return nil, errors.New("the ceiling cannot be negative")
	case cfg.Parallel < 0 || cfg.Parallel > maxParallel:
		return nil, fmt.Errorf("parallel must be from 1 to %d", maxParallel)
	case cfg.Repeat < 0 || cfg.Repeat > 0 && cfg.Every <= 0:
		return nil, errors.New("repeating needs a count and an interval")
	case cfg.ADUser != "" && cfg.ADPassword == "":
		return nil, errors.New("the directory account has no password")
	case cfg.ADRoots != nil && cfg.ADInsecure:
		return nil, errors.New("give --ad-ca or --ad-insecure, not both")
	case cfg.ADUser != "" && cfg.ADRoots == nil && !cfg.ADInsecure:
		return nil, errors.New("signing in needs --ad-ca to check the domain controller's certificate, or --ad-insecure to send the password without checking it")
	case cfg.ADUser != "" && cfg.ADRoots != nil && cfg.DCName == "" && cfg.DC == "":
		return nil, errors.New("signing in with --ad-ca needs --dc-name (or --dc): names learned from DNS are not trusted")
	}
	if e.cfg.Ceiling == 0 {
		e.cfg.Ceiling = ceilingDirect
		if cfg.VPN {
			e.cfg.Ceiling = ceilingVPN
		}
	}
	// Every attached address has a process of its own, so unless told otherwise
	// as many of those run as there can be.
	e.linkSide = e.cfg.Parallel
	if e.cfg.Parallel == 0 {
		e.cfg.Parallel, e.linkSide = defaultParallel, maxParallel
	}
	if e.excludedPorts, err = parsePorts(cfg.ExcludePorts, tcp, udp, sctp); err != nil {
		return nil, fmt.Errorf("excluded ports: %w", err)
	}
	if e.otPorts, err = parsePorts(cfg.OTPorts, tcp); err != nil {
		return nil, fmt.Errorf("OT ports: %w", err)
	}
	for _, s := range cfg.Known {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return nil, fmt.Errorf("known port %q: want IP:PORT", s)
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if !e.scope.Contains(ap.Addr()) || !e.allowed(ap.Addr(), tcp, int(ap.Port())) {
			return nil, fmt.Errorf("known port %s is out of scope, excluded or not an approved OT port", s)
		}
		e.known = append(e.known, ap)
	}
	if cfg.DNS != "" {
		if e.dns, err = parseServer(cfg.DNS, 53); err != nil {
			return nil, fmt.Errorf("DNS server: %w", err)
		}
	}
	if cfg.DC != "" {
		if e.dc, err = parseServer(cfg.DC, 0); err != nil {
			return nil, fmt.Errorf("domain controller: %w", err)
		}
		if !e.scope.Contains(e.dc.Addr()) {
			return nil, fmt.Errorf("--dc %s is outside the targets or excluded, and nothing is sent there", cfg.DC)
		}
	}
	for _, spec := range cfg.Imports {
		path, format, exported, err := parseImport(spec)
		if err != nil {
			return nil, err
		}
		ev, err := imports.ParseFile(path, format, exported)
		if err != nil {
			return nil, fmt.Errorf("import: %w", err)
		}
		e.imports = append(e.imports, imported{path, ev})
	}
	if err := e.loadPorts(); err != nil {
		return nil, err
	}
	links, own, err := sys.Links()
	if err != nil {
		return nil, fmt.Errorf("network interfaces: %w", err)
	}
	// Every attached link counts, whatever --iface says about listening: a
	// segment mistaken for a routed one would get ARP at an unlimited rate.
	e.links = links
	for _, a := range own {
		e.own[a.Unmap().WithZone("")] = true
	}
	e.addrs = e.scope.Addresses()
	e.canaries = newCanaries(e)
	return e, nil
}

func parseServer(s string, port uint16) (netip.AddrPort, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a.Unmap(), port), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("%q: want an IP address, optionally with a port", s)
	}
	return ap, nil
}

// parseImport reads FILE[:FORMAT[:DATE]]. A name that is a file is taken whole.
func parseImport(spec string) (path, format string, exported time.Time, err error) {
	if _, err := os.Stat(spec); err == nil {
		return spec, "", time.Time{}, nil
	}
	parts := strings.SplitN(spec, ":", 3)
	path = parts[0]
	if len(parts) > 1 {
		format = parts[1]
	}
	if len(parts) > 2 {
		for _, layout := range []string{"2006-01-02", time.RFC3339, "2006-01-02T15:04"} {
			if exported, err = time.ParseInLocation(layout, parts[2], time.Local); err == nil {
				return path, format, exported, nil
			}
		}
		return "", "", exported, fmt.Errorf("import %q: the export date is written 2026-01-31", spec)
	}
	return path, format, exported, nil
}

func (e *Engine) loadPorts() error {
	file := e.cfg.ServicesFile
	if file == "" {
		var err error
		if file, err = nmapx.FindServicesFile(e.cfg.NmapBin); err != nil {
			return err
		}
		e.cfg.ServicesFile = file // the probe file is beside it
	}
	var err error
	top := func(proto string, n int) []int {
		ports, terr := nmapx.TopPorts(file, proto, n)
		err = errors.Join(err, terr)
		return ports
	}
	e.top100TCP, e.top1000TCP = top(tcp, 100), top(tcp, 1000)
	if !e.cfg.NoUDP {
		e.top100UDP = coreUDP
		e.top1000UDP = top(udp, 100)
	}
	if err != nil {
		return err
	}
	// The internal service ports go with the top 100, to every machine.
	e.top100TCP = append(e.top100TCP, without(servicePorts, asSet(e.top100TCP))...)
	e.top1000TCP = without(e.top1000TCP, asSet(e.top100TCP))
	e.top1000UDP = without(e.top1000UDP, asSet(e.top100UDP))
	return nil
}

func asSet(ports []int) map[int]bool {
	set := map[int]bool{}
	for _, p := range ports {
		set[p] = true
	}
	return set
}

// allowed reports whether a port of an in-scope address may be probed.
func (e *Engine) allowed(a netip.Addr, proto string, port int) bool {
	return !e.excludedPorts.has(proto, port) && (!e.scope.OT(a) || e.otPorts.has(proto, port))
}

// attached returns the link an address sits on, if any.
func (e *Engine) attached(a netip.Addr) (Link, bool) {
	for _, l := range e.links {
		for _, p := range l.Prefixes {
			if p.Contains(a) && !p.Addr().IsLinkLocalUnicast() {
				return l, true
			}
		}
	}
	return Link{}, false
}

func (e *Engine) printf(format string, args ...any) {
	e.outMu.Lock()
	defer e.outMu.Unlock()
	// Messages carry text from the network: keep it on one line and inert.
	line := strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r >= 0x80 && r < 0xa0 {
			return ' '
		}
		return r
	}, fmt.Sprintf(format, args...))
	fmt.Fprintln(e.out, time.Now().Format("15:04:05")+" "+line)
}

// log writes one line to the run log and the terminal.
func (e *Engine) log(level, format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	e.printf("%s: %s", level, message)
	e.check(e.store.Log(level, message))
}

// logOnce logs a message the first time only.
func (e *Engine) logOnce(level, message string) {
	e.mu.Lock()
	seen := e.logged[message]
	e.logged[message] = true
	e.mu.Unlock()
	if !seen {
		e.log(level, "%s", message)
	}
}

// check remembers the first failure to read or write the database, which ends
// the run.
func (e *Engine) check(err error) {
	if err == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.storeErr == nil {
		e.storeErr = fmt.Errorf("database: %w", err)
	}
}

func (e *Engine) failed() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.storeErr
}

// record stores evidence, marking what is outside the scope.
func (e *Engine) record(ev ...core.Evidence) {
	var in, out []core.Evidence
	for _, x := range ev {
		if e.scope.Contains(x.Addr) {
			in = append(in, x)
		} else {
			out = append(out, x)
		}
	}
	e.check(e.store.AddEvidence(false, in...))
	e.check(e.store.AddEvidence(true, out...))
}

// wait holds the run while it is paused. It returns an error when the run is
// to stop.
func (e *Engine) wait(ctx context.Context) error {
	said := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.failed(); err != nil {
			return err
		}
		paused, err := e.store.Paused()
		if err != nil {
			return fmt.Errorf("database: %w", err)
		}
		if !paused {
			e.canaries.excuse()
			if said {
				e.log("info", "resumed")
			}
			return nil
		}
		if !said {
			e.log("warn", "paused; resume from the dashboard, or start again with --resume")
			said = true
		}
		select {
		case <-ctx.Done():
		case <-time.After(e.sys.PausePoll):
		}
	}
}

func (e *Engine) setStep(id, title string, order int, status, note string, total, done, found int) {
	p := core.StepProgress{ID: id, Title: title, Order: order, Status: status, Note: note,
		Total: total, Done: done, Found: found}
	e.mu.Lock()
	e.steps[id] = p
	e.mu.Unlock()
	e.check(e.store.SetStep(p))
}

// interrupted stops the dashboard showing steps as running after the run ends.
func (e *Engine) interrupted() {
	e.mu.Lock()
	var running []core.StepProgress
	for _, p := range e.steps {
		if p.Status == "running" {
			running = append(running, p)
		}
	}
	e.mu.Unlock()
	for _, p := range running {
		e.setStep(p.ID, p.Title, p.Order, "pending", "interrupted; run again to continue", p.Total, p.Done, p.Found)
	}
}

func count(n int, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	suffix := "s"
	if strings.HasSuffix(thing, "s") {
		suffix = "es"
	}
	return strconv.Itoa(n) + " " + thing + suffix
}

// Run does every step that still has work to do. Cancelling ctx keeps what has
// been proven.
func (e *Engine) Run(ctx context.Context) error {
	if err := e.setUp(); err != nil {
		return err
	}
	stopListening := e.listen(ctx)
	defer stopListening()
	defer e.removeProbeFile()

	err := e.run(ctx)
	stopListening()
	if err == nil && ctx.Err() == nil {
		err = e.settle(ctx)
	}
	e.analyze()
	if cerr := ctx.Err(); cerr != nil {
		e.interrupted()
		e.log("info", "stopped; proven work is kept")
		return cerr
	}
	if err == nil {
		err = e.failed()
	}
	if err != nil {
		return err
	}
	left := 0
	e.mu.Lock()
	for _, m := range e.unproven {
		left += len(m)
	}
	e.mu.Unlock()
	if failed := e.failedSteps(); len(failed) > 0 {
		e.log("warn", "finished, but these steps failed: %s; run the same command again", strings.Join(failed, ", "))
		return fmt.Errorf("%w (failed steps: %s)", ErrIncomplete, strings.Join(failed, ", "))
	}
	if left > 0 {
		e.log("warn", "finished with unproven results; run the same command again")
		return ErrIncomplete
	}
	silent, err := e.countUnverified()
	if err != nil {
		return err
	}
	if silent > 0 {
		e.log("warn", "discovery finished, but no canary vouched for silence at %s: it is not proven", count(silent, "address"))
		return nil
	}
	e.log("info", "discovery finished")
	return nil
}

// countUnverified counts the addresses with unverified silence in any step.
func (e *Engine) countUnverified() (int, error) {
	silent := map[netip.Addr]bool{}
	for _, s := range e.scanSteps() {
		some, err := e.unverified(s, e.addrs)
		if err != nil {
			return 0, err
		}
		for _, a := range some {
			silent[a] = true
		}
	}
	return len(silent), nil
}

// failedSteps names the steps that ended as failed.
func (e *Engine) failedSteps() []string {
	e.mu.Lock()
	var failed []core.StepProgress
	for _, p := range e.steps {
		if p.Status == "failed" {
			failed = append(failed, p)
		}
	}
	e.mu.Unlock()
	slices.SortFunc(failed, func(a, b core.StepProgress) int { return a.Order - b.Order })
	var titles []string
	for _, p := range failed {
		titles = append(titles, p.Title)
	}
	return titles
}

// settle scans what turned up too late for the run itself: during SMB
// identification, or in the last look at the neighbor table.
func (e *Engine) settle(ctx context.Context) error {
	steps := e.scanSteps()
	resent, err := e.reverify(ctx, steps)
	if err != nil {
		return err
	}
	more, err := e.catchUp(ctx)
	if err != nil {
		return err
	}
	// Identification follows whatever was found late.
	if err := e.identify(ctx, true); err != nil || !more && !resent {
		return err
	}
	return e.smb(ctx)
}

func (e *Engine) setUp() error {
	subnets := e.scope.Subnets()
	index := map[netip.Prefix]int{}
	for i, p := range subnets {
		index[p] = i
	}
	totals := make([]int, len(subnets))
	for _, a := range e.addrs {
		totals[index[subnetOf(a)]]++
		e.inSubnet[subnetOf(a)]++
	}
	if err := e.store.SetMeta(e.cfg.Engagement, uint64(len(e.addrs)), subnets, totals); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	if err := e.canaries.load(); err != nil {
		return err
	}
	// A pause for a canary is remembered, so that resuming gets past it.
	if r, ok := e.store.(interface{ Summary() (core.Summary, error) }); ok {
		sum, err := r.Summary()
		if err != nil {
			return fmt.Errorf("database: %w", err)
		}
		if sum.Paused {
			e.canaries.blame(sum.PauseNote)
		}
	}
	if e.cfg.Resume {
		if err := e.store.SetPaused(false, ""); err != nil {
			return fmt.Errorf("database: %w", err)
		}
	}
	// Only a reply or traffic is a sign of life: an address that is merely
	// recorded may wake during the run and must then be scanned again.
	alive, err := e.alive()
	if err != nil {
		return err
	}
	e.mu.Lock()
	for _, a := range alive {
		e.heard[a] = true
	}
	e.mu.Unlock()
	if err := e.listSteps(); err != nil {
		return err
	}
	e.log("info", "discovery of %s in %s started", count(len(e.addrs), "address"), count(len(subnets), "subnet"))
	own := 0
	for _, a := range e.addrs {
		if e.own[a] {
			own++
		}
	}
	if own > 0 {
		e.log("info", "%s of this machine in scope will not be probed", count(own, "address"))
	}
	routed := func(a netip.Addr) bool {
		_, attached := e.attached(a)
		return !attached && !e.own[a]
	}
	if others, _ := e.canaries.elsewhere(netip.Prefix{}); e.cfg.VPN && len(others) == 0 && slices.ContainsFunc(e.addrs, routed) {
		e.log("warn", "NO CANARY: if the VPN drops now, its silence cannot be told from an empty network. Name a known open port with --known IP:PORT")
	}
	var routedAddrs []netip.Addr
	for _, a := range e.addrs {
		if routed(a) {
			routedAddrs = append(routedAddrs, a)
		}
	}
	var work []stepWork
	for _, s := range e.scanSteps() {
		batches, _, err := e.batches(s, routedAddrs, fresh)
		if err != nil {
			return err
		}
		work = append(work, stepWork{s, batches})
	}
	if estimate := e.estimate(work); estimate != "" {
		e.log("info", "%s", estimate)
	}
	return nil
}

// listSteps lists every step that applies to all addresses before any runs, so
// that the map never counts an address as covered while a step is still to come.
// A proof of less than a step would now send, after a change of exclusions or
// OT marks, stops counting at once.
func (e *Engine) listSteps() error {
	// A run that was killed leaves its activity behind.
	if err := e.store.SetActivity("", nil); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	for _, s := range e.scanSteps() {
		pending, err := e.unprobed(s, e.addrs)
		if err != nil {
			return err
		}
		silent, err := e.unverified(s, e.addrs)
		if err != nil {
			return err
		}
		e.inherited[s.id] = map[netip.Addr]bool{}
		for _, a := range silent {
			e.inherited[s.id][a] = true
		}
		ids := []string{s.id}
		if !s.udp {
			ids = append(ids, strings.TrimSuffix(s.id, skippedUDP))
		}
		for _, id := range ids {
			unmet := map[netip.Addr]bool{}
			for need, group := range e.byNeed(s, e.addrs) {
				some, err := e.store.Pending(proofStep(id, need), group)
				if err != nil {
					return fmt.Errorf("database: %w", err)
				}
				for _, a := range some {
					unmet[a] = true
				}
			}
			never, err := e.store.Pending(id, e.addrs)
			if err != nil {
				return fmt.Errorf("database: %w", err)
			}
			for _, a := range never {
				delete(unmet, a)
			}
			stale := slices.SortedFunc(maps.Keys(unmet), netip.Addr.Compare)
			// Partial, so that what was proven is kept and only the rest sent.
			if err := e.store.SetCoverage(id, core.CoveragePartial, stale); err != nil {
				return fmt.Errorf("database: %w", err)
			}
		}
		note := ""
		if len(silent) > 0 {
			note = unverifiedNote(len(silent))
		}
		e.setStep(s.id, s.title, s.order, "pending", note, len(e.addrs), len(e.addrs)-len(pending), 0)
	}
	w, err := e.versionWork()
	if err != nil {
		return err
	}
	if w.identified+w.waiting > 0 {
		e.versionRow(w, "")
	}
	return nil
}

func subnetOf(a netip.Addr) netip.Prefix {
	bits := 24
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p
}

func (e *Engine) run(ctx context.Context) error {
	e.files()
	lookups, err := e.askDNS(ctx)
	if err != nil {
		return err
	}
	if err := e.askDirectory(ctx); err != nil {
		return err
	}
	if err := e.local(ctx, e.addrs, false); err != nil {
		return err
	}

	// Reverse lookups run beside the first scans, on a share of the ceiling.
	looking, stopLooking := context.WithCancel(ctx)
	looked := make(chan error, 1)
	join := sync.OnceValue(func() error { return <-looked })
	defer func() {
		stopLooking()
		join()
	}()
	switch qps := e.lookupRate(); {
	case lookups == nil:
		looked <- nil
	case e.cfg.Ceiling < 2: // nothing to share
		looked <- lookups(looking, qps)
	default:
		e.reserved.Store(int64(qps))
		go func() {
			err := lookups(looking, qps)
			e.reserved.Store(0)
			looked <- err
		}()
	}

	if _, err := e.schedule(ctx); err != nil {
		return err
	}
	if err := join(); err != nil {
		return err
	}
	steps := e.scanSteps()
	if _, err := e.reverify(ctx, steps); err != nil {
		return err
	}
	if _, err := e.catchUp(ctx); err != nil {
		return err
	}
	if err := e.identify(ctx, true); err != nil {
		return err
	}
	if err := e.smb(ctx); err != nil {
		return err
	}
	for i := 0; i < e.cfg.Repeat; i++ {
		if err := e.repeat(ctx, steps); err != nil {
			return err
		}
	}
	return nil
}

// reverify sends again what was silent with nothing to vouch for it: where a
// canary has turned up since, and whatever an earlier run left that way. Each
// address is sent once a run. It reports whether there were any.
func (e *Engine) reverify(ctx context.Context, steps []*scanStep) (sent bool, err error) {
	for _, s := range steps {
		silent, err := e.unverified(s, e.addrs)
		if err != nil {
			return sent, err
		}
		if e.resent[s.id] == nil {
			e.resent[s.id] = map[netip.Addr]bool{}
		}
		var unheard []netip.Addr
		for _, a := range silent {
			if !e.resent[s.id][a] && (e.inherited[s.id][a] || e.canaries.usable(subnetOf(a))) {
				unheard = append(unheard, a)
				e.resent[s.id][a] = true
			}
		}
		if len(unheard) == 0 {
			continue
		}
		e.log("info", "%s: sending %s again, whose silence nothing vouched for", s.title, count(len(unheard), "address"))
		// The row keeps its notes on the addresses the step leaves alone.
		row := e.rows[s.id]
		if row == nil {
			if row, err = e.begin(s); err != nil {
				return sent, err
			}
		}
		sent = true
		if err := e.part(ctx, row, unheard, again); err != nil {
			return sent, err
		}
		if err := e.finish(row); err != nil {
			return sent, err
		}
	}
	if sent {
		e.analyze()
	}
	return sent, nil
}

// catchUp scans again the addresses whose proofs a later sign of life voided,
// and reports whether there were any.
func (e *Engine) catchUp(ctx context.Context) (scanned bool, err error) {
	alive, err := e.alive()
	if err != nil {
		return false, err
	}
	// An attached address heard after the ARP steps is asked again: its ports
	// are only scanned once it has answered ARP.
	var unasked []netip.Addr
	for _, a := range alive {
		if _, ok := e.attached(a); !ok || e.own[a] {
			continue
		}
		ok, err := e.arpAnswered(a)
		if err != nil {
			return false, err
		}
		if !ok {
			unasked = append(unasked, a)
		}
	}
	if len(unasked) > 0 {
		if err := e.local(ctx, unasked, true); err != nil {
			return false, err
		}
	}
	return e.schedule(ctx)
}

// alive lists the in-scope addresses that answered or were seen.
func (e *Engine) alive() ([]netip.Addr, error) {
	addrs, err := e.store.Alive()
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	return slices.DeleteFunc(addrs, func(a netip.Addr) bool { return !e.scope.Contains(a) }), nil
}

// repeat waits, then probes again every address with no sign of life.
func (e *Engine) repeat(ctx context.Context, steps []*scanStep) error {
	e.log("info", "waiting %s before probing silent addresses again", e.cfg.Every)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(e.cfg.Every):
	}
	alive, err := e.alive()
	if err != nil {
		return err
	}
	answered := map[netip.Addr]bool{}
	for _, a := range alive {
		answered[a] = true
	}
	var silent []netip.Addr
	for _, a := range e.addrs {
		if !answered[a] {
			silent = append(silent, a)
		}
	}
	if err := e.local(ctx, silent, true); err != nil {
		return err
	}
	if err := e.scan(ctx, steps[0], silent, force); err != nil {
		return err
	}
	e.analyze()
	if _, err := e.catchUp(ctx); err != nil {
		return err
	}
	if err := e.identify(ctx, true); err != nil {
		return err
	}
	return e.smb(ctx)
}
