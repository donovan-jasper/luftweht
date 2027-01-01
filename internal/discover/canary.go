package discover

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
)

const (
	// failuresToPause is how many checks in a row must fail to pause the run.
	failuresToPause = 3
	probeSide       = 32 // candidates probed at once when the one in use fails
	elsewhereMost   = 64 // candidates of other subnets one link check may try
	pauseNote       = "canary %s failed %d times in a row; check the link, then resume"
)

// verdict says what a subnet's silence is worth.
type verdict int

const (
	vouched   verdict = iota // its canary answered throughout
	unvouched                // it has no canary, so nothing can be said
	broken                   // its canary, or the link, failed
)

// canaries holds known open TCP ports of each routed subnet, one in use and the
// rest standing by. While one answers, silence from that subnet can be believed.
type canaries struct {
	e *Engine

	mu     sync.Mutex
	by     map[netip.Prefix]*canary
	active map[netip.Prefix]int // running groups
	loaded bool
	banned map[netip.Addr]bool // addresses that answer everything
	dead   map[netip.Addr]bool // did not answer when last probed
	blamed map[*canary]bool    // their silence paused the run

	link canary // the check for subnets without a canary; it has no targets
}

type canary struct {
	mu                         sync.Mutex       // one check at a time
	targets                    []netip.AddrPort // the first is in use; guarded by canaries.mu
	started, failedAt, counted time.Time
	fails                      int
	// lost is set while it stays silent although the link is up, or after the
	// operator resumed past it. Guarded by canaries.mu.
	lost bool
}

func newCanaries(e *Engine) *canaries {
	c := &canaries{e: e, by: map[netip.Prefix]*canary{}, active: map[netip.Prefix]int{}, banned: map[netip.Addr]bool{},
		dead: map[netip.Addr]bool{}, blamed: map[*canary]bool{}}
	for _, ap := range e.known {
		c.offer(ap)
	}
	return c
}

// offer makes ap a candidate of its subnet, one to a machine.
func (c *canaries) offer(ap netip.AddrPort) {
	a := ap.Addr()
	if !c.e.scope.Contains(a) || !c.e.allowed(a, tcp, int(ap.Port())) || c.e.own[a] {
		return
	}
	if _, attached := c.e.attached(a); attached {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.banned[a] {
		return
	}
	x := c.by[subnetOf(a)]
	if x == nil {
		x = &canary{}
		c.by[subnetOf(a)] = x
	}
	switch i := slices.IndexFunc(x.targets, func(t netip.AddrPort) bool { return t.Addr() == a }); {
	case i < 0:
		x.targets = append(x.targets, ap)
	case c.dead[a]:
		// That port stopped answering; this one was just seen open.
		x.targets[i] = ap
		delete(c.dead, a)
	}
}

// drop forgets the candidate on an address that answers everything.
func (c *canaries) drop(a netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.banned[a] = true
	if x := c.by[subnetOf(a)]; x != nil {
		x.targets = slices.DeleteFunc(x.targets, func(t netip.AddrPort) bool { return t.Addr() == a })
		if len(x.targets) == 0 {
			delete(c.by, subnetOf(a))
		}
	}
}

// load takes candidates from the open ports of an earlier run, the most
// recently seen first.
func (c *canaries) load() error {
	if c.loaded {
		return nil
	}
	c.loaded = true
	addrs, err := c.e.store.Addresses()
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	var open []core.Port
	for _, a := range addrs {
		d, err := c.e.store.HostDetail(a)
		if err != nil {
			return fmt.Errorf("database: %w", err)
		}
		if slices.Contains(d.Host.Flags, core.FlagAllPortsOpen) {
			continue
		}
		for _, p := range d.Ports {
			if p.Proto == tcp && p.State == core.StateOpen {
				open = append(open, p)
			}
		}
	}
	slices.SortStableFunc(open, func(a, b core.Port) int { return b.Time.Compare(a.Time) })
	for _, p := range open {
		c.offer(netip.AddrPortFrom(p.Addr, uint16(p.Number)))
	}
	return nil
}

func (c *canaries) get(n netip.Prefix) *canary {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.by[n]
}

func (c *canaries) enter(subnets []netip.Prefix, delta int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range subnets {
		c.active[n] += delta
	}
}

// targets copies the candidates of a subnet, the one in use first.
func (c *canaries) targets(x *canary) []netip.AddrPort {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(x.targets)
}

// firstAnswering probes targets, a few at a time, until one answers.
func (c *canaries) firstAnswering(ctx context.Context, targets []netip.AddrPort) (netip.AddrPort, bool) {
	for batch := range slices.Chunk(targets, probeSide) {
		answered := make([]bool, len(batch))
		var wg sync.WaitGroup
		for i, target := range batch {
			wg.Add(1)
			go func() {
				defer wg.Done()
				answered[i] = c.e.sys.Probe(ctx, target) == nil
			}()
		}
		wg.Wait()
		if ctx.Err() != nil {
			break
		}
		c.mu.Lock()
		for i, target := range batch {
			if answered[i] {
				delete(c.dead, target.Addr())
			} else {
				c.dead[target.Addr()] = true
			}
		}
		c.mu.Unlock()
		if i := slices.Index(answered, true); i >= 0 {
			return batch[i], true
		}
	}
	return netip.AddrPort{}, false
}

// standIn probes the other candidates and puts the first that answers in use.
func (c *canaries) standIn(ctx context.Context, x *canary, others []netip.AddrPort) (netip.AddrPort, bool) {
	other, found := c.firstAnswering(ctx, others)
	if !found {
		return other, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if at := slices.Index(x.targets, other); at > 0 {
		// The one that failed goes to the back of the line.
		failed := x.targets[0]
		x.targets = slices.Delete(x.targets, at, at+1)
		x.targets = append(x.targets[1:], failed)
		x.targets = slices.Insert(x.targets, 0, other)
	}
	return other, true
}

// elsewhere lists candidates outside a subnet, the ones in use first, and the
// canaries they belong to. The zero prefix leaves no subnet out.
func (c *canaries) elsewhere(except netip.Prefix) (targets []netip.AddrPort, owners []*canary) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var subnets []netip.Prefix
	for n, x := range c.by {
		if n != except && !x.lost && len(x.targets) > 0 {
			subnets = append(subnets, n)
		}
	}
	slices.SortFunc(subnets, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	for i, more := 0, true; more && len(targets) < elsewhereMost; i++ {
		more = false
		for _, n := range subnets {
			if x := c.by[n]; i < len(x.targets) && len(targets) < elsewhereMost {
				targets, more = append(targets, x.targets[i]), true
				if i == 0 {
					owners = append(owners, x)
				}
			}
		}
	}
	return targets, owners
}

func (c *canaries) isLost(x *canary) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return x.lost
}

func (c *canaries) setLost(x *canary, lost bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	x.lost = lost
}

// usable reports whether a subnet has a canary that can vouch for it.
func (c *canaries) usable(n netip.Prefix) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	x := c.by[n]
	return x != nil && !x.lost && len(x.targets) > 0
}

// pause stops the run until the operator has looked at the link.
func (c *canaries) pause(target netip.AddrPort, owners []*canary) {
	note := fmt.Sprintf(pauseNote, target, failuresToPause)
	c.mu.Lock()
	c.e.check(c.e.store.SetPaused(true, note))
	for _, x := range owners {
		c.blamed[x] = true
	}
	c.mu.Unlock()
	c.e.log("error", "%s", note)
}

// blame remembers the canary an earlier run paused for, as its note names it.
func (c *canaries) blame(note string) {
	rest, ok := strings.CutPrefix(note, "canary ")
	if !ok {
		return
	}
	name, _, _ := strings.Cut(rest, " ")
	ap, err := netip.ParseAddrPort(name)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if x := c.by[subnetOf(ap.Addr())]; x != nil {
		c.blamed[x] = true
	}
}

// excuse takes a resume as the operator's word that the link was looked at: the
// canaries that paused the run do not pause it again until they have answered.
// Their subnets' silence is unverified meanwhile.
func (c *canaries) excuse() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.blamed) == 0 {
		return
	}
	paused, err := c.e.store.Paused()
	if err != nil || paused {
		c.e.check(err)
		return
	}
	for x := range c.blamed {
		x.lost = true
	}
	clear(c.blamed)
}

// count adds one failed check to x. It reports whether that is enough to act.
// The caller holds x.mu.
func (c *canaries) count(x *canary) bool {
	now := time.Now()
	x.failedAt = now
	// Several groups ending together are one failure, not several.
	if now.Sub(x.counted) >= c.e.sys.CanaryEvery/2 {
		x.fails++
		x.counted = now
	}
	if x.fails < failuresToPause {
		return false
	}
	x.fails = 0
	return true
}

// check probes the subnet's canary, unless a probe has started since the given
// time. A canary that does not answer while another candidate does is replaced:
// the machine is gone, not the link. One that stays silent while canaries of
// other subnets answer is set aside. ok is false if the subnet has no canary
// that can vouch for it.
func (c *canaries) check(ctx context.Context, n netip.Prefix, since time.Time) (target netip.AddrPort, ok bool) {
	c.excuse()
	x := c.get(n)
	if x == nil {
		return target, false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	targets := c.targets(x)
	if len(targets) == 0 {
		return target, false
	}
	target = targets[0]
	if x.started.After(since) || ctx.Err() != nil {
		return target, !c.isLost(x)
	}
	x.started = time.Now()
	err := c.e.sys.Probe(ctx, target)
	if err != nil && ctx.Err() == nil {
		c.mu.Lock()
		c.dead[target.Addr()] = true
		c.mu.Unlock()
		if other, found := c.standIn(ctx, x, targets[1:]); found {
			c.e.log("warn", "canary %s did not answer but %s did; using %s", target, other, other)
			target, err = other, nil
		}
	}
	switch {
	case ctx.Err() != nil:
	case err == nil:
		x.fails = 0
		c.setLost(x, false)
	case c.isLost(x):
		x.failedAt = time.Now()
	case c.count(x):
		others, _ := c.elsewhere(n)
		if other, up := c.firstAnswering(ctx, others); up {
			c.setLost(x, true)
			c.e.log("warn", "canary %s stopped answering but %s does: the link is up, and silence in %s is unverified", target, other, n)
		} else if ctx.Err() == nil {
			c.pause(target, []*canary{x})
		}
	}
	return target, !c.isLost(x)
}

// linkUp is the check for a subnet without a canary: one elsewhere must answer.
// It reports whether none has failed to since start, and is true if there is
// none to ask.
func (c *canaries) linkUp(ctx context.Context, n netip.Prefix, start, finished time.Time) (netip.AddrPort, bool) {
	c.excuse()
	targets, owners := c.elsewhere(n)
	if len(targets) == 0 {
		return netip.AddrPort{}, true
	}
	x := &c.link
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.started.After(finished) && ctx.Err() == nil {
		x.started = time.Now()
		switch _, up := c.firstAnswering(ctx, targets); {
		case ctx.Err() != nil:
		case up:
			x.fails = 0
		case c.count(x):
			c.pause(targets[0], owners)
		}
	}
	return targets[0], x.failedAt.Before(start)
}

// judge says what the silence of a group that ran from start to finished is
// worth in a subnet, and names the canary that says so.
func (c *canaries) judge(ctx context.Context, n netip.Prefix, start, finished time.Time) (netip.AddrPort, verdict) {
	if target, ok := c.check(ctx, n, finished); ok {
		if c.failedSince(n, start) {
			return target, broken
		}
		return target, vouched
	}
	if target, up := c.linkUp(ctx, n, start, finished); !up {
		return target, broken
	}
	return netip.AddrPort{}, unvouched
}

func (c *canaries) failedSince(n netip.Prefix, t time.Time) bool {
	x := c.get(n)
	if x == nil {
		return false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return !x.failedAt.Before(t)
}

// monitor checks, at intervals, the canary of every subnet being scanned.
func (c *canaries) monitor(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(c.e.sys.CanaryEvery)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			c.mu.Lock()
			var running []netip.Prefix
			for n, groups := range c.active {
				if groups > 0 {
					running = append(running, n)
				}
			}
			c.mu.Unlock()
			now := time.Now()
			for _, n := range running {
				if _, ok := c.check(ctx, n, now); !ok {
					c.linkUp(ctx, n, now, now)
				}
			}
		}
	}()
	return func() {
		cancel()
		wg.Wait()
	}
}
