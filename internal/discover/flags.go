package discover

import (
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/store"
)

const (
	sharedMACOver = 8  // more addresses than this behind one MAC is proxy ARP
	identicalFrom = 16 // this many hosts of a subnet with one port set is suspect
	// A subnet of at least blanketFrom addresses where blanketShare percent
	// answer one kind of ping and nothing else has something answering for it.
	blanketFrom  = 16
	blanketShare = 90
	// Replies further apart than this may have taken different routes.
	sameRoute = 24 * time.Hour
)

// pingReplies are the ICMP answers a firewall may give for addresses behind it.
var pingReplies = map[string]bool{"echo-reply": true, "timestamp-reply": true, "addressmask-reply": true}

// hops is how far a reply with this TTL has come, taking the usual starts.
func hops(ttl int) int {
	for _, start := range []int{32, 64, 128} {
		if ttl <= start {
			return start - ttl
		}
	}
	return 255 - ttl
}

// ttlMismatch reports whether nmap's replies from one address, close in time,
// came from different distances.
func ttlMismatch(ev []core.Evidence) bool {
	var replies []core.Evidence
	for _, x := range ev {
		if x.Kind == core.KindAnswered && x.TTL > 0 && strings.HasPrefix(x.Source, "nmap:") {
			replies = append(replies, x)
		}
	}
	slices.SortFunc(replies, func(a, b core.Evidence) int { return a.Time.Compare(b.Time) })
	for i := 1; i < len(replies); i++ {
		a, b := replies[i-1], replies[i]
		if hops(a.TTL) != hops(b.TTL) && b.Time.Sub(a.Time) < sameRoute {
			return true
		}
	}
	return false
}

func isNotFound(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// allPortsOpen records that an address accepted connections on every control
// port. It stays flagged in later runs.
func (e *Engine) allPortsOpen(a netip.Addr) {
	d, err := e.store.HostDetail(a)
	if err != nil {
		e.check(err)
		return
	}
	if !slices.Contains(d.Host.Flags, core.FlagAllPortsOpen) {
		e.check(e.store.SetFlags(a, append(d.Host.Flags, core.FlagAllPortsOpen)))
		e.logOnce("warn", a.String()+" accepts connections on random ports: its open ports are likely false")
	}
	e.canaries.drop(a)
}

// analyze sets the doubt flags that depend on more than one observation.
func (e *Engine) analyze() {
	e.order.Lock()
	defer e.order.Unlock()
	addrs, err := e.store.Addresses()
	if err != nil {
		e.check(err)
		return
	}
	type host struct {
		addr      netip.Addr
		flags     []string
		macs      []string
		portSet   string
		resetOnly bool
		pingOnly  string // the one kind of ping reply, if it gave nothing else
		ttl       bool
	}
	var hosts []host
	byMAC := map[string]int{}
	type shape struct {
		subnet netip.Prefix
		ports  string
	}
	byShape := map[shape]int{}
	byPing := map[shape]int{} // shape.ports holds the kind of reply here
	for _, a := range addrs {
		if !e.scope.Contains(a) {
			continue
		}
		d, err := e.store.HostDetail(a)
		if err != nil {
			e.check(err)
			return
		}
		h := host{addr: a, flags: d.Host.Flags, macs: d.Host.MACs, portSet: strings.Join(d.Host.OpenPorts, ",")}
		reset, other := false, false
		pings := map[string]bool{}
		for _, x := range d.Evidence {
			reason, _, _ := strings.Cut(x.Detail, " ")
			switch {
			// What was read while nmap ran is in its result too.
			case x.Source == core.SourceLive:
			// IP traffic from the address may be the very reply to our probe,
			// heard a second time: it is no second sign of life.
			case x.Kind == core.KindSeen:
				other = other || x.Source != "passive:ip"
			case x.Kind != core.KindAnswered:
			case reason == "reset" || reason == "conn-refused":
				reset = true
			case x.Source == "nmap:ping" && pingReplies[reason]:
				pings[reason] = true
			default:
				other = true
			}
		}
		h.resetOnly = reset && !other && len(pings) == 0 && h.portSet == ""
		if len(pings) == 1 && !reset && !other && h.portSet == "" {
			for reason := range pings {
				h.pingOnly = reason
				byPing[shape{subnetOf(a), reason}]++
			}
		}
		h.ttl = ttlMismatch(d.Evidence)
		for _, m := range h.macs {
			byMAC[m]++
		}
		if h.portSet != "" {
			byShape[shape{subnetOf(a), h.portSet}]++
		}
		hosts = append(hosts, h)
	}
	for _, h := range hosts {
		flags := slices.DeleteFunc(slices.Clone(h.flags), func(f string) bool {
			return f == core.FlagSharedMAC || f == core.FlagResetOnlyAnswer || f == core.FlagIdenticalPorts ||
				f == core.FlagTTLMismatch || f == store.FlagBlanketReply
		})
		if h.ttl {
			flags = append(flags, core.FlagTTLMismatch)
		}
		n := subnetOf(h.addr)
		if total := e.inSubnet[n]; h.pingOnly != "" && total >= blanketFrom &&
			byPing[shape{n, h.pingOnly}]*100 >= total*blanketShare {
			flags = append(flags, store.FlagBlanketReply)
		}
		if slices.ContainsFunc(h.macs, func(m string) bool { return byMAC[m] > sharedMACOver }) {
			flags = append(flags, core.FlagSharedMAC)
		}
		if h.resetOnly {
			flags = append(flags, core.FlagResetOnlyAnswer)
		}
		if h.portSet != "" && byShape[shape{subnetOf(h.addr), h.portSet}] >= identicalFrom {
			flags = append(flags, core.FlagIdenticalPorts)
		}
		slices.Sort(flags)
		// This runs after every slice: nothing is written for what has not changed.
		if !slices.Equal(flags, h.flags) {
			e.check(e.store.SetFlags(h.addr, flags))
		}
	}
}
