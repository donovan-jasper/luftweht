// Package dnsdisc learns hosts from DNS: reverse lookups, the domain
// controller SRV record and, when asked, a zone transfer.
package dnsdisc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/miekg/dns"
)

const (
	defaultQPS   = 50
	maxInFlight  = 64
	queryTimeout = 2 * time.Second
	// deadAfter unanswered lookups with never an answer, the server is taken to
	// be down.
	deadAfter  = 30
	maxRecords = 1 << 20 // from one zone transfer
)

// SystemResolver returns the first name server and the search domain from
// resolv.conf. domain may be empty.
func SystemResolver() (server netip.Addr, domain string, err error) {
	server, domain, err = readResolvConf("/etc/resolv.conf")
	// The systemd-resolved stub hides the real server, which the caller must
	// know to enforce exclusions.
	if err == nil && server == netip.MustParseAddr("127.0.0.53") {
		if s, d, e := readResolvConf("/run/systemd/resolve/resolv.conf"); e == nil {
			return s, d, nil
		}
	}
	return server, domain, err
}

func readResolvConf(path string) (netip.Addr, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return netip.Addr{}, "", fmt.Errorf("dnsdisc: %w", err)
	}
	defer f.Close()
	server, domain := parseResolvConf(f)
	if !server.IsValid() {
		return netip.Addr{}, domain, fmt.Errorf("dnsdisc: no name server in %s", path)
	}
	return server, domain, nil
}

// parseResolvConf takes the first valid nameserver and, as the resolver does,
// the last "domain" or "search" line.
func parseResolvConf(r io.Reader) (server netip.Addr, domain string) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			if a, err := netip.ParseAddr(f[1]); err == nil && !server.IsValid() {
				server = a
			}
		case "domain", "search":
			domain = strings.TrimSuffix(f[1], ".")
		}
	}
	return server, domain
}

// pacer spaces queries evenly, without bursts. A nil pacer does not wait.
type pacer struct {
	mu    sync.Mutex
	next  time.Time
	every time.Duration
}

func (p *pacer) wait(ctx context.Context) error {
	if p == nil {
		return ctx.Err()
	}
	p.mu.Lock()
	at := p.next
	if now := time.Now(); at.Before(now) {
		at = now
	}
	p.next = at.Add(p.every)
	p.mu.Unlock()
	t := time.NewTimer(time.Until(at))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return ctx.Err()
	}
}

func exchangeOnce(ctx context.Context, network string, server netip.AddrPort, m *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, network, server.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	client := &dns.Client{Net: network, Timeout: queryTimeout}
	r, _, err := client.ExchangeWithConnContext(ctx, m, &dns.Conn{Conn: c})
	return r, err
}

// query asks one question: UDP with one retry, then TCP if truncated. Every
// packet sent waits for the pacer.
func query(ctx context.Context, p *pacer, server netip.AddrPort, name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	var r *dns.Msg
	var err error
	for try := 0; try < 2; try++ {
		if werr := p.wait(ctx); werr != nil {
			return nil, werr
		}
		if r, err = exchangeOnce(ctx, "udp", server, m); err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	if r.Truncated {
		if werr := p.wait(ctx); werr != nil {
			return nil, werr
		}
		return exchangeOnce(ctx, "tcp", server, m)
	}
	return r, nil
}

// usable turns an error response into an error. "No such name" is an answer.
func usable(r *dns.Msg) error {
	if r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError {
		return nil
	}
	return fmt.Errorf("server answered %s", dns.RcodeToString[r.Rcode])
}

// Routable reports whether a record's address can name another machine. Records
// holding unspecified, loopback, multicast or link-local addresses are noise.
func Routable(a netip.Addr) bool {
	return a.IsValid() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast()
}

func hostAddr(ip net.IP) (netip.Addr, bool) {
	a, ok := netip.AddrFromSlice(ip)
	a = a.Unmap()
	return a, ok && Routable(a)
}

func rrAddr(rr dns.RR) (netip.Addr, bool) {
	switch r := rr.(type) {
	case *dns.A:
		return hostAddr(r.A)
	case *dns.AAAA:
		return hostAddr(r.AAAA)
	}
	return netip.Addr{}, false
}

// Lookup returns the A and AAAA addresses of name. A name that does not exist
// gives no addresses and no error.
func Lookup(ctx context.Context, server netip.AddrPort, name string) ([]netip.Addr, error) {
	var out []netip.Addr
	var failed error
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		r, err := query(ctx, nil, server, name, qtype)
		if err == nil {
			err = usable(r)
		}
		if err != nil {
			failed = fmt.Errorf("dnsdisc: looking up %q: %w", name, err)
			continue
		}
		for _, rr := range r.Answer {
			if a, ok := rrAddr(rr); ok {
				out = append(out, a)
			}
		}
	}
	return out, failed
}

// ArpaAddr converts a full reverse-zone name to its address.
func ArpaAddr(name string) (netip.Addr, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if s, ok := strings.CutSuffix(name, ".in-addr.arpa"); ok {
		l := strings.Split(s, ".")
		if len(l) != 4 {
			return netip.Addr{}, false
		}
		a, err := netip.ParseAddr(l[3] + "." + l[2] + "." + l[1] + "." + l[0])
		return a, err == nil
	}
	if s, ok := strings.CutSuffix(name, ".ip6.arpa"); ok {
		l := strings.Split(s, ".")
		if len(l) != 32 {
			return netip.Addr{}, false
		}
		var b [16]byte
		for i, n := range l {
			v, err := strconv.ParseUint(n, 16, 4)
			if err != nil || len(n) != 1 {
				return netip.Addr{}, false
			}
			j := 31 - i
			b[j/2] |= byte(v) << (4 * (1 - j%2))
		}
		return netip.AddrFrom16(b), true
	}
	return netip.Addr{}, false
}

// Reverse looks up the PTR names of addrs, sending at most qps queries a second
// (50 if qps is not positive). emit is never called concurrently. The error is
// not nil if any lookup got no usable answer.
func Reverse(ctx context.Context, server netip.AddrPort, addrs []netip.Addr, qps int, emit func(core.Evidence)) error {
	if qps <= 0 {
		qps = defaultQPS
	}
	p := &pacer{every: time.Second / time.Duration(qps)}
	run, stop := context.WithCancel(ctx)
	defer stop()

	var (
		mu                   sync.Mutex
		wg                   sync.WaitGroup
		failed, silent, sent int
		last                 error
		heard, dead          bool
	)
	slots := make(chan struct{}, maxInFlight)
loop:
	for _, addr := range addrs {
		select {
		case slots <- struct{}{}:
		case <-run.Done():
			break loop
		}
		sent++
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			name, err := dns.ReverseAddr(addr.WithZone("").String())
			var r *dns.Msg
			if err == nil {
				r, err = query(run, p, server, name, dns.TypePTR)
			}
			mu.Lock()
			defer mu.Unlock()
			if run.Err() != nil {
				return
			}
			if err != nil {
				failed++
				last = err
				if silent++; !heard && silent >= deadAfter {
					dead = true
					stop()
				}
				return
			}
			heard = true
			if err := usable(r); err != nil {
				failed++
				last = err
				return
			}
			for _, rr := range r.Answer {
				ptr, ok := rr.(*dns.PTR)
				if !ok {
					continue
				}
				if n := strings.TrimSuffix(ptr.Ptr, "."); n != "" {
					emit(core.Evidence{Addr: addr, Source: "dns:ptr", Kind: core.KindRecorded, Detail: "PTR record", Name: n, Time: time.Now()})
				}
			}
		}()
	}
	wg.Wait()
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case dead:
		return fmt.Errorf("dnsdisc: %s is not answering, gave up after %d of %d addresses: %w", server, sent, len(addrs), last)
	case failed > 0:
		return fmt.Errorf("dnsdisc: %d of %d reverse lookups got no usable answer: %w", failed, len(addrs), last)
	}
	return nil
}

// DomainControllers asks for the domain's controllers and their addresses. A
// domain without the record gives nothing.
func DomainControllers(ctx context.Context, server netip.AddrPort, domain string) ([]core.Evidence, error) {
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return nil, errors.New("dnsdisc: no domain")
	}
	srv := "_ldap._tcp.dc._msdcs." + domain
	r, err := query(ctx, nil, server, srv, dns.TypeSRV)
	if err == nil {
		err = usable(r)
	}
	if err != nil {
		return nil, fmt.Errorf("dnsdisc: SRV %q: %w", srv, err)
	}
	var out []core.Evidence
	var failed []error
	done := map[string]bool{}
	for _, rr := range r.Answer {
		s, ok := rr.(*dns.SRV)
		if !ok {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(s.Target, "."))
		if name == "" || done[name] {
			continue
		}
		done[name] = true
		var addrs []netip.Addr
		for _, x := range r.Extra {
			if strings.EqualFold(x.Header().Name, s.Target) {
				if a, ok := rrAddr(x); ok {
					addrs = append(addrs, a)
				}
			}
		}
		if len(addrs) == 0 {
			addrs, err = Lookup(ctx, server, name)
			if len(addrs) == 0 {
				if err == nil {
					err = fmt.Errorf("dnsdisc: domain controller %q has no address", name)
				}
				failed = append(failed, err)
			}
		}
		for _, a := range addrs {
			out = append(out, core.Evidence{Addr: a, Source: "dns:srv", Kind: core.KindRecorded,
				Detail: "domain controller (SRV " + srv + ")", Name: name, Time: time.Now()})
		}
	}
	return out, errors.Join(failed...)
}

// ZoneTransfer asks for the whole zone. A transfer that breaks off returns what
// arrived along with the error.
func ZoneTransfer(ctx context.Context, server netip.AddrPort, zone string) ([]core.Evidence, error) {
	zone = dns.Fqdn(zone)
	if zone == "." {
		return nil, errors.New("dnsdisc: no zone")
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(dctx, "tcp", server.String())
	if err != nil {
		return nil, fmt.Errorf("dnsdisc: zone transfer of %q: %w", zone, err)
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()

	m := new(dns.Msg)
	m.SetAxfr(zone)
	t := &dns.Transfer{Conn: &dns.Conn{Conn: c}, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	ch, err := t.In(m, server.String())
	if err != nil {
		return nil, fmt.Errorf("dnsdisc: zone transfer of %q: %w", zone, err)
	}
	var out []core.Evidence
	records := 0
	// The channel must be drained, or the reading goroutine stays blocked.
	for env := range ch {
		if env.Error != nil {
			if err == nil {
				err = env.Error
			}
			continue
		}
		for _, rr := range env.RR {
			if records++; records > maxRecords {
				if err == nil {
					err = fmt.Errorf("more than %d records", maxRecords)
					c.Close()
				}
				break
			}
			if e, ok := zoneRecord(zone, rr); ok {
				out = append(out, e)
			}
		}
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		return out, fmt.Errorf("dnsdisc: zone transfer of %q: %w", zone, err)
	}
	return out, nil
}

// zoneRecord reads an address record, or a PTR record in a reverse zone.
func zoneRecord(zone string, rr dns.RR) (core.Evidence, bool) {
	owner := rr.Header().Name
	if !dns.IsSubDomain(zone, owner) || strings.HasPrefix(owner, "*.") {
		return core.Evidence{}, false
	}
	name := owner
	addr, ok := rrAddr(rr)
	if ptr, isPTR := rr.(*dns.PTR); isPTR {
		addr, ok = ArpaAddr(owner)
		ok = ok && Routable(addr)
		name = ptr.Ptr
	}
	if !ok {
		return core.Evidence{}, false
	}
	return core.Evidence{Addr: addr, Source: "dns:axfr", Kind: core.KindRecorded,
		Detail: dns.TypeToString[rr.Header().Rrtype] + " record in zone " + strings.TrimSuffix(zone, "."),
		Name:   strings.TrimSuffix(name, "."), Time: time.Now()}, true
}
