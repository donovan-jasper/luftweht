package dnsdisc

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/miekg/dns"
)

// serve runs h on one loopback port over UDP and TCP.
func serve(t *testing.T, h dns.HandlerFunc) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*dns.Server{{Listener: l, Handler: h}, {PacketConn: pc, Handler: h}} {
		started := make(chan struct{})
		s.NotifyStartedFunc = func() { close(started) }
		go s.ActivateAndServe()
		<-started
		t.Cleanup(func() { s.Shutdown() })
	}
	return netip.MustParseAddrPort(l.Addr().String())
}

func rr(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return r
}

// zoneHandler answers from a fixed record list.
func zoneHandler(records ...string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		found := false
		for _, s := range records {
			x := rr(s)
			if strings.EqualFold(x.Header().Name, q.Name) {
				found = true
				if x.Header().Rrtype == q.Qtype {
					m.Answer = append(m.Answer, x)
				}
			}
		}
		if !found {
			m.Rcode = dns.RcodeNameError
		}
		w.WriteMsg(m)
	}
}

func collect() (func(core.Evidence), func() []core.Evidence) {
	var mu sync.Mutex
	var got []core.Evidence
	return func(e core.Evidence) { mu.Lock(); got = append(got, e); mu.Unlock() },
		func() []core.Evidence { mu.Lock(); defer mu.Unlock(); return got }
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestParseResolvConf(t *testing.T) {
	cases := []struct{ in, server, domain string }{
		{"# c\nnameserver 10.0.0.1\nnameserver 10.0.0.2\nsearch corp.local. other\n", "10.0.0.1", "corp.local"},
		{"search a.example\ndomain b.example\nnameserver fe80::1%en0\n", "fe80::1%en0", "b.example"},
		{"nameserver bogus\nnameserver 192.168.1.1\n", "192.168.1.1", ""},
	}
	for _, c := range cases {
		server, domain := parseResolvConf(strings.NewReader(c.in))
		if server.String() != c.server || domain != c.domain {
			t.Errorf("%q: got %s %q", c.in, server, domain)
		}
	}
	if server, _ := parseResolvConf(strings.NewReader("search x\n")); server.IsValid() {
		t.Error("want no server")
	}
}

func TestReverse(t *testing.T) {
	srv := serve(t, zoneHandler(
		"5.0.0.10.in-addr.arpa. 60 IN PTR web.corp.local.",
		"5.0.0.10.in-addr.arpa. 60 IN PTR www.corp.local.",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. 60 IN PTR six.corp.local.",
	))
	emit, got := collect()
	if err := Reverse(context.Background(), srv, addrs("10.0.0.5", "10.0.0.6", "2001:db8::1"), 1000, emit); err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, e := range got() {
		if e.Kind != core.KindRecorded || e.Source != "dns:ptr" || e.Time.IsZero() {
			t.Errorf("bad evidence %+v", e)
		}
		names[e.Name] = e.Addr.String()
	}
	want := map[string]string{"web.corp.local": "10.0.0.5", "www.corp.local": "10.0.0.5", "six.corp.local": "2001:db8::1"}
	if len(names) != len(want) {
		t.Fatalf("got %v", names)
	}
	for n, a := range want {
		if names[n] != a {
			t.Errorf("%s: got %s want %s", n, names[n], a)
		}
	}
}

func TestReverseHonoursRate(t *testing.T) {
	var queries atomic.Int32
	inner := zoneHandler()
	srv := serve(t, func(w dns.ResponseWriter, r *dns.Msg) { queries.Add(1); inner(w, r) })
	var list []netip.Addr
	for a := netip.MustParseAddr("10.0.0.1"); len(list) < 11; a = a.Next() {
		list = append(list, a)
	}
	start := time.Now()
	if err := Reverse(context.Background(), srv, list, 50, func(core.Evidence) {}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 190*time.Millisecond {
		t.Errorf("11 queries at 50/s took only %s", d)
	}
	if queries.Load() != 11 {
		t.Errorf("queries = %d", queries.Load())
	}
}

func TestReverseCancel(t *testing.T) {
	srv := serve(t, func(dns.ResponseWriter, *dns.Msg) {})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	err := Reverse(ctx, srv, addrs("10.0.0.1", "10.0.0.2", "10.0.0.3"), 1, func(core.Evidence) {})
	if err != context.Canceled {
		t.Errorf("err = %v", err)
	}
	if time.Since(start) > time.Second {
		t.Error("cancel was slow")
	}
}

func TestReverseReportsRefusals(t *testing.T) {
	srv := serve(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		w.WriteMsg(m)
	})
	if err := Reverse(context.Background(), srv, addrs("10.0.0.1"), 100, func(core.Evidence) {}); err == nil {
		t.Error("want an error when no lookup got a usable answer")
	}
}

func TestReverseGivesUpOnDeadServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // nothing listens once closed
	if err != nil {
		t.Fatal(err)
	}
	srv := netip.MustParseAddrPort(pc.LocalAddr().String())
	pc.Close()
	var list []netip.Addr
	for a := netip.MustParseAddr("10.0.0.1"); len(list) < 500; a = a.Next() {
		list = append(list, a)
	}
	err = Reverse(context.Background(), srv, list, 1000, func(core.Evidence) {})
	if err == nil || !strings.Contains(err.Error(), "not answering") {
		t.Errorf("err = %v", err)
	}
}

func TestDomainControllers(t *testing.T) {
	srv := serve(t, zoneHandler(
		"_ldap._tcp.dc._msdcs.corp.local. 60 IN SRV 0 100 389 dc1.corp.local.",
		"_ldap._tcp.dc._msdcs.corp.local. 60 IN SRV 0 100 389 dc2.corp.local.",
		"dc1.corp.local. 60 IN A 10.0.0.10",
		"dc2.corp.local. 60 IN AAAA 2001:db8::10",
	))
	got, err := DomainControllers(context.Background(), srv, "corp.local")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]string{}
	for _, e := range got {
		if e.Kind != core.KindRecorded || e.Source != "dns:srv" {
			t.Errorf("bad evidence %+v", e)
		}
		have[e.Name] = e.Addr.String()
	}
	if len(got) != 2 || have["dc1.corp.local"] != "10.0.0.10" || have["dc2.corp.local"] != "2001:db8::10" {
		t.Errorf("got %v", have)
	}
	none, err := DomainControllers(context.Background(), srv, "nothing.local")
	if err != nil || len(none) != 0 {
		t.Errorf("no such domain: %v %v", none, err)
	}
}

func TestZoneTransfer(t *testing.T) {
	soa := "corp.local. 60 IN SOA ns.corp.local. admin.corp.local. 1 60 60 60 60"
	srv := serve(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if r.Question[0].Name != "corp.local." {
			m.Rcode = dns.RcodeRefused
		} else {
			for _, s := range []string{soa,
				"web.corp.local. 60 IN A 10.0.0.5",
				"*.corp.local. 60 IN A 10.0.0.99",
				"v6.corp.local. 60 IN AAAA 2001:db8::5",
				"alias.corp.local. 60 IN CNAME web.corp.local.",
				"other.example. 60 IN A 10.9.9.9",
				"lo.corp.local. 60 IN A 127.0.0.1",
				soa} {
				m.Answer = append(m.Answer, rr(s))
			}
		}
		w.WriteMsg(m)
	})
	got, err := ZoneTransfer(context.Background(), srv, "corp.local")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "web.corp.local" || got[0].Source != "dns:axfr" || got[1].Addr.String() != "2001:db8::5" {
		t.Errorf("got %+v", got)
	}
	if _, err := ZoneTransfer(context.Background(), srv, "denied.local"); err == nil {
		t.Error("want refusal error")
	}
}

func TestArpaAddr(t *testing.T) {
	if a, ok := ArpaAddr("4.3.2.10.in-addr.arpa."); !ok || a.String() != "10.2.3.4" {
		t.Errorf("v4: %s %v", a, ok)
	}
	if a, ok := ArpaAddr("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.IP6.ARPA"); !ok || a.String() != "2001:db8::1" {
		t.Errorf("v6: %s %v", a, ok)
	}
	for _, bad := range []string{"3.2.10.in-addr.arpa", "web.corp.local", "x.3.2.10.in-addr.arpa"} {
		if _, ok := ArpaAddr(bad); ok {
			t.Errorf("%s accepted", bad)
		}
	}
}
