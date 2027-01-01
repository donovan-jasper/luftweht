package addisc

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/miekg/dns"
)

// record builds a dnsRecord value as AD stores it (MS-DNSP 2.3.2.2).
func record(typ uint16, data []byte) string {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b, uint16(len(data)))
	binary.LittleEndian.PutUint16(b[2:], typ)
	b[4], b[5] = 5, 0xf0
	binary.BigEndian.PutUint32(b[12:], 900)
	return string(append(b, data...))
}

func TestDecodeRecord(t *testing.T) {
	// A record for 10.1.2.3, byte for byte.
	a := []byte{4, 0, 1, 0, 5, 0xf0, 0, 0, 0x2a, 0, 0, 0, 0, 0, 3, 0x84, 0, 0, 0, 0, 0x5b, 0x1d, 0x38, 0, 10, 1, 2, 3}
	if addr, name, ok := decodeRecord(a); !ok || addr.String() != "10.1.2.3" || name != "" {
		t.Errorf("A: %s %q %v", addr, name, ok)
	}
	v6 := netip.MustParseAddr("2001:db8::7").As16()
	if addr, _, ok := decodeRecord([]byte(record(28, v6[:]))); !ok || addr.String() != "2001:db8::7" {
		t.Errorf("AAAA: %s %v", addr, ok)
	}
	// DNS_COUNT_NAME: total length, label count, labels, terminator.
	ptr := append([]byte{16, 3, 3}, "web\x04corp\x05local\x00"...)
	if addr, name, ok := decodeRecord([]byte(record(12, ptr))); !ok || addr.IsValid() || name != "web.corp.local" {
		t.Errorf("PTR: %s %q %v", addr, name, ok)
	}
	for _, bad := range [][]byte{nil, a[:10], a[:26], []byte(record(0, make([]byte, 8))), []byte(record(1, []byte{1, 2})),
		[]byte(record(12, []byte{9, 1, 200, 'a'})), []byte(record(5, ptr))} {
		if _, _, ok := decodeRecord(bad); ok {
			t.Errorf("%x accepted", bad)
		}
	}
}

func TestSubnetName(t *testing.T) {
	cases := map[string]string{
		"10.1.0.0/16":                  "10.1.0.0/16",
		"10.1.2.3/24":                  "10.1.2.0/24",
		"2001:db8:5::/64":              "2001:db8:5::/64",
		"192.168.5.0/24\nCNF:1234-abc": "192.168.5.0/24",
	}
	for in, want := range cases {
		if p, ok := subnetName(in); !ok || p.String() != want {
			t.Errorf("%q: %s %v", in, p, ok)
		}
	}
	for _, bad := range []string{"", "Default", "10.0.0.0", "10.0.0.0/99"} {
		if _, ok := subnetName(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

const base = "DC=corp,DC=local"

func directory() map[string][]entry {
	computer := func(name, os, uac string) entry {
		return entry{"CN=" + name + "," + base, map[string][]string{
			"name": {name}, "dNSHostName": {strings.ToLower(name) + ".corp.local"},
			"operatingSystem": {os}, "userAccountControl": {uac}}}
	}
	node := func(name, zone string, recs ...string) entry {
		return entry{"DC=" + name + ",DC=" + zone + ",CN=MicrosoftDNS,DC=DomainDnsZones," + base,
			map[string][]string{"dnsRecord": recs}}
	}
	stale := node("gone", "corp.local", record(1, []byte{10, 0, 0, 66}))
	stale.attrs["dNSTombstoned"] = []string{"TRUE"}
	ptr := append([]byte{16, 3, 3}, "prn\x04corp\x05local\x00"...)
	return map[string][]entry{
		"": {{"", map[string][]string{
			"defaultNamingContext":       {base},
			"rootDomainNamingContext":    {base},
			"configurationNamingContext": {"CN=Configuration," + base},
			"dnsHostName":                {"dc1.corp.local"},
		}}},
		"dc=corp,dc=local": {
			computer("DC1", "Windows Server 2019", "532480"),
			computer("WS1", "Windows 11", "4096"),
			computer("FILE1", "Windows Server 2022", "4098"),
			computer("OLD1", "Windows 7", "4096"),
		},
		"cn=microsoftdns,dc=domaindnszones,dc=corp,dc=local": {
			node("dc1", "corp.local", record(1, []byte{10, 0, 0, 10})),
			node("WS1", "corp.local", record(1, []byte{10, 0, 0, 20}), record(1, []byte{10, 0, 1, 20})),
			node("@", "corp.local", record(1, []byte{10, 0, 0, 10})),
			node("a.root-servers.net", "RootDNSServers", record(1, []byte{198, 41, 0, 4})),
			node("30", "0.0.10.in-addr.arpa", record(12, ptr)),
			stale,
		},
		"cn=subnets,cn=sites,cn=configuration,dc=corp,dc=local": {
			{"CN=10.0.0.0/24,CN=Subnets", map[string][]string{"name": {"10.0.0.0/24"}}},
			{"CN=10.5.0.0/16,CN=Subnets", map[string][]string{"name": {"10.5.0.0/16"}}},
		},
	}
}

// ports returns options that point the default transports at the fakes.
func ports(t *testing.T, ldaps, ldap string) Option {
	t.Helper()
	port := func(a string) int {
		_, p, err := net.SplitHostPort(a)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := strconv.Atoi(p)
		return n
	}
	return withPorts(port(ldaps), port(ldap))
}

// closedPort is a loopback address with nothing listening.
func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	return l.Addr().String()
}

func dnsServer(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	s := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if q.Name == "file1.corp.local." && q.Qtype == dns.TypeA {
			x, _ := dns.NewRR("file1.corp.local. 60 IN A 10.0.0.40")
			m.Answer = []dns.RR{x}
		} else if q.Name != "file1.corp.local." {
			m.Rcode = dns.RcodeNameError
		}
		w.WriteMsg(m)
	})}
	go s.ActivateAndServe()
	<-started
	t.Cleanup(func() { s.Shutdown() })
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

func TestRootDSE(t *testing.T) {
	f := &fakeDC{directory: directory()}
	info, err := RootDSE(context.Background(), "ldap://"+f.start(t, false))
	if err != nil {
		t.Fatal(err)
	}
	if info != (Info{Domain: "corp.local", BaseDN: base, DCName: "dc1.corp.local"}) {
		t.Errorf("got %+v", info)
	}
	if len(f.binds) != 0 {
		t.Error("rootDSE must not bind")
	}
}

func TestQuery(t *testing.T) {
	f := &fakeDC{password: "s3cret-pw", directory: directory()}
	res, err := Query(context.Background(), "ldaps://"+f.start(t, true), "reader", "s3cret-pw", dnsServer(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.binds) != 1 || f.binds[0] != (bind{"reader@corp.local", true}) {
		t.Errorf("binds = %+v", f.binds)
	}
	if f.pages < 4 {
		t.Errorf("pages = %d, search was not paged", f.pages)
	}
	have := map[string]core.Evidence{}
	for _, e := range res.Evidence {
		if e.Kind != core.KindRecorded || e.Time.IsZero() {
			t.Errorf("bad evidence %+v", e)
		}
		have[e.Source+" "+e.Addr.String()+" "+e.Name] = e
	}
	for _, want := range []string{
		"ad:computer 10.0.0.10 dc1.corp.local",
		"ad:computer 10.0.0.20 ws1.corp.local",
		"ad:computer 10.0.1.20 ws1.corp.local",
		"ad:computer 10.0.0.40 file1.corp.local",
		"ad:dns 10.0.0.10 dc1.corp.local",
		"ad:dns 10.0.0.20 WS1.corp.local",
		"ad:dns 10.0.0.10 corp.local",
		"ad:dns 10.0.0.30 prn.corp.local",
	} {
		if _, ok := have[want]; !ok {
			t.Errorf("missing %q in %v", want, have)
		}
	}
	for k := range have {
		if strings.Contains(k, "198.41.0.4") || strings.Contains(k, "10.0.0.66") {
			t.Errorf("unwanted %q", k)
		}
	}
	dc := have["ad:computer 10.0.0.10 dc1.corp.local"].Detail
	if dc != "domain controller; Windows Server 2019" {
		t.Errorf("dc detail %q", dc)
	}
	if d := have["ad:computer 10.0.0.40 file1.corp.local"].Detail; d != "computer; Windows Server 2022; account disabled" {
		t.Errorf("file1 detail %q", d)
	}
	if !slices.Equal(res.Unresolved, []string{"old1.corp.local"}) {
		t.Errorf("unresolved = %v", res.Unresolved)
	}
	if len(res.Subnets) != 2 || res.Subnets[0].String() != "10.0.0.0/24" || res.Subnets[1].String() != "10.5.0.0/16" {
		t.Errorf("subnets = %v", res.Subnets)
	}
}

func TestQueryWithoutDNSListsUnresolved(t *testing.T) {
	f := &fakeDC{password: "pw", directory: directory()}
	res, err := Query(context.Background(), "ldaps://"+f.start(t, true), `CORP\reader`, "pw", netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Unresolved, []string{"file1.corp.local", "old1.corp.local"}) {
		t.Errorf("unresolved = %v", res.Unresolved)
	}
	if f.binds[0].user != `CORP\reader` {
		t.Errorf("user = %q", f.binds[0].user)
	}
}

func TestBadPasswordBindsOnce(t *testing.T) {
	f := &fakeDC{password: "right", directory: directory()}
	secure, plain := f.start(t, true), f.start(t, false)
	_, err := Query(context.Background(), "127.0.0.1", "reader", "wrong-password", netip.AddrPort{}, ports(t, secure, plain), AllowPlaintext())
	if !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "wrong-password") {
		t.Error("password in error")
	}
	if len(f.binds) != 1 {
		t.Errorf("binds = %+v", f.binds)
	}
}

func TestEmptyPasswordNeverSent(t *testing.T) {
	f := &fakeDC{directory: directory()}
	addr := "ldaps://" + f.start(t, true)
	for _, c := range [][2]string{{"reader", ""}, {"", "pw"}} {
		if _, err := Query(context.Background(), addr, c[0], c[1], netip.AddrPort{}); err == nil {
			t.Error("want error")
		}
	}
	if len(f.binds) != 0 {
		t.Errorf("binds = %+v", f.binds)
	}
}

func TestStartTLSWhenNoLDAPS(t *testing.T) {
	f := &fakeDC{password: "pw", directory: directory()}
	_, err := Query(context.Background(), "127.0.0.1", "reader", "pw", netip.AddrPort{}, ports(t, closedPort(t), f.start(t, false)))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.binds) != 1 || !f.binds[0].tls {
		t.Errorf("binds = %+v", f.binds)
	}
}

func TestPlaintextOnlyWhenAsked(t *testing.T) {
	f := &fakeDC{password: "pw", directory: directory(), noTLS: true}
	opt := ports(t, closedPort(t), f.start(t, false))
	if _, err := Query(context.Background(), "127.0.0.1", "reader", "pw", netip.AddrPort{}, opt); err == nil {
		t.Fatal("want error without TLS")
	}
	if len(f.binds) != 0 {
		t.Fatalf("password sent in the clear: %+v", f.binds)
	}
	if _, err := Query(context.Background(), "127.0.0.1", "reader", "pw", netip.AddrPort{}, opt, AllowPlaintext()); err != nil {
		t.Fatal(err)
	}
	if len(f.binds) != 1 || f.binds[0].tls {
		t.Errorf("binds = %+v", f.binds)
	}
}

func TestVerifyTLS(t *testing.T) {
	f := &fakeDC{password: "pw", directory: directory()}
	addr := "ldaps://" + f.start(t, true)
	_, other := newCert(t)
	if _, err := Query(context.Background(), addr, "reader", "pw", netip.AddrPort{}, VerifyTLS(other)); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	if len(f.binds) != 0 {
		t.Fatal("bound despite bad certificate")
	}
	if _, err := Query(context.Background(), addr, "reader", "pw", netip.AddrPort{}, VerifyTLS(f.pool)); err != nil {
		t.Fatal(err)
	}
}

func TestQueryCancelled(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0") // accepts, never speaks
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200_000_000)
	defer cancel()
	if _, err := Query(ctx, "ldaps://"+l.Addr().String(), "reader", "pw", netip.AddrPort{}); err == nil {
		t.Error("want error")
	}
	if _, err := RootDSE(ctx, "ldap://"+l.Addr().String()); err == nil {
		t.Error("want error")
	}
}

// Controllers are dialled by address, and their certificates name them.
func TestVerifyTLSByName(t *testing.T) {
	f := &fakeDC{password: "pw", directory: directory()}
	f.cert, f.pool = newCert(t, "dc1.corp.local")
	addr := "ldaps://" + f.start(t, true)
	query := func(opts ...Option) error {
		_, err := Query(context.Background(), addr, "reader", "pw", netip.AddrPort{}, opts...)
		return err
	}
	if err := query(VerifyTLS(f.pool)); err == nil {
		t.Error("certificate without the address accepted")
	}
	if err := query(VerifyTLS(f.pool), ServerName("other.corp.local")); err == nil {
		t.Error("certificate for another name accepted")
	}
	if len(f.binds) != 0 {
		t.Fatalf("bound despite a bad certificate: %+v", f.binds)
	}
	if err := query(VerifyTLS(f.pool), ServerName("dc1.corp.local.")); err != nil {
		t.Error(err)
	}
	if err := query(VerifyTLS(f.pool), ServerName("")); err == nil {
		t.Error("an empty name stopped the address being checked")
	}
}
