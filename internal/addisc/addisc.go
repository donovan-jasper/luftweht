// Package addisc learns hosts from Active Directory: the anonymous rootDSE
// and, with an account, computers, AD-integrated DNS and the site subnets.
package addisc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/dnsdisc"
	"github.com/go-ldap/ldap/v3"
)

const (
	dialTimeout    = 10 * time.Second
	requestTimeout = 60 * time.Second
	pageSize       = 500
	// dnsDeadAfter consecutive failed lookups, the rest are left unresolved.
	dnsDeadAfter = 5
	// dnsEvery paces name lookups: 50 names, so 100 queries, a second.
	dnsEvery = 20 * time.Millisecond

	uacDisabled       = 0x2
	uacServerTrust    = 0x2000     // domain controller
	uacPartialSecrets = 0x04000000 // read-only domain controller
)

// Info is what a domain controller tells anyone who asks.
type Info struct{ Domain, BaseDN, DCName string }

// Result is what an account could read.
type Result struct {
	Evidence   []core.Evidence
	Subnets    []netip.Prefix // from Sites and Services
	Unresolved []string       // computer names with no address found
}

// ErrBadCredentials means the domain controller rejected the one bind attempt.
var ErrBadCredentials = errors.New("addisc: the domain controller rejected the user name or password")

type config struct {
	plaintext           bool
	roots               *x509.CertPool // nil: certificates are not verified
	serverName          string         // empty: the host dialled
	ldapsPort, ldapPort int
}

// Option changes how Query and RootDSE connect.
type Option func(*config)

// AllowPlaintext permits a bind without TLS, sending the password in the clear,
// when neither LDAPS nor StartTLS works.
func AllowPlaintext() Option { return func(c *config) { c.plaintext = true } }

// VerifyTLS requires a certificate that chains to roots. Without it the
// certificate is not checked, because domain controllers use an internal CA the
// scanner does not know; that protects against eavesdropping only.
func VerifyTLS(roots *x509.CertPool) Option { return func(c *config) { c.roots = roots } }

// ServerName is the name the certificate must carry under VerifyTLS, when it is
// not the host that is dialled: controllers are dialled by address, and their
// certificates name them. An empty name changes nothing.
func ServerName(name string) Option {
	return func(c *config) { c.serverName = strings.TrimSuffix(name, ".") }
}

// withPorts moves the default ports, for tests.
func withPorts(ldaps, ldap int) Option {
	return func(c *config) { c.ldapsPort, c.ldapPort = ldaps, ldap }
}

func newConfig(opts []Option) config {
	c := config{ldapsPort: 636, ldapPort: 389}
	for _, o := range opts {
		o(&c)
	}
	return c
}

type transport int

const (
	overTLS  transport = iota // LDAPS
	startTLS                  // LDAP upgraded with StartTLS
	plain
)

func (t transport) String() string { return [...]string{"LDAPS", "StartTLS", "LDAP"}[t] }

// endpoints reads dc, which is a host name or address, optionally with a port,
// or an ldap:// or ldaps:// URL. An empty address means that transport is not
// to be used.
func endpoints(dc string, c config) (host, ldaps, ldapAddr string, err error) {
	scheme, rest, ok := strings.Cut(dc, "://")
	if !ok {
		scheme, rest = "", dc
	}
	rest = strings.TrimSuffix(rest, "/")
	host, port := strings.Trim(rest, "[]"), ""
	if _, perr := netip.ParseAddr(host); perr != nil {
		if h, p, serr := net.SplitHostPort(rest); serr == nil {
			host, port = h, p
		}
	}
	if host == "" {
		return "", "", "", errors.New("addisc: no domain controller given")
	}
	join := func(def int) string {
		if port != "" {
			return net.JoinHostPort(host, port)
		}
		return net.JoinHostPort(host, strconv.Itoa(def))
	}
	switch {
	case scheme == "ldaps" || scheme == "" && (port == "636" || port == "3269"):
		return host, join(c.ldapsPort), "", nil
	case scheme == "ldap" || scheme == "" && port != "":
		return host, "", join(c.ldapPort), nil
	case scheme == "":
		return host, join(c.ldapsPort), join(c.ldapPort), nil
	}
	return "", "", "", fmt.Errorf("addisc: unknown scheme %q", scheme)
}

type session struct {
	*ldap.Conn
	close func()
}

// dial opens one connection with the given transport. Cancelling ctx closes it.
func dial(ctx context.Context, host, addr string, t transport, c config) (*session, error) {
	d := net.Dialer{Timeout: dialTimeout}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	fail := func(err error) (*session, error) {
		stop()
		raw.Close()
		return nil, err
	}
	name := host
	if c.serverName != "" {
		name = c.serverName
	}
	tc := &tls.Config{ServerName: name, MinVersion: tls.VersionTLS10, RootCAs: c.roots, InsecureSkipVerify: c.roots == nil}
	// Bounds the handshakes; cleared once connected.
	raw.SetDeadline(time.Now().Add(dialTimeout))
	conn := net.Conn(raw)
	if t == overTLS {
		secure := tls.Client(raw, tc)
		if err := secure.HandshakeContext(ctx); err != nil {
			return fail(err)
		}
		conn = secure
	}
	l := ldap.NewConn(conn, t == overTLS)
	l.SetTimeout(requestTimeout)
	l.Start()
	if t == startTLS {
		if err := l.StartTLS(tc); err != nil {
			l.Close()
			return fail(err)
		}
	}
	raw.SetDeadline(time.Time{})
	return &session{Conn: l, close: func() { stop(); l.Close(); raw.Close() }}, nil
}

// connect tries each transport in turn until one comes up.
func connect(ctx context.Context, dc string, c config, order []transport) (*session, error) {
	host, ldaps, ldapAddr, err := endpoints(dc, c)
	if err != nil {
		return nil, err
	}
	var failed []string
	for _, t := range order {
		addr := ldapAddr
		if t == overTLS {
			addr = ldaps
		}
		if addr == "" {
			continue
		}
		s, err := dial(ctx, host, addr, t, c)
		if err == nil {
			return s, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		failed = append(failed, fmt.Sprintf("%s %s: %v", t, addr, err))
	}
	return nil, fmt.Errorf("addisc: cannot connect to %s (%s)", dc, strings.Join(failed, "; "))
}

type naming struct {
	Info
	root, configuration string
}

func rootDSE(s *session) (naming, error) {
	res, err := s.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"defaultNamingContext", "rootDomainNamingContext", "configurationNamingContext", "dnsHostName"}, nil))
	if err != nil {
		return naming{}, fmt.Errorf("addisc: rootDSE: %w", err)
	}
	if len(res.Entries) == 0 {
		return naming{}, errors.New("addisc: rootDSE: empty answer")
	}
	e := res.Entries[0]
	n := naming{
		Info:          Info{BaseDN: e.GetAttributeValue("defaultNamingContext"), DCName: e.GetAttributeValue("dnsHostName")},
		root:          e.GetAttributeValue("rootDomainNamingContext"),
		configuration: e.GetAttributeValue("configurationNamingContext"),
	}
	dn, err := ldap.ParseDN(n.BaseDN)
	if err != nil || n.BaseDN == "" {
		return naming{}, errors.New("addisc: rootDSE has no default naming context; not Active Directory?")
	}
	var labels []string
	for _, rdn := range dn.RDNs {
		for _, a := range rdn.Attributes {
			if strings.EqualFold(a.Type, "DC") {
				labels = append(labels, a.Value)
			}
		}
	}
	n.Domain = strings.Join(labels, ".")
	if n.root == "" {
		n.root = n.BaseDN
	}
	if n.configuration == "" {
		n.configuration = "CN=Configuration," + n.root
	}
	return n, nil
}

// RootDSE asks the domain controller, anonymously, for the domain's basic
// details. Nothing secret is sent, so plain LDAP is tried first.
func RootDSE(ctx context.Context, dc string) (Info, error) {
	s, err := connect(ctx, dc, newConfig(nil), []transport{plain, overTLS})
	if err != nil {
		return Info{}, err
	}
	defer s.close()
	n, err := rootDSE(s)
	return n.Info, err
}

// Query signs in once to one domain controller and reads computers,
// AD-integrated DNS and site subnets. Computer names with no record there are
// looked up on dns, if it is valid. The password is only ever sent in the bind,
// and a rejected bind is never retried.
//
// A non-nil error can come with a partial Result.
func Query(ctx context.Context, dc, user, password string, dns netip.AddrPort, opts ...Option) (Result, error) {
	// An empty password would be an anonymous sign-in that looks successful.
	if user == "" || password == "" {
		return Result{}, errors.New("addisc: a user name and a password are both needed")
	}
	c := newConfig(opts)
	order := []transport{overTLS, startTLS}
	if c.plaintext {
		order = append(order, plain)
	}
	s, err := connect(ctx, dc, c, order)
	if err != nil {
		return Result{}, err
	}
	defer s.close()
	n, err := rootDSE(s)
	if err != nil {
		return Result{}, err
	}
	if !strings.ContainsAny(user, `@\=`) {
		user += "@" + n.Domain
	}
	if err := s.Bind(user, password); err != nil {
		var le *ldap.Error
		switch {
		case ctx.Err() != nil:
			return Result{}, ctx.Err()
		case ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials):
			return Result{}, ErrBadCredentials
		case errors.As(err, &le):
			// The server's own text is left out, so nothing it echoes is logged.
			return Result{}, fmt.Errorf("addisc: sign-in failed: LDAP result %d %s", le.ResultCode, ldap.LDAPResultCodeMap[le.ResultCode])
		}
		return Result{}, errors.New("addisc: sign-in failed")
	}

	var res Result
	var failed []error
	// Zones first: they give most computers their addresses.
	byName, err := zones(s, n, &res)
	failed = append(failed, err)
	failed = append(failed, computers(ctx, s, n, dns, byName, &res))
	failed = append(failed, subnets(s, n, &res))
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	return res, errors.Join(failed...)
}

func search(s *session, base string, scope int, filter string, attrs ...string) ([]*ldap.Entry, error) {
	res, err := s.SearchWithPaging(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil), pageSize)
	if res == nil {
		return nil, err
	}
	return res.Entries, err
}

// rdnValues returns the values of a DN's components, leftmost first.
func rdnValues(dn string) []string {
	d, err := ldap.ParseDN(dn)
	if err != nil {
		return nil
	}
	var out []string
	for _, r := range d.RDNs {
		if len(r.Attributes) > 0 {
			out = append(out, r.Attributes[0].Value)
		}
	}
	return out
}

// zones reads the AD-integrated DNS zones and returns addresses by lower-case
// name.
func zones(s *session, n naming, res *Result) (map[string][]netip.Addr, error) {
	byName := map[string][]netip.Addr{}
	var failed []error
	for _, base := range []string{
		"CN=MicrosoftDNS,DC=DomainDnsZones," + n.BaseDN,
		"CN=MicrosoftDNS,DC=ForestDnsZones," + n.root,
		"CN=MicrosoftDNS,CN=System," + n.BaseDN, // zones from before the DNS partitions
	} {
		entries, err := search(s, base, ldap.ScopeWholeSubtree, "(objectClass=dnsNode)", "dnsRecord", "dNSTombstoned")
		// A partition this controller does not hold is not a failure.
		if err != nil && !ldap.IsErrorAnyOf(err, ldap.LDAPResultNoSuchObject, ldap.LDAPResultReferral) {
			failed = append(failed, fmt.Errorf("addisc: DNS zones in %s: %w", base, err))
		}
		for _, e := range entries {
			if strings.EqualFold(e.GetAttributeValue("dNSTombstoned"), "TRUE") {
				continue
			}
			parts := rdnValues(e.DN)
			if len(parts) < 2 {
				continue
			}
			node, zone := parts[0], parts[1]
			if zone == "RootDNSServers" || strings.HasPrefix(zone, "..") || strings.HasPrefix(node, "*") {
				continue
			}
			full := node + "." + zone
			if node == "@" {
				full = zone
			}
			for _, raw := range e.GetRawAttributeValues("dnsRecord") {
				addr, target, ok := decodeRecord(raw)
				if !ok {
					continue
				}
				name, kind := full, "address"
				if target != "" {
					addr, ok = dnsdisc.ArpaAddr(full)
					name, kind = target, "PTR"
				}
				if !ok || !dnsdisc.Routable(addr) {
					continue
				}
				if target == "" {
					key := strings.ToLower(name)
					byName[key] = append(byName[key], addr)
				}
				res.Evidence = append(res.Evidence, core.Evidence{Addr: addr, Source: "ad:dns", Kind: core.KindRecorded,
					Detail: kind + " record in zone " + zone, Name: name, Time: time.Now()})
			}
		}
	}
	return byName, errors.Join(failed...)
}

// computers reads computer accounts, which include the domain controllers.
func computers(ctx context.Context, s *session, n naming, server netip.AddrPort, byName map[string][]netip.Addr, res *Result) error {
	entries, err := search(s, n.BaseDN, ldap.ScopeWholeSubtree, "(objectCategory=computer)",
		"name", "dNSHostName", "operatingSystem", "userAccountControl")
	if err != nil {
		err = fmt.Errorf("addisc: computers: %w", err)
	}
	silent := 0
	pace := time.NewTicker(dnsEvery)
	defer pace.Stop()
	for _, e := range entries {
		name := strings.ToLower(strings.TrimSuffix(e.GetAttributeValue("dNSHostName"), "."))
		if name == "" {
			short := e.GetAttributeValue("name")
			if short == "" {
				continue
			}
			name = strings.ToLower(short + "." + n.Domain)
		}
		uac, _ := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
		detail := "computer"
		if uac&(uacServerTrust|uacPartialSecrets) != 0 {
			detail = "domain controller"
		}
		if os := e.GetAttributeValue("operatingSystem"); os != "" {
			detail += "; " + os
		}
		if uac&uacDisabled != 0 {
			detail += "; account disabled"
		}
		addrs := byName[name]
		if len(addrs) == 0 && server.IsValid() && silent < dnsDeadAfter && ctx.Err() == nil {
			select {
			case <-pace.C:
			case <-ctx.Done():
			}
			found, lerr := dnsdisc.Lookup(ctx, server, name)
			if lerr != nil && len(found) == 0 {
				silent++
			} else {
				silent = 0
			}
			addrs = found
		}
		if len(addrs) == 0 {
			res.Unresolved = append(res.Unresolved, name)
			continue
		}
		for _, a := range addrs {
			res.Evidence = append(res.Evidence, core.Evidence{Addr: a, Source: "ad:computer", Kind: core.KindRecorded,
				Detail: detail, Name: name, Time: time.Now()})
		}
	}
	slices.Sort(res.Unresolved)
	res.Unresolved = slices.Compact(res.Unresolved)
	if silent >= dnsDeadAfter {
		err = errors.Join(err, fmt.Errorf("addisc: %s stopped answering; remaining names are unresolved", server))
	}
	return err
}

func subnets(s *session, n naming, res *Result) error {
	entries, err := search(s, "CN=Subnets,CN=Sites,"+n.configuration, ldap.ScopeSingleLevel, "(objectClass=subnet)", "name")
	for _, e := range entries {
		if p, ok := subnetName(e.GetAttributeValue("name")); ok {
			res.Subnets = append(res.Subnets, p)
		}
	}
	slices.SortFunc(res.Subnets, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	res.Subnets = slices.Compact(res.Subnets)
	if err != nil {
		return fmt.Errorf("addisc: site subnets: %w", err)
	}
	return nil
}
