package addisc

// A minimal in-process LDAP server, enough for bind, StartTLS and paged search.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

const pagingOID = "1.2.840.113556.1.4.319"

type entry struct {
	dn    string
	attrs map[string][]string
}

type fakeDC struct {
	password  string
	noTLS     bool // StartTLS is refused
	directory map[string][]entry

	mu    sync.Mutex
	binds []bind
	pages int
	cert  tls.Certificate
	pool  *x509.CertPool
}

type bind struct {
	user string
	tls  bool
}

// newCert makes a certificate for the names, or for 127.0.0.1 if none is given.
func newCert(t *testing.T, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dc"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if len(names) > 0 {
		tmpl.IPAddresses, tmpl.DNSNames = nil, names
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// start listens on loopback and returns host:port. ldaps wraps the listener in TLS.
func (f *fakeDC) start(t *testing.T, ldaps bool) string {
	t.Helper()
	if f.cert.Certificate == nil {
		f.cert, f.pool = newCert(t)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if ldaps {
				go f.handle(tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}}), true)
			} else {
				go f.handle(c, false)
			}
		}
	}()
	return l.Addr().String()
}

func result(id int64, tag ber.Tag, code int) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, uint64(code), ""))
	op.AppendChild(str(""))
	op.AppendChild(str(""))
	p.AppendChild(op)
	return p
}

func str(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
}

func seq() *ber.Packet {
	return ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
}

func (f *fakeDC) handle(c net.Conn, secure bool) {
	defer func() { c.Close() }()
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id := p.Children[0].Value.(int64)
		op := p.Children[1]
		switch op.Tag {
		case 0: // bind
			user := string(op.Children[1].ByteValue)
			pass := op.Children[2].Data.String()
			f.mu.Lock()
			f.binds = append(f.binds, bind{user, secure})
			f.mu.Unlock()
			code := 0
			if pass != f.password {
				code = 49
			}
			c.Write(result(id, 1, code).Bytes())
		case 23: // StartTLS
			if f.noTLS {
				c.Write(result(id, 24, 52).Bytes())
				continue
			}
			c.Write(result(id, 24, 0).Bytes())
			c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			secure = true
		case 3: // search
			f.search(c, id, p)
		default:
			return
		}
	}
}

func (f *fakeDC) search(c net.Conn, id int64, p *ber.Packet) {
	base := string(p.Children[1].Children[0].ByteValue)
	entries, ok := f.directory[strings.ToLower(base)]
	if !ok {
		c.Write(result(id, 5, 32).Bytes())
		return
	}
	// One entry per page when the client asks for paging.
	offset, paged := 0, false
	if len(p.Children) > 2 {
		for _, ctl := range p.Children[2].Children {
			if string(ctl.Children[0].ByteValue) != pagingOID {
				continue
			}
			val := ber.DecodePacket(ctl.Children[len(ctl.Children)-1].Data.Bytes())
			paged = true
			offset = len(val.Children[1].Data.Bytes())
		}
	}
	page := entries
	if paged && offset < len(entries) {
		page = entries[offset : offset+1]
		f.mu.Lock()
		f.pages++
		f.mu.Unlock()
	}
	for _, e := range page {
		m := seq()
		m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
		op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "")
		op.AppendChild(str(e.dn))
		list := seq()
		for name, vals := range e.attrs {
			a := seq()
			a.AppendChild(str(name))
			set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
			for _, v := range vals {
				set.AppendChild(str(v))
			}
			a.AppendChild(set)
			list.AppendChild(a)
		}
		op.AppendChild(list)
		m.AppendChild(op)
		c.Write(m.Bytes())
	}
	done := result(id, 5, 0)
	if paged {
		next := offset + len(page)
		cookie := ""
		if next < len(entries) {
			cookie = strings.Repeat("x", next)
		}
		val := seq()
		val.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(0), ""))
		val.AppendChild(str(cookie))
		ctl := seq()
		ctl.AppendChild(str(pagingOID))
		ctl.AppendChild(str(string(val.Bytes())))
		ctls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
		ctls.AppendChild(ctl)
		done.AppendChild(ctls)
	}
	c.Write(done.Bytes())
}
