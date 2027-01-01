package discover

import (
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/nmapx"
	"github.com/miekg/dns"
)

// Reverse lookups run beside the sweep, and both stay within the one ceiling.
func TestReverseLookupsRunBesideTheSweep(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	swept := make(chan struct{})
	var once, asked sync.Once
	beside := false
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Do(func() {
			select {
			case <-swept:
				beside = true
			case <-time.After(time.Second):
			}
		})
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeNameError)
		w.WriteMsg(m)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()

	f := newFixture(t, nil)
	rate := 0
	f.w.during = func(_ context.Context, j nmapx.Job) error {
		once.Do(func() {
			rate, _ = strconv.Atoi(value(j.Args, "--max-rate"))
			close(swept)
		})
		return nil
	}
	c := base()
	c.DNS = conn.LocalAddr().String()
	if err := f.runFor(c); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if !beside {
		t.Error("nothing was swept until the reverse lookups were under way for a second")
	}
	if rate < 1 || rate > ceilingDirect-dnsQPS {
		t.Errorf("sweep rate %d leaves no room for %d lookups a second", rate, dnsQPS)
	}
	if s := f.step("dns"); s.Status != "done" || s.Done != 8 {
		t.Errorf("dns step %+v", s)
	}
}
