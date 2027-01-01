package scope

import (
	"net/netip"
	"reflect"
	"testing"
)

func mustParse(t *testing.T, o Options) *Scope {
	t.Helper()
	s, err := Parse(o)
	if err != nil {
		t.Fatalf("Parse(%+v): %v", o, err)
	}
	return s
}

func addrs(in ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range in {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestTargetForms(t *testing.T) {
	cases := []struct {
		targets []string
		want    []netip.Addr
	}{
		{[]string{"10.0.0.7"}, addrs("10.0.0.7")},
		{[]string{" 10.0.0.7 "}, addrs("10.0.0.7")},
		{[]string{"10.0.0.4/30"}, addrs("10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7")},
		{[]string{"10.0.0.254-255"}, addrs("10.0.0.254", "10.0.0.255")},
		{[]string{"10.0.0.9-9"}, addrs("10.0.0.9")},
		{[]string{"2001:db8::1"}, addrs("2001:db8::1")},
		{[]string{"2001:db8::/126"}, addrs("2001:db8::", "2001:db8::1", "2001:db8::2", "2001:db8::3")},
		// Unsorted, overlapping and adjacent input comes out sorted and once each.
		{[]string{"2001:db8::1", "10.0.0.3-4", "10.0.0.1-3", "10.0.0.5"},
			addrs("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "2001:db8::1")},
		{[]string{"255.255.255.254/31"}, addrs("255.255.255.254", "255.255.255.255")},
	}
	for _, c := range cases {
		s := mustParse(t, Options{Targets: c.targets})
		if got := s.Addresses(); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.targets, got, c.want)
		}
	}
}

func TestBadSpecsAreRefused(t *testing.T) {
	bad := []string{
		"", " ", "10.0.0", "10.0.0.256", "010.0.0.1", "10.0.0.1/33", "10.0.0.0/", "host.example",
		"10.0.0.1,10.0.0.2", "10.0.0.1 10.0.0.2", "10.0.0.5-3", "10.0.0.5-256", "10.0.0.5-",
		"10.0.0.5-07", "10.0.0.5-+7", "10.0.0.5-10.0.0.9", "10.0.0-5.1", "2001:db8::1-5",
		"fe80::1%en0", "::ffff:10.0.0.1", "::ffff:10.0.0.0/120",
		"10.0.0.5/24", // host bits set: one machine or the whole subnet?
	}
	for _, spec := range bad {
		if _, err := Parse(Options{Targets: []string{spec}}); err == nil {
			t.Errorf("target %q was accepted", spec)
		}
	}
	for _, o := range []Options{
		{Targets: []string{"10.0.0.1"}, Exclude: []string{"nope"}},
		{Targets: []string{"10.0.0.1"}, Careful: []string{"nope"}},
		{Targets: []string{"10.0.0.1"}, OT: []string{"nope"}},
		{},
	} {
		if _, err := Parse(o); err == nil {
			t.Errorf("%+v was accepted", o)
		}
	}
}

func TestSizeLimit(t *testing.T) {
	for _, ok := range [][]string{
		{"10.0.0.0/12"},
		{"10.0.0.0/13", "10.8.0.0/13"},
		{"10.0.0.0/12", "10.1.0.0/16"}, // overlap is counted once
		{"2001:db8::/108"},
	} {
		if _, err := Parse(Options{Targets: ok}); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, big := range [][]string{
		{"10.0.0.0/11"},
		{"10.0.0.0/12", "11.0.0.1"},
		{"2001:db8::/64"},
		{"::/0"},
		{"0.0.0.0/0"},
		// Excluding does not make an oversized target acceptable.
		{"10.0.0.0/8"},
	} {
		if _, err := Parse(Options{Targets: big, Exclude: []string{"10.0.0.0/9"}}); err == nil {
			t.Errorf("%q accepted", big)
		}
	}
}

func TestExcludeCarefulOT(t *testing.T) {
	s := mustParse(t, Options{
		Targets: []string{"10.0.0.0/29", "2001:db8::/126"},
		Exclude: []string{"10.0.0.1", "10.0.0.3-5", "2001:db8::2", "0.0.0.0/32"},
		Careful: []string{"10.0.0.2"},
		OT:      []string{"10.0.0.6/31"},
	})
	want := addrs("10.0.0.0", "10.0.0.2", "10.0.0.6", "10.0.0.7", "2001:db8::", "2001:db8::1", "2001:db8::3")
	if got := s.Addresses(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	check := func(name string, f func(netip.Addr) bool, addr string, want bool) {
		t.Helper()
		if got := f(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s(%s) = %v, want %v", name, addr, got, want)
		}
	}
	check("Contains", s.Contains, "10.0.0.2", true)
	check("Contains", s.Contains, "::ffff:10.0.0.2", true)
	check("Contains", s.Contains, "2001:db8::1%en0", true)
	check("Contains", s.Contains, "10.0.0.1", false)
	check("Contains", s.Contains, "::ffff:10.0.0.1", false)
	check("Contains", s.Contains, "2001:db8::2%en0", false)
	check("Contains", s.Contains, "10.0.0.8", false)
	check("Careful", s.Careful, "10.0.0.2", true)
	check("Careful", s.Careful, "10.0.0.0", false)
	check("Careful", s.Careful, "10.0.0.7", true) // OT is always careful
	check("OT", s.OT, "10.0.0.6", true)
	check("OT", s.OT, "::ffff:10.0.0.7", true)
	check("OT", s.OT, "10.0.0.2", false)
	if s.Contains(netip.Addr{}) || s.OT(netip.Addr{}) {
		t.Error("the zero address is in scope")
	}
}

// A mark written with host bits set covers the whole prefix: wider is safer.
func TestMarksAreMasked(t *testing.T) {
	s := mustParse(t, Options{Targets: []string{"10.0.0.0/24"}, Exclude: []string{"10.0.0.5/30"}, OT: []string{"10.0.0.70/26"}})
	if s.Contains(netip.MustParseAddr("10.0.0.4")) || !s.OT(netip.MustParseAddr("10.0.0.64")) {
		t.Fatal("prefix with host bits was not masked")
	}
}

func TestSubnets(t *testing.T) {
	s := mustParse(t, Options{
		Targets: []string{"10.0.0.250/31", "10.0.1.0/30", "10.0.2.1", "10.0.0.1", "2001:db8::1", "2001:db8:0:1::1"},
		Exclude: []string{"10.0.2.0/24"},
	})
	var got []string
	for _, p := range s.Subnets() {
		got = append(got, p.String())
	}
	want := []string{"10.0.0.0/24", "10.0.1.0/24", "2001:db8::/64", "2001:db8:0:1::/64"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestExcluded(t *testing.T) {
	s, err := Parse(Options{Targets: []string{"10.0.0.0/30"}, Exclude: []string{"10.0.0.1", "192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{"10.0.0.1": true, "192.0.2.9": true, "10.0.0.2": false, "198.51.100.1": false} {
		if got := s.Excluded(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Excluded(%s) = %v, want %v", addr, got, want)
		}
	}
}
