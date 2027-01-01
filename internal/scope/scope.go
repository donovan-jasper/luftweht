// Package scope decides which addresses may be probed, and how gently.
package scope

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// maxAddresses is the largest scope accepted.
const maxAddresses = 1 << 20

// Options are target specifications: a CIDR, a single address, or a.b.c.d-e.
type Options struct{ Targets, Exclude, Careful, OT []string }

// Scope is a parsed set of targets, exclusions and marks.
type Scope struct{ targets, exclude, careful, ot set }

// span is the inclusive address range lo..hi within one family.
type span struct{ lo, hi netip.Addr }

// set is a sorted list of spans that neither overlap nor touch.
type set []span

// Parse refuses anything doubtful, so that nothing is probed after a typo.
func Parse(o Options) (*Scope, error) {
	if len(o.Targets) == 0 {
		return nil, errors.New("no targets")
	}
	s := &Scope{}
	for _, f := range []struct {
		name   string
		specs  []string
		into   *set
		strict bool
	}{
		{"target", o.Targets, &s.targets, true},
		{"exclude", o.Exclude, &s.exclude, false},
		{"careful", o.Careful, &s.careful, false},
		{"OT", o.OT, &s.ot, false},
	} {
		var spans []span
		for _, spec := range f.specs {
			sp, err := parseSpan(spec, f.strict)
			if err != nil {
				return nil, fmt.Errorf("%s %q: %w", f.name, spec, err)
			}
			spans = append(spans, sp)
		}
		*f.into = newSet(spans)
	}
	var total uint64
	for _, sp := range s.targets {
		high, low := distance(sp)
		if high != 0 || low >= maxAddresses {
			total = maxAddresses + 1
		} else {
			total += low + 1
		}
		if total > maxAddresses {
			return nil, fmt.Errorf("targets cover more than %d addresses", maxAddresses)
		}
	}
	return s, nil
}

// parseSpan reads one specification. With strict, a prefix with host bits set
// is an error; without it the whole prefix is taken.
func parseSpan(spec string, strict bool) (span, error) {
	spec = strings.TrimSpace(spec)
	switch {
	case strings.Contains(spec, "/"):
		p, err := netip.ParsePrefix(spec)
		if err != nil {
			return span{}, errors.New("not a valid CIDR")
		}
		if p.Addr().Is4In6() {
			return span{}, errors.New("write IPv4 addresses in IPv4 form")
		}
		m := p.Masked()
		if strict && m != p {
			return span{}, fmt.Errorf("host bits are set: write %s for the subnet or %s for one address", m, p.Addr())
		}
		return span{m.Addr(), lastAddr(m)}, nil
	case strings.Contains(spec, "-"):
		first, end, _ := strings.Cut(spec, "-")
		lo, err := netip.ParseAddr(first)
		if err != nil || !lo.Is4() {
			return span{}, errors.New("a range is written a.b.c.d-e")
		}
		n, err := strconv.ParseUint(end, 10, 8)
		b := lo.As4()
		if err != nil || strconv.FormatUint(n, 10) != end || byte(n) < b[3] {
			return span{}, errors.New("a range is written a.b.c.d-e with d <= e <= 255")
		}
		b[3] = byte(n)
		return span{lo, netip.AddrFrom4(b)}, nil
	default:
		a, err := netip.ParseAddr(spec)
		if err != nil {
			return span{}, errors.New("not an address, CIDR or a.b.c.d-e range")
		}
		if a.Zone() != "" || a.Is4In6() {
			return span{}, errors.New("zones and IPv4-mapped addresses are not accepted")
		}
		return span{a, a}, nil
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// distance is hi-lo as a 128-bit number.
func distance(s span) (high, low uint64) {
	lo, hi := s.lo.As16(), s.hi.As16()
	low, borrow := bits.Sub64(binary.BigEndian.Uint64(hi[8:]), binary.BigEndian.Uint64(lo[8:]), 0)
	high, _ = bits.Sub64(binary.BigEndian.Uint64(hi[:8]), binary.BigEndian.Uint64(lo[:8]), borrow)
	return high, low
}

func newSet(spans []span) set {
	slices.SortFunc(spans, func(a, b span) int { return a.lo.Compare(b.lo) })
	var out set
	for _, s := range spans {
		if n := len(out); n > 0 && s.lo.BitLen() == out[n-1].hi.BitLen() &&
			(s.lo.Compare(out[n-1].hi) <= 0 || s.lo == out[n-1].hi.Next()) {
			if s.hi.Compare(out[n-1].hi) > 0 {
				out[n-1].hi = s.hi
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

func (s set) has(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap().WithZone("")
	i, found := slices.BinarySearchFunc(s, a, func(s span, a netip.Addr) int { return s.lo.Compare(a) })
	return found || (i > 0 && a.Compare(s[i-1].hi) <= 0)
}

// Contains reports whether a is in the targets and not excluded.
func (s *Scope) Contains(a netip.Addr) bool { return s.targets.has(a) && !s.exclude.has(a) }

// Excluded reports whether a is on the exclusion list, whether or not it is
// also in the targets.
func (s *Scope) Excluded(a netip.Addr) bool { return s.exclude.has(a) }

// Careful reports whether a must be probed slowly. Every OT address is careful.
func (s *Scope) Careful(a netip.Addr) bool { return s.careful.has(a) || s.ot.has(a) }

// OT reports whether a is operational technology.
func (s *Scope) OT(a netip.Addr) bool { return s.ot.has(a) }

// Addresses returns every address that may be probed, sorted.
func (s *Scope) Addresses() []netip.Addr {
	var out []netip.Addr
	for _, sp := range s.targets {
		for a := sp.lo; a.IsValid() && a.Compare(sp.hi) <= 0; a = a.Next() {
			if !s.exclude.has(a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// Subnets returns the /24 (IPv4) and /64 (IPv6) groups of Addresses, sorted.
func (s *Scope) Subnets() []netip.Prefix {
	var out []netip.Prefix
	for _, a := range s.Addresses() {
		size := 24
		if a.Is6() {
			size = 64
		}
		p, _ := a.Prefix(size)
		if len(out) == 0 || out[len(out)-1] != p {
			out = append(out, p)
		}
	}
	return out
}
