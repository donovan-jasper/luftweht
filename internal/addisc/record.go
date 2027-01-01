package addisc

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// DNS record types as used in dnsRecord values.
const (
	typeA    = 1
	typePTR  = 12
	typeAAAA = 28

	recordHeader = 24
)

// decodeRecord reads one dnsRecord attribute value (MS-DNSP 2.3.2.2): an
// address for A and AAAA records, a target name for PTR records. Other types,
// tombstones and malformed values are not ok.
func decodeRecord(b []byte) (addr netip.Addr, target string, ok bool) {
	if len(b) < recordHeader {
		return addr, "", false
	}
	n := int(binary.LittleEndian.Uint16(b))
	data := b[recordHeader:]
	if n > len(data) {
		return addr, "", false
	}
	data = data[:n]
	switch binary.LittleEndian.Uint16(b[2:]) {
	case typeA:
		if n == 4 {
			return netip.AddrFrom4([4]byte(data)), "", true
		}
	case typeAAAA:
		if n == 16 {
			return netip.AddrFrom16([16]byte(data)), "", true
		}
	case typePTR:
		if name, ok := countName(data); ok {
			return addr, name, true
		}
	}
	return addr, "", false
}

// countName reads a DNS_COUNT_NAME: length, label count, then labels each
// prefixed by their length.
func countName(b []byte) (string, bool) {
	if len(b) < 2 {
		return "", false
	}
	count, b := int(b[1]), b[2:]
	labels := make([]string, 0, count)
	for range count {
		if len(b) == 0 || int(b[0]) >= len(b) || b[0] == 0 {
			return "", false
		}
		labels = append(labels, string(b[1:1+int(b[0])]))
		b = b[1+int(b[0]):]
	}
	return strings.Join(labels, "."), len(labels) > 0
}

// subnetName parses the name of a Sites and Services subnet object. A
// replication conflict appends "\nCNF:<guid>" to the name.
func subnetName(s string) (netip.Prefix, bool) {
	s, _, _ = strings.Cut(s, "\n")
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}
