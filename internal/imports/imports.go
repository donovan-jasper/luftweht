// Package imports reads the address records a client hands over: ARP tables,
// DHCP leases, DNS and Active Directory exports, and plain CSV. Every row is
// KindRecorded evidence; nothing here proves a machine is there.
//
// Switch MAC address tables carry no IP address and so yield nothing.
package imports

import (
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/passive"
)

const maxSize = 256 << 20

type record struct{ addr, mac, name, detail string }

var parsers = map[string]func(string) ([]record, error){
	"cisco-arp":        ciscoARP,
	"junos-arp":        junosARP,
	"isc-leases":       iscLeases,
	"dnsmasq-leases":   dnsmasqLeases,
	"kea-csv":          keaCSV,
	"windows-dhcp-csv": windowsDHCP,
	"dns-zone":         dnsZone,
	"windows-dns-csv":  windowsDNS,
	"ad-computers-csv": adComputers,
	"csv":              genericCSV,
}

// ParseFile reads one client file. A zero exported time means the file's
// modification time.
func ParseFile(path, format string, exported time.Time) ([]core.Evidence, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if exported.IsZero() {
		st, err := f.Stat()
		if err != nil {
			return nil, err
		}
		exported = st.ModTime()
	}
	ev, err := Parse(f, format, exported)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ev, nil
}

// Parse reads a client file in the named format; "auto" or "" detects it.
// exported is when the client produced the file. A file in which no address
// parses is an error.
func Parse(r io.Reader, format string, exported time.Time) ([]core.Evidence, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSize {
		return nil, fmt.Errorf("file is larger than %d MiB", maxSize>>20)
	}
	text := decode(data)
	if format == "" || format == "auto" {
		if format = detect(text); format == "" {
			return nil, errors.New("cannot tell the file format; name it explicitly")
		}
	}
	parse, ok := parsers[format]
	if !ok {
		return nil, fmt.Errorf("unknown format %q", format)
	}
	records, err := parse(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", format, err)
	}
	var out []core.Evidence
	seen := map[core.Evidence]bool{}
	for _, rec := range records {
		addr, err := netip.ParseAddr(strings.TrimSpace(rec.addr))
		if err != nil {
			continue
		}
		addr = addr.WithZone("").Unmap()
		if !passive.Usable(addr) {
			continue
		}
		e := core.Evidence{
			Addr: addr, Source: "file:" + format, Kind: core.KindRecorded,
			Detail: clean(rec.detail), MAC: passive.MAC(rec.mac), Name: clean(rec.name), Time: exported,
		}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no address found in the file", format)
	}
	return out, nil
}

// decode handles the byte order marks and UTF-16 that Windows tools write.
func decode(b []byte) string {
	var order binary.ByteOrder
	switch {
	case len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe:
		order = binary.LittleEndian
	case len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff:
		order = binary.BigEndian
	default:
		return strings.TrimPrefix(string(b), "\ufeff")
	}
	units := make([]uint16, (len(b)-2)/2)
	for i := range units {
		units[i] = order.Uint16(b[2+2*i:])
	}
	return string(utf16.Decode(units))
}

// clean drops control characters and a trailing dot, and bounds the length.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.TrimRight(strings.TrimSpace(s), ".")
	if r := []rune(s); len(r) > 253 {
		s = string(r[:253])
	}
	return s
}

func lines(text string) []string {
	return strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
}

var (
	ciscoHeadRE   = regexp.MustCompile(`(?m)^(Protocol\s+Address\s.*Hardware Addr|Address\s+Age\s+MAC Address|IP ARP Table|Internet\s+\d+\.\d+\.\d+\.\d+\s)`)
	junosHeadRE   = regexp.MustCompile(`(?m)^MAC Address\s+Address\s.*Interface`)
	iscRE         = regexp.MustCompile(`(?m)^\s*lease\s+\S+\s*\{|dhcpd\.leases|^authoring-byte-order`)
	dnsmasqRE     = regexp.MustCompile(`(?m)^\d+ [0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5} \d+\.\d+\.\d+\.\d+ \S+`)
	zoneRE        = regexp.MustCompile(`(?m)^\$(ORIGIN|TTL)\s|^[^,;"]*\s(A|AAAA|PTR|SOA)\s+\S`)
	ipColumns     = []string{"ip", "ip address", "ipaddress", "address"}
	nameColumns   = []string{"name", "hostname", "host name", "dnshostname"}
	macColumns    = []string{"mac", "mac address", "macaddress", "hwaddr"}
	typeColumns   = []string{"type", "recordtype"}
	dataColumns   = []string{"data", "recorddata", "ipaddress", "ipv4address"}
	dhcpIPColumns = []string{"ipaddress", "client ip address"}
)

func detect(text string) string {
	head := text
	if len(head) > 64<<10 {
		head = head[:64<<10]
	}
	head = strings.ReplaceAll(head, "\r\n", "\n")
	switch {
	case junosHeadRE.MatchString(head):
		return "junos-arp"
	case ciscoHeadRE.MatchString(head):
		return "cisco-arp"
	case iscRE.MatchString(head):
		return "isc-leases"
	case dnsmasqRE.MatchString(head):
		return "dnsmasq-leases"
	}
	if t, err := readTable(head); err == nil {
		switch {
		case t.has("address") && t.has("hwaddr"):
			return "kea-csv"
		case t.has("dnshostname") || t.has("ipv4address") && (t.has("distinguishedname") || t.has("operatingsystem") || t.has("objectclass")):
			return "ad-computers-csv"
		case t.has(typeColumns...) && t.has(dataColumns...) && t.has(nameColumns...):
			return "windows-dns-csv"
		case t.has(dhcpIPColumns...) && t.has("clientid", "addressstate", "scopeid", "unique id", "client ip address"):
			return "windows-dhcp-csv"
		case t.has(ipColumns...):
			return "csv"
		}
	}
	if zoneRE.MatchString(head) {
		return "dns-zone"
	}
	return ""
}

// table is a delimited file with a header row.
type table struct {
	cols map[string]int
	rows [][]string
}

func readTable(text string) (table, error) {
	// PowerShell 5 puts a "#TYPE ..." line above the header.
	for {
		text = strings.TrimLeft(text, "\r\n")
		if !strings.HasPrefix(text, "#") {
			break
		}
		_, text, _ = strings.Cut(text, "\n")
	}
	header, _, _ := strings.Cut(text, "\n")
	r := csv.NewReader(strings.NewReader(text))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	// The delimiter follows the exporting machine's locale.
	for _, d := range []rune{'\t', ';'} {
		if strings.Count(header, string(d)) > strings.Count(header, string(r.Comma)) {
			r.Comma = d
		}
	}
	all, err := r.ReadAll()
	if len(all) == 0 {
		return table{}, errors.Join(errors.New("empty file"), err)
	}
	t := table{cols: map[string]int{}, rows: all[1:]}
	for i, c := range all[0] {
		t.cols[strings.ToLower(strings.TrimSpace(c))] = i
	}
	return t, err
}

func (t table) has(names ...string) bool {
	return slices.ContainsFunc(names, func(n string) bool { _, ok := t.cols[n]; return ok })
}

// get returns the first non-empty value among the named columns.
func (t table) get(row []string, names ...string) string {
	for _, n := range names {
		if i, ok := t.cols[n]; ok && i < len(row) {
			if v := strings.TrimSpace(row[i]); v != "" {
				return v
			}
		}
	}
	return ""
}

func csvRecords(text string, required []string, convert func(table, []string) []record) ([]record, error) {
	t, err := readTable(text)
	if err != nil {
		return nil, err
	}
	if !t.has(required...) {
		return nil, fmt.Errorf("no %q column", required[0])
	}
	var out []record
	for _, row := range t.rows {
		out = append(out, convert(t, row)...)
	}
	return out, nil
}

func genericCSV(text string) ([]record, error) {
	return csvRecords(text, ipColumns, func(t table, row []string) []record {
		return []record{{addr: t.get(row, ipColumns...), name: t.get(row, nameColumns...), mac: t.get(row, macColumns...)}}
	})
}

func keaCSV(text string) ([]record, error) {
	return csvRecords(text, []string{"address"}, func(t table, row []string) []record {
		rec := record{addr: t.get(row, "address"), mac: t.get(row, "hwaddr"), name: t.get(row, "hostname")}
		switch t.get(row, "state") {
		case "1":
			rec.detail = "lease declined"
		case "2":
			rec.detail = "lease expired"
		}
		return []record{rec}
	})
}

func windowsDHCP(text string) ([]record, error) {
	return csvRecords(text, dhcpIPColumns, func(t table, row []string) []record {
		rec := record{
			addr: t.get(row, dhcpIPColumns...),
			mac:  t.get(row, "clientid", "unique id"),
			name: t.get(row, "hostname", "name"),
		}
		if s := t.get(row, "addressstate"); s != "" {
			rec.detail = "lease " + s
		}
		return []record{rec}
	})
}

func windowsDNS(text string) ([]record, error) {
	return csvRecords(text, typeColumns, func(t table, row []string) []record {
		kind := strings.ToUpper(t.get(row, typeColumns...))
		// The DNS console writes "Host (A)", "IPv6 Host (AAAA)", "Pointer (PTR)".
		if i := strings.LastIndexByte(kind, '('); i >= 0 {
			kind = strings.TrimSuffix(kind[i+1:], ")")
		}
		name := t.get(row, "hostname", "name")
		zone := strings.TrimSuffix(t.get(row, "zonename"), ".")
		switch {
		case name == "@" || strings.HasPrefix(name, "("):
			name = zone
		case zone != "" && !strings.HasSuffix(name, "."):
			name += "." + zone
		}
		data := t.get(row, dataColumns...)
		switch kind {
		case "A", "AAAA":
			return []record{{addr: data, name: name, detail: kind + " record"}}
		case "PTR":
			if addr, ok := reverseAddr(name); ok {
				return []record{{addr: addr.String(), name: data, detail: "PTR record"}}
			}
		}
		return nil
	})
}

func adComputers(text string) ([]record, error) {
	return csvRecords(text, []string{"ipv4address", "ipv6address"}, func(t table, row []string) []record {
		name := t.get(row, "dnshostname", "name")
		var detail []string
		if v := t.get(row, "operatingsystem"); v != "" {
			detail = append(detail, v)
		}
		if strings.EqualFold(t.get(row, "enabled"), "false") {
			detail = append(detail, "account disabled")
		}
		d := strings.Join(detail, ", ")
		return []record{
			{addr: t.get(row, "ipv4address"), name: name, detail: d},
			{addr: t.get(row, "ipv6address"), name: name, detail: d},
		}
	})
}

// ciscoARP reads `show ip arp` from IOS and NX-OS. Incomplete entries are skipped.
func ciscoARP(text string) ([]record, error) {
	var out []record
	for _, line := range lines(text) {
		f := strings.Fields(line)
		var addr, mac string
		var rest []string
		switch {
		case len(f) >= 4 && f[0] == "Internet": // IOS: Internet addr age mac type [interface]
			addr, mac, rest = f[1], f[3], f[4:]
			if len(rest) > 0 {
				rest = rest[1:]
			}
		case len(f) >= 3: // NX-OS: addr age mac interface [flags]
			addr, mac, rest = f[0], f[2], f[3:]
		}
		// Only the dotted hardware address form is Cisco's.
		if strings.Count(mac, ".") != 2 || passive.MAC(mac) == "" {
			continue
		}
		rec := record{addr: addr, mac: mac}
		if len(rest) > 0 {
			rec.detail = "on " + rest[0]
		}
		out = append(out, rec)
	}
	return out, nil
}

// junosARP reads `show arp`, with or without no-resolve.
func junosARP(text string) ([]record, error) {
	var out []record
	named := false
	for _, line := range lines(text) {
		f := strings.Fields(line)
		if strings.HasPrefix(line, "MAC Address") {
			named = slices.Contains(f, "Name")
			continue
		}
		if len(f) < 3 || strings.Count(f[0], ":") != 5 {
			continue
		}
		rec := record{mac: f[0], addr: f[1]}
		iface := f[2]
		if named && len(f) >= 4 {
			if _, err := netip.ParseAddr(f[2]); err != nil {
				rec.name = f[2]
			}
			iface = f[3]
		}
		rec.detail = "on " + iface
		out = append(out, rec)
	}
	return out, nil
}

// iscLeases reads dhcpd.leases. The file is a log: the last block for an
// address is the current one.
func iscLeases(text string) ([]record, error) {
	var order []string
	latest := map[string]record{}
	var cur record
	for _, line := range lines(text) {
		line = strings.TrimSpace(line)
		f := strings.Fields(strings.TrimSuffix(line, ";"))
		switch {
		case len(f) >= 3 && f[0] == "lease" && f[2] == "{":
			cur = record{addr: f[1]}
		case cur.addr == "":
		case line == "}":
			if _, ok := latest[cur.addr]; !ok {
				order = append(order, cur.addr)
			}
			latest[cur.addr] = cur
			cur = record{}
		case len(f) == 3 && f[0] == "hardware":
			cur.mac = f[2]
		case len(f) >= 2 && f[0] == "client-hostname":
			cur.name = strings.Trim(strings.Join(f[1:], " "), `"`)
		case len(f) == 3 && f[0] == "binding" && f[1] == "state":
			cur.detail = "lease " + f[2]
		}
	}
	out := make([]record, 0, len(order))
	for _, a := range order {
		out = append(out, latest[a])
	}
	return out, nil
}

// dnsmasqLeases reads "expiry mac address hostname client-id". In IPv6 lines the
// second field is an IAID, which passive.MAC rejects.
func dnsmasqLeases(text string) ([]record, error) {
	var out []record
	for _, line := range lines(text) {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		if _, err := strconv.ParseUint(f[0], 10, 64); err != nil {
			continue
		}
		rec := record{addr: f[2], name: f[3]}
		if strings.Contains(f[1], ":") {
			rec.mac = f[1]
		}
		if rec.name == "*" {
			rec.name = ""
		}
		out = append(out, rec)
	}
	return out, nil
}

var (
	ageRE        = regexp.MustCompile(`\[AGE:\d+\]`)
	zoneForRE    = regexp.MustCompile(`(?i)Database file \S+ for (\S+) zone`)
	zoneTTLRE    = regexp.MustCompile(`(?i)^(\d+[smhdw]?)+$`)
	zoneClassSet = []string{"IN", "CH", "HS"}
)

// zoneLines joins parenthesised records into one line and drops comments.
// Quoted strings are blanked: no record read here has one.
func zoneLines(text string) []string {
	var out []string
	var b strings.Builder
	depth, quoted := 0, false
	for _, line := range lines(text) {
	chars:
		for i := 0; i < len(line); i++ {
			c := line[i]
			switch {
			case c == '\\':
				i++
				if !quoted {
					b.WriteByte(c)
					if i < len(line) {
						b.WriteByte(line[i])
					}
				}
			case c == '"':
				quoted = !quoted
			case quoted:
			case c == ';':
				break chars
			case c == '(':
				depth++
				b.WriteByte(' ')
			case c == ')':
				depth--
				b.WriteByte(' ')
			default:
				b.WriteByte(c)
			}
		}
		quoted = false
		if depth <= 0 {
			out = append(out, b.String())
			b.Reset()
			depth = 0
		}
	}
	return append(out, b.String())
}

// dnsZone reads A, AAAA and PTR records from a BIND or Windows zone file. Other
// record types are ignored, and $INCLUDE is never followed.
func dnsZone(text string) ([]record, error) {
	origin := ""
	if m := zoneForRE.FindStringSubmatch(text); m != nil {
		origin = strings.TrimSuffix(m[1], ".")
	}
	full := func(name string) string {
		switch {
		case name == "@":
			return origin
		case strings.HasSuffix(name, "."):
			return strings.TrimSuffix(name, ".")
		case origin == "":
			return name
		}
		return name + "." + origin
	}
	var out []record
	owner := ""
	for _, line := range zoneLines(ageRE.ReplaceAllString(text, "")) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if strings.HasPrefix(f[0], "$") {
			if strings.EqualFold(f[0], "$ORIGIN") && len(f) > 1 {
				origin = full(f[1])
			}
			continue
		}
		// A line starting with white space reuses the previous owner.
		if line[0] != ' ' && line[0] != '\t' {
			owner, f = full(f[0]), f[1:]
		}
		for len(f) > 0 && (zoneTTLRE.MatchString(f[0]) || slices.Contains(zoneClassSet, strings.ToUpper(f[0]))) {
			f = f[1:]
		}
		if len(f) < 2 {
			continue
		}
		switch kind := strings.ToUpper(f[0]); kind {
		case "A", "AAAA":
			out = append(out, record{addr: f[1], name: owner, detail: kind + " record"})
		case "PTR":
			if addr, ok := reverseAddr(owner); ok {
				out = append(out, record{addr: addr.String(), name: full(f[1]), detail: "PTR record"})
			}
		}
	}
	return out, nil
}

// reverseAddr turns a complete in-addr.arpa or ip6.arpa name into its address.
func reverseAddr(name string) (netip.Addr, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if s, ok := strings.CutSuffix(name, ".in-addr.arpa"); ok {
		l := strings.Split(s, ".")
		slices.Reverse(l)
		a, err := netip.ParseAddr(strings.Join(l, "."))
		return a, err == nil && a.Is4()
	}
	if s, ok := strings.CutSuffix(name, ".ip6.arpa"); ok {
		l := strings.Split(s, ".")
		if len(l) != 32 {
			return netip.Addr{}, false
		}
		slices.Reverse(l)
		var b strings.Builder
		for i, n := range l {
			if i > 0 && i%4 == 0 {
				b.WriteByte(':')
			}
			b.WriteString(n)
		}
		a, err := netip.ParseAddr(b.String())
		return a, err == nil
	}
	return netip.Addr{}, false
}
