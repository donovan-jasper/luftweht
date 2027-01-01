package discover

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
)

const (
	tcp  = "tcp"
	udp  = "udp"
	sctp = "sctp"
)

// The discovery probes of the sweep.
var (
	sweepTCP = []int{21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 8080, 8443}
	// 40125 is a high port nothing is expected to use.
	sweepUDP = []int{53, 123, 137, 500, 623, 1900, 5353, 40125}
	// coreUDP is scanned with the TCP top 100.
	coreUDP = []int{53, 67, 69, 88, 111, 123, 137, 138, 161, 162, 177, 389, 427, 443, 445, 500, 514, 520, 623, 631,
		1434, 1701, 1812, 1900, 2049, 3389, 3702, 4500, 5060, 5353, 5355, 5683, 10001, 11211}
)

// servicePorts are internal services outside nmap's common ports, scanned with
// the TCP top 100.
var servicePorts = []int{1514, 1515, 2375, 2376, 2379, 4505, 4506, 5601, 5671, 5672, 6379, 6443, 8006, 9092, 9200,
	9300, 9389, 9392, 9401, 9443, 9997, 10050, 10051, 10250, 11211, 27017, 47001, 55000, 61616}

// sctpPingPort is the port nmap's -PY uses when none is named.
const sctpPingPort = 80

// portSet is a set of (protocol, port).
type portSet map[string]map[int]bool

func (s portSet) has(proto string, port int) bool { return s[proto][port] }

func (s portSet) add(proto string, port int) {
	if s[proto] == nil {
		s[proto] = map[int]bool{}
	}
	s[proto][port] = true
}

// parsePorts reads "80,8000-8100,U:161,9100/tcp". A protocol written on an item
// applies to that item only. An item without one gets the protocols in bare.
func parsePorts(spec string, bare ...string) (portSet, error) {
	set := portSet{}
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		protos := bare
		numbers := item
		if prefix, rest, ok := strings.Cut(item, ":"); ok {
			proto, known := map[string]string{"t": tcp, "u": udp, "s": sctp, tcp: tcp, udp: udp, sctp: sctp}[strings.ToLower(prefix)]
			if !known {
				return nil, fmt.Errorf("port %q: unknown protocol", item)
			}
			protos, numbers = []string{proto}, rest
		} else if rest, suffix, ok := strings.Cut(item, "/"); ok {
			proto := strings.ToLower(suffix)
			if proto != tcp && proto != udp && proto != sctp {
				return nil, fmt.Errorf("port %q: unknown protocol", item)
			}
			protos, numbers = []string{proto}, rest
		}
		first, last, isRange := strings.Cut(numbers, "-")
		if !isRange {
			last = first
		}
		lo, err1 := strconv.Atoi(first)
		hi, err2 := strconv.Atoi(last)
		if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
			return nil, fmt.Errorf("port %q: want a number from 1 to 65535 or a range", item)
		}
		for _, proto := range protos {
			for p := lo; p <= hi; p++ {
				set.add(proto, p)
			}
		}
	}
	return set, nil
}

// without returns the ports of list that are not in excluded, in list order.
func without(list []int, excluded map[int]bool) []int {
	out := make([]int, 0, len(list))
	for _, p := range list {
		if !excluded[p] {
			out = append(out, p)
		}
	}
	return out
}

// only returns the ports of list that are in allowed, in list order.
func only(list []int, allowed map[int]bool) []int {
	out := []int{}
	for _, p := range list {
		if allowed[p] {
			out = append(out, p)
		}
	}
	return out
}

func sorted(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// joinPorts writes a port list, with runs of three or more as ranges.
func joinPorts(ports []int) string {
	ports = slices.Clone(ports)
	slices.Sort(ports)
	ports = slices.Compact(ports)
	var parts []string
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && ports[j+1] == ports[j]+1 {
			j++
		}
		switch {
		case j-i >= 2:
			parts = append(parts, strconv.Itoa(ports[i])+"-"+strconv.Itoa(ports[j]))
		case j > i:
			parts = append(parts, strconv.Itoa(ports[i]), strconv.Itoa(ports[j]))
		default:
			parts = append(parts, strconv.Itoa(ports[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

// controlPorts picks n distinct high ports that are neither in use by the step
// nor excluded.
func controlPorts(n int, used []int, excluded map[int]bool) []int {
	var out []int
	for try := 0; len(out) < n && try < 10000; try++ {
		p := 30000 + rand.IntN(30000)
		if !excluded[p] && !slices.Contains(used, p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
