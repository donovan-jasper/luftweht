package store

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// FlagBlanketReply marks an address in a subnet where nearly every address
// answers a ping the same way and nothing else, as a middlebox would.
// core.Assess does not know it, so it is assessed as a shared MAC is: one device
// answering for many.
const FlagBlanketReply = "blanket-reply"

// A coverage step may be written "id|proof". The proof says what was sent:
// space separated items, each a probe name or name:ports, as in "E S:22,80-90".
// Done coverage holds only for what its proof lists.
const proofMark = "|"

// proof maps each probe to the ports it was sent to.
type proof map[string]map[int]bool

func parseProof(s string) (proof, error) {
	p := proof{}
	for _, item := range strings.Fields(s) {
		name, list, _ := strings.Cut(item, ":")
		if p[name] == nil {
			p[name] = map[int]bool{}
		}
		if list == "" {
			continue
		}
		for _, r := range strings.Split(list, ",") {
			first, last, isRange := strings.Cut(r, "-")
			if !isRange {
				last = first
			}
			lo, err1 := strconv.Atoi(first)
			hi, err2 := strconv.Atoi(last)
			if err1 != nil || err2 != nil || lo < 0 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid proof item %q", item)
			}
			for n := lo; n <= hi; n++ {
				p[name][n] = true
			}
		}
	}
	return p, nil
}

// holds reports whether everything in need was sent.
func (p proof) holds(need proof) bool {
	for name, ports := range need {
		have, ok := p[name]
		if !ok {
			return false
		}
		for n := range ports {
			if !have[n] {
				return false
			}
		}
	}
	return true
}

// union returns the proof of both a and b.
func union(a, b string) (string, error) {
	p, err := parseProof(a + " " + b)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(p))
	for name := range p {
		names = append(names, name)
	}
	slices.Sort(names)
	for i, name := range names {
		ports := make([]int, 0, len(p[name]))
		for n := range p[name] {
			ports = append(ports, n)
		}
		slices.Sort(ports)
		var ranges []string
		for j := 0; j < len(ports); {
			k := j
			for k+1 < len(ports) && ports[k+1] == ports[k]+1 {
				k++
			}
			r := strconv.Itoa(ports[j])
			if k > j {
				r += "-" + strconv.Itoa(ports[k])
			}
			ranges = append(ranges, r)
			j = k + 1
		}
		if len(ranges) > 0 {
			names[i] += ":" + strings.Join(ranges, ",")
		}
	}
	return strings.Join(names, " "), nil
}
