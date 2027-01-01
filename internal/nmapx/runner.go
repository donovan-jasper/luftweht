// Package nmapx runs one nmap process and says which of its results can be
// trusted. A reply is evidence; silence counts only when the run proves it.
package nmapx

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/nmap"
)

// Job is one nmap invocation. Args must not name targets or output files.
type Job struct {
	Args    []string
	Targets []netip.Addr
	// OnReply and OnSent, either of which may be nil, report packets while nmap
	// runs: a target's first reply, and each packet sent. Like onOpen they are
	// called from another goroutine and never after Run returns. Setting either
	// adds --packet-trace, which changes what nmap prints and not what it sends.
	// A reply heard this way is provisional: only the result proves anything.
	OnReply func(netip.Addr)
	OnSent  func()
}

// Result is what one run found. It is meaningful even when Run returns an
// error: positive findings are kept and nothing is proven.
type Result struct {
	Evidence []core.Evidence
	Ports    []core.Port
	Proven   map[netip.Addr]bool // targets whose negative results can be trusted
	Warnings []string
	Unsent   bool // nmap said it could not send: the path failed, not the targets
	// Unreachable are the targets a router says it cannot reach, which nothing
	// was heard from.
	Unreachable map[netip.Addr]bool
}

// Runner runs nmap jobs. onOpen, which may be nil, is called as soon as nmap
// prints an open port, from another goroutine but never after Run returns.
type Runner interface {
	Run(ctx context.Context, job Job, onOpen func(core.Port)) (Result, error)
}

// NewRunner returns a Runner for the nmap binary at bin.
func NewRunner(bin string) Runner { return runner{bin} }

type runner struct{ bin string }

func (r runner) Run(ctx context.Context, job Job, onOpen func(core.Port)) (Result, error) {
	result := Result{Proven: map[netip.Addr]bool{}, Unreachable: map[netip.Addr]bool{}}
	args, err := arguments(job)
	if err != nil {
		return result, err
	}
	out, err := os.CreateTemp("", "luftweht-nmap-*.xml")
	if err != nil {
		return result, err
	}
	out.Close()
	defer os.Remove(out.Name())
	args = append(args, "-iL", "-", "-oX", out.Name())

	p := newParse(job, onOpen)
	var input strings.Builder
	for _, a := range job.Targets {
		input.WriteString(a.String() + "\n")
	}
	stdout := &lineWriter{line: p.stdout}
	stderr := &lineWriter{line: func(s string) { p.errLines = append(p.errLines, s) }}
	name, args := r.lineBuffered(args)
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input.String())
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	stdout.flush()
	stderr.flush()
	if ctx.Err() != nil {
		runErr = fmt.Errorf("nmap interrupted: %w", ctx.Err())
	} else if runErr != nil {
		runErr = fmt.Errorf("nmap failed: %w: %s", runErr, strings.Join(tail(p.errLines, 5), "; "))
	}

	data, err := os.ReadFile(out.Name())
	if err != nil {
		runErr = errors.Join(runErr, err)
	}
	run, err := nmap.ParseXML(data)
	if err != nil {
		run = salvage(data)
		runErr = firstOf(runErr, fmt.Errorf("invalid nmap XML: %w", err))
	} else if run.RunStats.Finished.Exit != "success" {
		runErr = firstOf(runErr, errors.New("nmap did not report a successful finish"))
	}
	p.finish(run, runErr == nil, &result)
	return result, runErr
}

// lineBuffered runs nmap under stdbuf where there is one, so that each line
// arrives as it is printed: into a pipe, nmap holds lines back until a block is
// full or it finds an open port. stdbuf becomes nmap, so signals still reach it.
func (r runner) lineBuffered(args []string) (string, []string) {
	stdbuf, err := exec.LookPath("stdbuf")
	if err != nil {
		return r.bin, args
	}
	bin, err := exec.LookPath(r.bin)
	if err != nil {
		return r.bin, args // reports what is wrong with it
	}
	return stdbuf, append([]string{"-oL", bin}, args...)
}

// firstOf keeps the first cause of a failed run.
func firstOf(first, next error) error {
	if first != nil {
		return first
	}
	return next
}

func tail(s []string, n int) []string { return s[max(0, len(s)-n):] }

// arguments validates a job and adds what the parsing depends on.
func arguments(job Job) ([]string, error) {
	for i, a := range job.Args {
		timing, isTiming := strings.CutPrefix(a, "-T")
		if isTiming && timing == "" && i+1 < len(job.Args) {
			timing = job.Args[i+1]
		}
		switch {
		case isTiming && slices.Contains([]string{"4", "5", "aggressive", "insane"}, strings.ToLower(timing)),
			strings.HasPrefix(a, "--min-rate"),
			strings.HasPrefix(a, "--host-timeout"),
			strings.HasPrefix(a, "--defeat-icmp-ratelimit"):
			return nil, fmt.Errorf("nmap argument %q is not allowed", a)
		}
	}
	args := slices.Clone(job.Args)
	// -v gives the live "Discovered open port" lines and lists silent hosts.
	if !slices.Contains(args, "-v") && !slices.Contains(args, "-vv") {
		args = append(args, "-v")
	}
	if (job.OnReply != nil || job.OnSent != nil) && !slices.Contains(args, "--packet-trace") {
		args = append(args, "--packet-trace")
	}
	six := 0
	for _, a := range job.Targets {
		if !a.IsValid() {
			return nil, errors.New("invalid target address")
		}
		if a.Is6() {
			six++
		}
	}
	if six > 0 {
		if six != len(job.Targets) {
			return nil, errors.New("IPv4 and IPv6 targets cannot share a run")
		}
		if !slices.Contains(args, "-6") {
			args = append(args, "-6")
		}
	}
	return args, nil
}

// lineWriter hands complete lines to a callback.
type lineWriter struct {
	buf  []byte
	line func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		w.line(strings.TrimRight(string(w.buf[:i]), "\r"))
		w.buf = w.buf[i+1:]
	}
}

func (w *lineWriter) flush() {
	if len(w.buf) > 0 {
		w.line(string(w.buf))
		w.buf = nil
	}
}

// salvage reads the complete <host> elements of a truncated document.
func salvage(data []byte) *nmap.NmapRun {
	run := &nmap.NmapRun{}
	d := xml.NewDecoder(bytes.NewReader(data))
	for {
		token, err := d.Token()
		if err != nil {
			return run
		}
		if start, ok := token.(xml.StartElement); ok && start.Name.Local == "host" {
			var h nmap.Host
			if d.DecodeElement(&h, &start) != nil {
				return run
			}
			run.Hosts = append(run.Hosts, h)
		}
	}
}

type portKey struct {
	addr   netip.Addr
	proto  string
	number int
}

var openLine = regexp.MustCompile(`^Discovered open port (\d+)/(tcp|udp|sctp) on (\S+)`)

type parse struct {
	job      Job
	onOpen   func(core.Port)
	targets  map[netip.Addr]netip.Addr // canonical address to the caller's value
	live     []portKey
	seen     map[portKey]bool
	replied  map[netip.Addr]bool // targets already reported to OnReply
	outLines []string            // stdout lines that may be warnings
	errLines []string
}

func newParse(job Job, onOpen func(core.Port)) *parse {
	p := &parse{job: job, onOpen: onOpen, targets: map[netip.Addr]netip.Addr{}, seen: map[portKey]bool{},
		replied: map[netip.Addr]bool{}}
	for _, a := range job.Targets {
		p.targets[canonical(a)] = a
	}
	return p
}

func canonical(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// address parses an address from nmap, preferring the caller's form of it.
func (p *parse) address(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	if target, ok := p.targets[canonical(a)]; ok {
		return target, true
	}
	return a, true
}

// banner matches stdout lines that carry text chosen by a scanned machine.
var banner = regexp.MustCompile(`^(\d+/(tcp|udp|sctp)\s|\||SF[:-]|Service Info:|Nmap scan report for |rDNS record for |MAC Address: )`)

// traced are the lines of --packet-trace: nmap's own summary of one packet.
var traced = regexp.MustCompile(`^(SENT|RCVD|CONN|NSOCK) `)

var (
	traceARP  = regexp.MustCompile(`^RCVD \([0-9.]+s\) ARP reply (\S+) is-at `)
	traceFrom = regexp.MustCompile(`^RCVD \([0-9.]+s\) (\S+)[^\[>]* \[?([0-9a-fA-F.:%]+[0-9a-zA-Z]*) > `)
	// An unprivileged scan connects instead of sending packets of its own.
	traceConnect = regexp.MustCompile(`^CONN \([0-9.]+s\) \S+ \S+ > (\S+) => (.*)$`)
)

// source returns the sender of a received packet, as nmap printed it.
func source(line string) string {
	if m := traceARP.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	m := traceFrom.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	proto, from := m[1], m[2]
	// These have a port after the address, IPv6 ones without brackets.
	if proto == "TCP" || proto == "UDP" || proto == "SCTP" {
		i := strings.LastIndexByte(from, ':')
		if i < 0 {
			return ""
		}
		from = from[:i]
	}
	return from
}

// trace reads one line of --packet-trace.
func (p *parse) trace(line string) {
	var sent bool
	var from string
	switch {
	case strings.HasPrefix(line, "SENT "):
		sent = true
	case strings.HasPrefix(line, "RCVD "):
		from = source(line)
	default:
		m := traceConnect.FindStringSubmatch(line)
		if m == nil {
			return
		}
		sent = m[2] == "Operation now in progress"
		if i := strings.LastIndexByte(m[1], ':'); i > 0 && (m[2] == "Connected" || m[2] == "Connection refused") {
			from = m[1][:i]
		}
	}
	if sent && p.job.OnSent != nil {
		p.job.OnSent()
	}
	if from == "" || p.job.OnReply == nil {
		return
	}
	a, err := netip.ParseAddr(from)
	if err != nil {
		return
	}
	// Anything else the capture saw is not an answer to this run.
	if target, ok := p.targets[canonical(a)]; ok && !p.replied[target] {
		p.replied[target] = true
		p.job.OnReply(target)
	}
}

func (p *parse) stdout(line string) {
	if traced.MatchString(line) {
		p.trace(line)
		return
	}
	if m := openLine.FindStringSubmatch(line); m != nil {
		number, err := strconv.Atoi(m[1])
		addr, ok := p.address(m[3])
		key := portKey{addr, m[2], number}
		if err == nil && ok && number <= 65535 && !p.seen[key] {
			p.seen[key] = true
			p.live = append(p.live, key)
			if p.onOpen != nil {
				p.onOpen(core.Port{Addr: addr, Proto: m[2], Number: number, State: core.StateOpen, Time: time.Now()})
			}
		}
		return
	}
	if !banner.MatchString(line) {
		p.outLines = append(p.outLines, line)
	}
}

// sendFailures are nmap messages after which silence means nothing.
var sendFailures = []string{
	"sendto", "send_ip", "eth_send", "offending packet", "omitting future",
	"failed to send", "could not send", "unable to send",
	"failed to determine", "failed to find route", "no route to host",
	"network is unreachable", "network is down", "host is down",
	"strange", "no buffer space", "operation not permitted", "permission denied",
	"cannot assign requested address", "too many open files", "socket troubles",
	"unable to find appropriate interface", "host timeout", "giving up", "quitting!",
}

var addressToken = regexp.MustCompile(`[0-9a-fA-F]*[.:][0-9a-fA-F.:]*[0-9a-fA-F:]`)

// warnings splits nmap's messages into those that void the whole run and
// those that void one target.
func (p *parse) warnings(result *Result) (all bool, voided map[netip.Addr]bool) {
	voided = map[netip.Addr]bool{}
	for _, line := range slices.Concat(p.outLines, p.errLines) {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "highly aggressive --min-hostgroup"):
			continue // asked for: every target of a run is worked at once
		case strings.Contains(lower, "retransmission cap"):
			named := false
			for _, token := range addressToken.FindAllString(line, -1) {
				if a, err := netip.ParseAddr(token); err == nil {
					if target, ok := p.targets[canonical(a)]; ok {
						voided[target], named = true, true
					}
				}
			}
			all = all || !named
		case slices.ContainsFunc(sendFailures, func(s string) bool { return strings.Contains(lower, s) }):
			all, result.Unsent = true, true
		case !strings.HasPrefix(lower, "warning"):
			continue
		}
		if len(result.Warnings) < 100 && !slices.Contains(result.Warnings, line) {
			result.Warnings = append(result.Warnings, line)
		}
	}
	return all, voided
}

// finish turns the XML and the live lines into the result. ok says the
// process and the XML both reported success.
func (p *parse) finish(run *nmap.NmapRun, ok bool, result *Result) {
	now := time.Now()
	ping := slices.Contains(p.job.Args, "-sn") || slices.Contains(p.job.Args, "-sP")

	requested, scanned := 0, map[string]bool{}
	for _, s := range run.ScanInfo {
		requested += s.NumServices
		scanned[s.Protocol] = true
	}
	if !ping {
		for _, a := range p.job.Args {
			if (a == "-sS" || a == "-sT") && !scanned["tcp"] || a == "-sU" && !scanned["udp"] {
				requested = 0 // a requested protocol was not scanned
				break
			}
		}
	}

	open := map[portKey]bool{} // open ports accepted from the XML
	listed := map[netip.Addr]bool{}
	doubt := map[netip.Addr]string{} // why a target cannot be proven

	for _, h := range run.Hosts {
		var addr netip.Addr
		var mac, vendor string
		for _, a := range h.Addresses {
			switch a.AddrType {
			case "ipv4", "ipv6":
				if parsed, ok := p.address(a.Addr); ok {
					addr = parsed
				}
			case "mac":
				mac, vendor = strings.ToLower(a.Addr), a.Vendor
			}
		}
		if !addr.IsValid() {
			continue
		}
		listed[addr] = true
		status := h.Status
		replied := status.State == "up" && hostReplies[status.Reason] && fromTarget(status.ReasonIP, addr)
		if replied {
			detail := status.Reason
			if status.ReasonTTL > 0 {
				detail += " ttl=" + strconv.Itoa(status.ReasonTTL)
			}
			if vendor != "" {
				detail += " vendor=" + vendor
			}
			result.Evidence = append(result.Evidence, core.Evidence{Addr: addr, Source: "nmap:ping", Kind: core.KindAnswered,
				Detail: detail, MAC: mac, TTL: status.ReasonTTL, Time: now})
		}
		if h.TimedOut {
			doubt[addr] = "host timed out"
		}

		// A router that cannot reach the address says so in its place.
		unreachable := ping && status.State == "down" && status.Reason == "host-unreach"
		heard := replied

		distinct, collapsed := map[portKey]bool{}, 0
		for _, x := range h.Ports.Ports {
			key := portKey{addr, x.Protocol, x.PortID}
			if distinct[key] {
				doubt[addr] = "a port is listed twice"
			}
			distinct[key] = true
			s := x.State
			if badNegative[s.Reason] {
				doubt[addr] = "probes failed with " + s.Reason
			}
			answered := portReplied(s, addr)
			heard = heard || answered
			unreachable = unreachable || s.Reason == "host-unreach" && s.ReasonIP != "" && !fromTarget(s.ReasonIP, addr)
			if s.State == core.StateOpen {
				if !answered {
					doubt[addr] = "open port without a reply: " + s.Reason
					continue
				}
				open[key] = true
			}
			result.Ports = append(result.Ports, core.Port{Addr: addr, Proto: x.Protocol, Number: x.PortID,
				State: s.State, Reason: s.Reason, Service: x.Service.Name, Version: version(x.Service),
				Product: x.Service.Product, Scripts: scripts(x.Scripts), TTL: s.ReasonTTL, Time: now})
			if answered {
				result.Evidence = append(result.Evidence, portEvidence(key, s.Reason, mac, s.ReasonTTL, now))
			}
		}
		for _, e := range h.Ports.ExtraPorts {
			collapsed += e.Count
			if e.State == core.StateOpen {
				doubt[addr] = "open ports were not listed"
			}
			for _, r := range e.Reasons {
				reason := singular(r.Reason)
				if badNegative[reason] {
					doubt[addr] = "probes failed with " + reason
				}
				unreachable = unreachable || reason == "host-unreach"
				// A reset or refusal can only be an answer. The sender of a
				// collapsed unreachable is not recorded, so it is not one.
				if e.State == core.StateClosed && (reason == "reset" || reason == "conn-refused") {
					heard = true
					result.Evidence = append(result.Evidence, core.Evidence{Addr: addr, Source: "nmap:port", Kind: core.KindAnswered,
						Detail: fmt.Sprintf("%s (%d %s ports)", reason, r.Count, r.Proto), MAC: mac, Time: now})
				}
			}
		}

		// What a script says of the whole machine is one more observation of it.
		for _, s := range scripts(h.HostScripts) {
			result.Evidence = append(result.Evidence, core.Evidence{Addr: addr, Source: "nmap:script", Kind: core.KindAnswered,
				Detail: s.ID + ": " + s.Output, MAC: mac, Time: now})
		}

		if unreachable && !heard {
			result.Unreachable[addr] = true
		}

		switch {
		case ping:
			if !replied && !(status.State == "down" && (status.Reason == "no-response" || status.Reason == "host-unreach")) {
				doubt[addr] = "no trustworthy answer or silence: " + status.State + " " + status.Reason
			}
		case status.State != "up":
			doubt[addr] = "ports were not scanned: host " + status.State
		case requested == 0 || len(distinct)+collapsed != requested:
			doubt[addr] = fmt.Sprintf("%d of %d ports accounted for", len(distinct)+collapsed, requested)
		}
	}

	// Ports nmap printed as open stay open, whatever became of the XML.
	for _, key := range p.live {
		if open[key] {
			continue
		}
		doubt[key.addr] = "an open port is missing from the XML"
		result.Ports = slices.DeleteFunc(result.Ports, func(x core.Port) bool {
			return x.Addr == key.addr && x.Proto == key.proto && x.Number == key.number
		})
		result.Ports = append(result.Ports, core.Port{Addr: key.addr, Proto: key.proto, Number: key.number,
			State: core.StateOpen, Provisional: true, Time: now})
		result.Evidence = append(result.Evidence, portEvidence(key, core.StateOpen, "", 0, now))
	}

	if !ok {
		// A failed run says nothing about what is not there.
		result.Ports = slices.DeleteFunc(result.Ports, func(x core.Port) bool { return x.State != core.StateOpen })
	}
	all, voided := p.warnings(result)
	if !ok || all {
		return
	}
	for _, target := range p.job.Targets {
		switch {
		case voided[target]:
		case !listed[target]:
			result.Warnings = append(result.Warnings, target.String()+": unproven: not in the XML")
		case doubt[target] != "":
			result.Warnings = append(result.Warnings, target.String()+": unproven: "+doubt[target])
		default:
			result.Proven[target] = true
		}
	}
}

// hostReplies are the host status reasons that mean a packet came back.
var hostReplies = map[string]bool{
	"echo-reply": true, "timestamp-reply": true, "addressmask-reply": true,
	"syn-ack": true, "split-handshake-syn": true, "reset": true, "conn-refused": true, "tcp-response": true,
	"udp-response": true, "port-unreach": true, "proto-unreach": true, "proto-response": true,
	"arp-response": true, "nd-response": true, "init-ack": true, "abort": true,
}

// badNegative are port reasons showing the probe never got a fair chance.
var badNegative = map[string]bool{"perm-denied": true, "net-unreach": true, "unknown-response": true}

// singular undoes the plural reason names some nmap versions write in extraports.
func singular(reason string) string {
	if strings.HasSuffix(reason, "unreaches") {
		return strings.TrimSuffix(reason, "es")
	}
	return strings.TrimSuffix(reason, "s")
}

// fromTarget reports whether the reply came from the address itself. nmap
// records reason_ip when somebody else sent it.
func fromTarget(reasonIP string, addr netip.Addr) bool {
	if reasonIP == "" {
		return true
	}
	a, err := netip.ParseAddr(reasonIP)
	return err == nil && canonical(a) == canonical(addr)
}

func portReplied(s nmap.State, addr netip.Addr) bool {
	if !fromTarget(s.ReasonIP, addr) {
		return false
	}
	switch s.State {
	case core.StateOpen:
		return slices.Contains([]string{"syn-ack", "split-handshake-syn", "udp-response", "init-ack", "proto-response", "tcp-response"}, s.Reason)
	case core.StateClosed:
		return slices.Contains([]string{"reset", "conn-refused", "port-unreach", "proto-unreach", "abort"}, s.Reason)
	case "unfiltered":
		return s.Reason == "reset"
	case core.StateFiltered:
		switch s.Reason {
		// A machine's own firewall sends these. A TTL shows that a packet
		// arrived rather than a local error.
		case "port-unreach", "proto-unreach", "admin-prohibited", "host-prohibited", "net-prohibited":
			return s.ReasonTTL > 0
		// Routers send this for others, so the sender must be named.
		case "host-unreach":
			return s.ReasonIP != ""
		}
	}
	return false
}

func portEvidence(key portKey, reason, mac string, ttl int, now time.Time) core.Evidence {
	detail := reason + " " + strconv.Itoa(key.number)
	if key.proto != "tcp" {
		detail += "/" + key.proto
	}
	return core.Evidence{Addr: key.addr, Source: "nmap:port", Kind: core.KindAnswered, Detail: detail, MAC: mac, TTL: ttl, Time: now}
}

// The most kept of the scripts of one port or machine, and of one script's
// output: the scanned machine chooses how much there is.
const (
	maxScripts      = 20
	maxScriptOutput = 4096
)

func scripts(in []nmap.Script) (out []core.Script) {
	for _, s := range in[:min(len(in), maxScripts)] {
		text := strings.TrimSpace(s.Output)
		if len(text) > maxScriptOutput {
			text = strings.ToValidUTF8(text[:maxScriptOutput], "") + " [cut]"
		}
		out = append(out, core.Script{ID: s.ID, Output: text})
	}
	return out
}

// version is what version detection says of a service beside its product.
func version(s nmap.Service) string {
	parts := []string{s.Version}
	if s.ExtraInfo != "" {
		parts = append(parts, "("+s.ExtraInfo+")")
	}
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), " ")
}
