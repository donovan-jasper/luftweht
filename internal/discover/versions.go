package discover

// Every open port is identified, with version detection and nmap's safe default
// scripts, soon after it is found: a round of it follows each slice of the port
// steps, while no other nmap process runs, so no machine has two at once.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/nmapx"
)

const (
	// versionScripts guess no password and have no outside host contacted. Some
	// that nmap calls safe do, and are left out by name: backorifice-info
	// searches for the password, netbus-info signs in with an empty one,
	// ftp-bounce sends a server to scanme.nmap.org and dns-recursion has one
	// resolve www.wikipedia.org.
	versionScripts = "default and safe and not (intrusive or brute or external or snmp-* or " +
		"backorifice-info or netbus-info or ftp-bounce or dns-recursion)"
	scriptTimeout = "2m"
	// versionHosts is the most machines of one process, which is also the most
	// an interruption loses the answers of.
	versionHosts = 8
	// manyPorts is more open ports than a machine plausibly has.
	manyPorts = 100
	// versionParallelism is the most connections one process has under way.
	versionParallelism = 20
)

// droppedProbes are left out of nmap's probe file: one guesses the SNMP
// password "public", the other trips antivirus.
var droppedProbes = []string{"SNMPv1public", "BackOrifice"}

type portID struct {
	addr   netip.Addr
	proto  string
	number int
}

// versionJob is what one nmap process is asked to identify: the same ports on
// every one of its machines.
type versionJob struct {
	class
	tcp, udp []int
	addrs    []netip.Addr
}

func (j versionJob) ports() []core.Port {
	var out []core.Port
	for _, a := range j.addrs {
		for _, n := range j.tcp {
			out = append(out, core.Port{Addr: a, Proto: tcp, Number: n})
		}
		for _, n := range j.udp {
			out = append(out, core.Port{Addr: a, Proto: udp, Number: n})
		}
	}
	return out
}

// versionWork is the open ports still to be identified, and what is left alone.
type versionWork struct {
	jobs                  []versionJob
	identified, waiting   int // waiting includes those tried in this run
	ot, printer, crowded  int // ports left alone
	untried, failed, gone int
}

// versionWork groups the open ports that still need identifying into processes.
func (e *Engine) versionWork() (w versionWork, err error) {
	pending, crowded, identified, err := e.store.Unidentified(manyPorts)
	if err != nil {
		return w, fmt.Errorf("database: %w", err)
	}
	w.identified, w.crowded = identified, crowded

	var hosts []netip.Addr // in the store's order, which is by address
	byHost := map[netip.Addr][]core.Port{}
	for _, p := range pending {
		a := p.Addr
		switch {
		case !e.scope.Contains(a) || e.own[a] || e.excludedPorts.has(p.Proto, p.Number):
		case e.scope.OT(a):
			w.ot++
		case p.Number >= 9100 && p.Number <= 9107:
			w.printer++
		default:
			if byHost[a] == nil {
				hosts = append(hosts, a)
			}
			byHost[a] = append(byHost[a], p)
		}
	}

	type key struct {
		class
		ports string
	}
	var order []key
	same := map[key]*versionJob{}
	for _, a := range hosts {
		j := versionJob{class: e.classOf(a)}
		for _, p := range byHost[a] {
			w.waiting++
			switch {
			case e.tried[portID{a, p.Proto, p.Number}]:
				continue
			case p.Proto == tcp:
				j.tcp = append(j.tcp, p.Number)
			default:
				j.udp = append(j.udp, p.Number)
			}
			w.untried++
		}
		if len(j.tcp)+len(j.udp) == 0 {
			continue
		}
		k := key{j.class, joinPorts(j.tcp) + " " + joinPorts(j.udp)}
		if same[k] == nil {
			same[k] = &j
			order = append(order, k)
		}
		same[k].addrs = append(same[k].addrs, a)
	}
	for _, k := range order {
		j := *same[k]
		size := versionHosts
		if j.attached {
			size = 1 // as for port scans: ARP is paced by the starts
		}
		for part := range slices.Chunk(j.addrs, size) {
			one := j
			one.addrs = part
			w.jobs = append(w.jobs, one)
		}
	}
	return w, nil
}

// probeFile writes nmap's probe file without the probes that are never sent.
// It is empty if nmap has none.
func (e *Engine) probeFile() (string, error) {
	if e.probes != "" {
		return e.probes, nil
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(e.cfg.ServicesFile), "nmap-service-probes"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var out strings.Builder
	drop := false
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 2 && f[0] == "Probe" {
			drop = slices.Contains(droppedProbes, f[2])
		}
		if !drop {
			out.WriteString(line)
		}
	}
	file, err := os.CreateTemp("", "luftweht-probes-*")
	if err != nil {
		return "", err
	}
	_, err = file.WriteString(out.String())
	if err = errors.Join(err, file.Close()); err != nil {
		os.Remove(file.Name())
		return "", err
	}
	e.probes = file.Name()
	return e.probes, nil
}

func (e *Engine) removeProbeFile() {
	if e.probes != "" {
		os.Remove(e.probes)
		e.probes = ""
	}
}

// versionArgs returns the nmap arguments of one job. rate 0 means no ceiling.
func (e *Engine) versionArgs(j versionJob, probes string, rate int) []string {
	args := []string{"-Pn", "-n", "-v"}
	var spec []string
	if len(j.tcp) > 0 {
		args = append(args, "-sS")
		spec = append(spec, joinPorts(j.tcp))
	}
	if len(j.udp) > 0 {
		args = append(args, "-sU")
		spec = append(spec, joinPorts(j.udp))
	}
	if len(spec) == 2 {
		spec[0], spec[1] = "T:"+spec[0], "U:"+spec[1]
	}
	args = append(args, "-sV", "--script", versionScripts, "--script-timeout", scriptTimeout,
		"--versiondb", probes, "--reason", "-p", strings.Join(spec, ","), "--max-retries", "2", "-T3")
	// nmap's rate options do not reach scripts, so connections are limited too.
	parallel := versionParallelism
	if rate > 0 {
		args = append(args, "--max-rate", strconv.Itoa(rate))
		parallel = min(parallel, rate)
	}
	if j.careful {
		args = append(args, "--scan-delay", carefulDelay)
		parallel = 1
	}
	return append(args, "--max-parallelism", strconv.Itoa(parallel))
}

const versionStep, versionTitle, versionOrder = "versions", "Service versions and scripts", 8

// identify asks the open ports what they are: one round of processes side by
// side, or, with all, until none is left that this run has not tried. It must
// not be called while another nmap process runs.
func (e *Engine) identify(ctx context.Context, all bool) error {
	for {
		w, err := e.versionWork()
		if err != nil {
			return err
		}
		if len(w.jobs) == 0 {
			e.versionRow(w, "")
			return nil
		}
		probes, err := e.probeFile()
		if err != nil {
			return fmt.Errorf("probe file: %w", err)
		}
		if probes == "" {
			e.setStep(versionStep, versionTitle, versionOrder, "skipped", "nmap-service-probes not found",
				w.identified+w.waiting, w.identified, 0)
			return nil
		}
		jobs := w.jobs
		if !all && len(jobs) > e.cfg.Parallel {
			jobs = jobs[:e.cfg.Parallel]
		}
		e.versionRow(w, fmt.Sprintf("asking %s now", count(len(jobs), "group")))
		if err := e.runVersions(ctx, jobs, probes); err != nil {
			if ctx.Err() != nil {
				e.setStep(versionStep, versionTitle, versionOrder, "pending", "interrupted; run again to continue",
					w.identified+w.waiting, w.identified, 0)
			}
			return err
		}
		if !all {
			if w, err = e.versionWork(); err != nil {
				return err
			}
			e.versionRow(w, "")
			return nil
		}
	}
}

// versionRow writes where identification stands. now is what is running.
func (e *Engine) versionRow(w versionWork, now string) {
	var notes []string
	status := "done"
	switch {
	case now != "":
		status, notes = "running", []string{now}
	case e.versionFailed > 0:
		status = "failed"
		notes = []string{count(w.waiting, "open port") + " not identified: nmap failed; run again"}
	case w.waiting > 0:
		status = "pending"
		note := count(w.waiting, "open port") + " waiting"
		if w.untried == 0 {
			note = count(w.waiting, "open port") + " no longer answered as open; asked again next run"
		}
		notes = []string{note}
	}
	if w.ot > 0 {
		notes = append(notes, count(w.ot, "port")+" in OT ranges not asked")
	}
	if w.printer > 0 {
		notes = append(notes, count(w.printer, "raw printer port")+" (9100-9107) not asked")
	}
	if w.crowded > 0 {
		notes = append(notes, count(w.crowded, "port")+" of machines with implausibly many open ports not asked")
	}
	e.setStep(versionStep, versionTitle, versionOrder, status, strings.Join(notes, "; "),
		w.identified+w.waiting, w.identified, e.identifiedHosts)
}

// runVersions runs jobs, as many side by side as the ceiling and the setting
// allow.
func (e *Engine) runVersions(ctx context.Context, jobs []versionJob, probes string) error {
	side := max(1, min(e.cfg.Parallel, len(jobs), e.ceilingLeft()))
	rate := max(1, e.ceilingLeft()/side)
	slots := make(chan struct{}, side)
	var wg sync.WaitGroup
	defer wg.Wait()
	for _, j := range jobs {
		slots <- struct{}{}
		if err := e.wait(ctx); err != nil {
			return err
		}
		r := rate
		if j.attached {
			r = 0
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Until(e.nextARP)):
			}
			e.nextARP = time.Now().Add(e.sys.ARPEvery)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			e.runVersion(ctx, j, probes, r)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	return e.failed()
}

// runVersion runs one nmap process and records what the ports said. Only a port
// that answered as open in a finished run counts as identified.
func (e *Engine) runVersion(ctx context.Context, j versionJob, probes string, rate int) {
	res, err := e.sys.Runner.Run(ctx, nmapx.Job{Args: e.versionArgs(j, probes, rate), Targets: j.addrs}, nil)
	if err != nil && ctx.Err() == nil {
		e.logOnce("error", versionTitle+": "+err.Error())
	}
	asked := map[portID]bool{}
	for _, p := range j.ports() {
		asked[portID{p.Addr, p.Proto, p.Number}] = true
	}
	var open []core.Port
	for _, p := range res.Ports {
		if asked[portID{p.Addr, p.Proto, p.Number}] && p.State == core.StateOpen {
			open = append(open, p)
		}
	}
	e.order.Lock()
	defer e.order.Unlock()
	for _, x := range res.Evidence {
		e.signOfLife(x.Addr)
	}
	e.record(res.Evidence...)
	e.check(e.store.SavePorts(open...))
	// A run stopped or failed is done again.
	if ctx.Err() != nil {
		return
	}
	e.mu.Lock()
	for id := range asked {
		e.tried[id] = true
	}
	if err != nil {
		e.versionFailed++
	}
	e.mu.Unlock()
	if err != nil {
		return
	}
	e.check(e.store.SaveVersions(open...))
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range open {
		e.identifiedSet[p.Addr] = true
	}
	e.identifiedHosts = len(e.identifiedSet)
}
