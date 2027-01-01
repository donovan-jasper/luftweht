// Package nxc runs NetExec to identify hosts over SMB. It signs in anonymously
// and is never given credentials.
package nxc

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/donovan-jasper/luftweht/internal/core"
)

const defaultThreads = 16

// Find returns the path of NetExec, if installed.
func Find() (string, bool) {
	for _, name := range []string{"nxc", "netexec"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, true
		}
	}
	return "", false
}

// SMB asks each target to describe itself, on at most maxThreads at once (16 if
// not positive). It does not filter targets: the caller passes only in-scope,
// not excluded addresses with SMB open. An error can come with partial results.
func SMB(ctx context.Context, bin string, targets []netip.Addr, maxThreads int) ([]core.Evidence, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	if maxThreads <= 0 {
		maxThreads = defaultThreads
	}
	f, err := os.CreateTemp("", "luftweht-nxc-*.txt")
	if err != nil {
		return nil, fmt.Errorf("nxc: %w", err)
	}
	defer os.Remove(f.Name())
	for _, t := range targets {
		fmt.Fprintln(f, t)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("nxc: %w", err)
	}

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "-t", strconv.Itoa(maxThreads), "smb", f.Name())
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// NetExec prints through rich, which would otherwise wrap at 80 columns.
	cmd.Env = append(os.Environ(), "COLUMNS=1000")
	// Do not wait on pipes held open by a child of a killed run.
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	ev := parse(stdout.String(), targets)
	switch {
	case ctx.Err() != nil:
		return ev, ctx.Err()
	case err != nil:
		tail := strings.TrimSpace(stderr.String())
		tail = tail[max(0, len(tail)-500):]
		return ev, fmt.Errorf("nxc: %w: %s", err, tail)
	}
	return ev, nil
}

var (
	ansi   = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	banner = regexp.MustCompile(`^SMB\s+(\S+)\s+\d+\s+.*?\[\*\]\s+(.*)$`)
	field  = regexp.MustCompile(`\((name|domain|signing|SMBv1):([^)]*)\)`)
)

// parse reads the host banner lines. Lines about addresses that were not asked
// for are ignored, as the text comes from the network.
func parse(out string, targets []netip.Addr) []core.Evidence {
	want := map[netip.Addr]netip.Addr{}
	for _, t := range targets {
		want[t.Unmap().WithZone("")] = t
	}
	var ev []core.Evidence
	for _, line := range strings.FieldsFunc(ansi.ReplaceAllString(out, ""), func(r rune) bool { return r == '\n' || r == '\r' }) {
		m := banner.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		a, err := netip.ParseAddr(m[1])
		if err != nil {
			continue
		}
		addr, ok := want[a.Unmap().WithZone("")]
		if !ok {
			continue
		}
		info := clean(m[2])
		values := map[string]string{}
		for _, v := range field.FindAllStringSubmatch(info, -1) {
			if _, seen := values[v[1]]; !seen {
				values[v[1]] = strings.TrimSpace(v[2])
			}
		}
		name, domain := values["name"], values["domain"]
		system, _, found := strings.Cut(info, "(name:")
		if !found {
			continue
		}
		var detail []string
		if system = strings.TrimSpace(system); system != "" {
			detail = append(detail, system)
		}
		for _, k := range []string{"domain", "signing", "SMBv1"} {
			if values[k] != "" {
				detail = append(detail, k+" "+values[k])
			}
		}
		// A machine outside a domain reports its own name as the domain.
		if name != "" && strings.Contains(domain, ".") && !strings.EqualFold(name, domain) {
			name += "." + domain
		}
		ev = append(ev, core.Evidence{Addr: addr, Source: "nxc:smb", Kind: core.KindAnswered,
			Detail: strings.Join(detail, "; "), Name: name, Time: time.Now()})
	}
	return ev
}

// clean drops control characters a host may have put in its names.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}
