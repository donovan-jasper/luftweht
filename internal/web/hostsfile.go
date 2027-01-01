package web

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/donovan-jasper/luftweht/internal/core"
)

// Names come from DNS and other sources that whoever is on the network controls,
// and they end up in a file that root writes and every program on the machine
// believes. Only what passes hostName is ever written.

// namesPerHost bounds the lines one address may add.
const namesPerHost = 8

const namesWarning = "# Names below were learned from the network. Look them over first:\n" +
	"# a name listed here redirects that domain on this machine.\n"

// localNames are names that a hosts file gives a meaning of their own.
var localNames = []string{"localhost", "localhost4", "localhost6", "local", "localdomain",
	"ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
	"ip6-allhosts", "broadcasthost"}

// hostName returns name in lower case without its final dot, if it is a strict
// host name that may go into a hosts file.
func hostName(name string) (string, bool) {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return "", false
	}
	// Bytes, not runes: lower-casing must not turn another letter into ASCII.
	for _, b := range []byte(name) {
		if !('a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9' || b == '-' || b == '.') {
			return "", false
		}
	}
	name = strings.ToLower(name)
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", false
		}
	}
	first, last := labels[0], labels[len(labels)-1]
	if slices.Contains(localNames, name) || slices.Contains(localNames, first) || last == "localhost" {
		return "", false
	}
	// Resolvers read numbers, decimal or hex, as addresses.
	if _, err := netip.ParseAddr(name); err == nil {
		return "", false
	}
	if _, err := strconv.ParseUint(last, 0, 64); err == nil || strings.Trim(last, "0123456789") == "" ||
		strings.HasPrefix(last, "0x") {
		return "", false
	}
	return name, true
}

type hostsEntries struct {
	lines   []string // "IP fqdn [shortname]"
	omitted int      // names beyond namesPerHost
}

// hostsLines makes a line for each usable name of every in-scope host that
// answered. A host known only from records, or whose answers look
// manufactured, is left out.
func hostsLines(hosts []core.Host) hostsEntries {
	var out hostsEntries
	for _, h := range hosts {
		a := h.Addr
		// A zone is free text, and a link-local address is no use without one.
		if !h.Answered || h.OutOfScope || h.Label == core.LabelLikelyFalse || !a.IsValid() || a.Zone() != "" ||
			a.IsUnspecified() || a.IsMulticast() || a.Is6() && a.IsLinkLocalUnicast() {
			continue
		}
		var full, bare []string
		covered := map[string]bool{}
		for _, n := range h.Names {
			name, ok := hostName(n)
			switch {
			case !ok:
			case strings.Contains(name, "."):
				full = append(full, name)
			default:
				bare = append(bare, name)
			}
		}
		slices.Sort(full)
		slices.Sort(bare)
		var entries []string
		for _, name := range slices.Compact(full) {
			entry := a.String() + " " + name
			label, _, _ := strings.Cut(name, ".")
			if short, ok := hostName(label); ok {
				entry += " " + short
				covered[short] = true
			}
			entries = append(entries, entry)
		}
		for _, name := range slices.Compact(bare) {
			if !covered[name] {
				entries = append(entries, a.String()+" "+name)
			}
		}
		if len(entries) > namesPerHost {
			out.omitted += len(entries) - namesPerHost
			entries = entries[:namesPerHost]
		}
		out.lines = append(out.lines, entries...)
	}
	return out
}

// body is the lines, each ended, and a note of what was left out.
func (e hostsEntries) body() string {
	var b strings.Builder
	if e.omitted > 0 {
		b.WriteString("# " + strconv.Itoa(e.omitted) + " more names of hosts with very many are left out.\n")
	}
	for _, l := range e.lines {
		b.WriteString(l + "\n")
	}
	return b.String()
}

// hostsText is the plain lines to add to a hosts file.
func hostsText(hosts []core.Host) string {
	e := hostsLines(hosts)
	if len(e.lines) == 0 {
		return "# luftweht: no host that answered has a usable name yet.\n"
	}
	return namesWarning + e.body()
}

// markerName makes an engagement name inert in a shell script, a comment and a
// sed expression (where only "." still needs escaping).
func markerName(engagement string) string {
	name := strings.Map(func(r rune) rune {
		if 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, engagement)
	if len(name) > 64 {
		name = name[:64]
	}
	if name == "" {
		name = "engagement"
	}
	return name
}

// hostsCommand is a command to paste into a shell on macOS or Linux. It puts the
// lines into /etc/hosts between markers, in place of those of an earlier run.
//
// Everything is inside a quoted here-document: nothing in it is expanded, and an
// interactive zsh, which does not know "#" comments, never reads them.
func hostsCommand(engagement string, hosts []core.Host) string {
	e := hostsLines(hosts)
	if len(e.lines) == 0 {
		return "echo 'luftweht: no host that answered has a usable name yet; /etc/hosts is left alone'\n"
	}
	name := markerName(engagement)
	begin := "# BEGIN luftweht " + name
	const end = "# END luftweht"
	span := "/^" + strings.ReplaceAll(begin, ".", `\.`) + "$/,/^" + end + "$/"
	return "sudo sh <<'LUFTWEHT_HOSTS'\n" +
		namesWarning +
		"set -eu\n" +
		"f=/etc/hosts\n" +
		"# A block with no end line would take the rest of the file with it.\n" +
		"last=$(sed -n '" + span + "p' \"$f\" | tail -n 1)\n" +
		"case $last in\n" +
		"''|'" + end + "') ;;\n" +
		"*) echo \"luftweht: $f has a block without its '" + end + "' line; mend it by hand\" >&2; exit 1 ;;\n" +
		"esac\n" +
		"# The file as it was is kept in $f.luftweht-bak.\n" +
		"sed -i.luftweht-bak '" + span + "d' \"$f\"\n" +
		"if [ -n \"$(tail -c 1 \"$f\")\" ]; then echo >> \"$f\"; fi\n" +
		"cat >> \"$f\" <<'BLOCK'\n" +
		begin + "\n" +
		e.body() +
		end + "\n" +
		"BLOCK\n" +
		"echo \"luftweht: wrote " + strconv.Itoa(len(e.lines)) + " lines to $f\"\n" +
		"LUFTWEHT_HOSTS\n"
}
