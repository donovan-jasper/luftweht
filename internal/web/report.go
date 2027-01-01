package web

import (
	"html/template"
	"io"
	"strconv"
	"strings"
	"unicode"

	"github.com/donovan-jasper/luftweht/internal/core"
)

type reportPort struct {
	Port, Service, Version string
	Provisional            bool
}

type reportHost struct {
	Address string
	Names   []string
	Label   string
	Ports   []reportPort
}

type reportSubnet struct {
	Prefix string
	Hosts  []reportHost
}

type reportCoverage struct {
	Prefix                              string
	Total, Covered, Unverified, Pending int
}

type report struct {
	Engagement, Generated, Updated, Filter string
	InScope                                uint64

	Listed, Answered, Confirmed, Unconfirmed, Silent int
	OpenPorts, LikelyFalse, OutOfScope               int

	Subnets []reportSubnet
	Gaps    []reportCoverage // subnets not wholly covered
	Sum     reportCoverage
	Whole   int // subnets wholly covered
	Steps   []core.StepProgress
	Paused  bool
}

var labelNames = map[core.Label]string{
	core.LabelConfirmed:      "Confirmed",
	core.LabelUnconfirmed:    "Unconfirmed",
	core.LabelRecordedSilent: "Recorded but silent",
	core.LabelLikelyFalse:    "Likely false",
}

// shown removes characters that are invisible or reorder the text around them.
func shown(v string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, v)
}

// buildReport reads what a report of hosts needs. filter is the query that
// selected them, if any.
func (s *server) buildReport(engagement, filter string, hosts []core.Host) (report, error) {
	r := report{Engagement: shown(engagement), Filter: shown(filter), Generated: stamp(s.now())}
	sum, err := s.store.Summary()
	if err != nil {
		return r, err
	}
	r.InScope, r.Updated, r.Paused = sum.InScope, stamp(sum.UpdatedAt), sum.Paused
	for _, p := range sum.Steps {
		if p.Status != "done" {
			p.Title, p.Note, p.Status = shown(p.Title), shown(p.Note), shown(p.Status)
			if p.Title == "" {
				p.Title = shown(p.ID)
			}
			r.Steps = append(r.Steps, p)
		}
	}

	subnets, err := s.store.Subnets()
	if err != nil {
		return r, err
	}
	r.Sum.Prefix = "All"
	for _, n := range subnets {
		c := reportCoverage{Prefix: n.Prefix.String(), Total: n.Total, Covered: n.Covered, Unverified: n.Unverified,
			Pending: max(n.Total-n.Covered-n.Unverified, 0)}
		r.Sum.Total += c.Total
		r.Sum.Covered += c.Covered
		r.Sum.Unverified += c.Unverified
		r.Sum.Pending += c.Pending
		if c.Pending > 0 || c.Unverified > 0 {
			r.Gaps = append(r.Gaps, c)
		} else {
			r.Whole++
		}
	}

	open, err := s.openPorts(hosts)
	if err != nil {
		return r, err
	}
	for i, h := range hosts {
		switch {
		case h.OutOfScope:
			r.OutOfScope++
			continue
		case h.Label == core.LabelLikelyFalse:
			r.LikelyFalse++
			continue
		case h.Label == core.LabelConfirmed:
			r.Confirmed++
		case h.Label == core.LabelUnconfirmed:
			r.Unconfirmed++
		case h.Label == core.LabelRecordedSilent:
			r.Silent++
		}
		r.Listed++
		if h.Answered {
			r.Answered++
		}
		row := reportHost{Address: shown(h.Addr.String()), Label: labelNames[h.Label]}
		for _, n := range h.Names {
			row.Names = append(row.Names, shown(n))
		}
		row.Ports = reportPorts(open[i])
		r.OpenPorts += len(row.Ports)
		bits := 24
		if h.Addr.Is6() {
			bits = 64
		}
		prefix, err := h.Addr.WithZone("").Prefix(bits)
		if err != nil {
			return r, err
		}
		if n := len(r.Subnets); n == 0 || r.Subnets[n-1].Prefix != prefix.String() {
			r.Subnets = append(r.Subnets, reportSubnet{Prefix: prefix.String()})
		}
		last := &r.Subnets[len(r.Subnets)-1]
		last.Hosts = append(last.Hosts, row)
	}
	return r, nil
}

// reportPorts describes open ports as the report shows them.
func reportPorts(open []core.Port) []reportPort {
	var ports []reportPort
	for _, p := range open {
		version := strings.TrimSpace(p.Product + " " + p.Version)
		ports = append(ports, reportPort{Port: strconv.Itoa(p.Number) + "/" + shown(p.Proto),
			Service: shown(p.Service), Version: shown(version), Provisional: p.Provisional})
	}
	return ports
}

func (s *server) writeReport(w io.Writer, engagement, filter string, hosts []core.Host) error {
	r, err := s.buildReport(engagement, filter, hosts)
	if err != nil {
		return err
	}
	return reportPage.Execute(w, r)
}

// reportPage is one file that needs nothing else: no scripts, nothing loaded.
var reportPage = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{{.Engagement}}: host discovery report</title>
<style>
body { font: 13px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #111827; background: #fff; max-width: 72rem; margin: 0 auto; padding: 32px 24px; }
h1 { font-size: 22px; margin: 0 0 4px; overflow-wrap: anywhere; }
h2 { font-size: 16px; margin: 28px 0 8px; border-bottom: 2px solid #111827; padding-bottom: 4px; }
h3 { font: 600 13px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; margin: 18px 0 6px; }
.muted { color: #6b7280; }
.totals { display: flex; flex-wrap: wrap; gap: 10px; padding: 0; list-style: none; }
.totals li { border: 1px solid #d1d5db; border-radius: 8px; padding: 8px 14px; color: #6b7280; }
.totals b { display: block; font-size: 22px; color: #111827; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: 5px 8px; border-bottom: 1px solid #e5e7eb; overflow-wrap: anywhere; }
th { font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: #6b7280; background: #f3f4f6; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: nowrap; }
.ports td { border: 0; padding: 0 10px 0 0; }
.ports { width: auto; }
@media print {
  body { max-width: none; padding: 0; font-size: 10px; }
  thead { display: table-header-group; }
  tr { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
  th { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
</style>
</head>
<body>
<h1>Host discovery report: {{.Engagement}}</h1>
<p class="muted">Made {{.Generated}}{{if .Updated}}; results last changed {{.Updated}}{{end}}.
Confidential: this lists what is on a client network.</p>
{{if .Filter}}<p><b>Only the hosts matching this filter are listed:</b> {{.Filter}}</p>{{end}}

<h2>Totals</h2>
<ul class="totals">
<li><b>{{.InScope}}</b>addresses in scope</li>
<li><b>{{.Listed}}</b>hosts listed</li>
<li><b>{{.Answered}}</b>answered</li>
<li><b>{{.Confirmed}}</b>confirmed</li>
<li><b>{{.Unconfirmed}}</b>unconfirmed</li>
<li><b>{{.Silent}}</b>recorded but silent</li>
<li><b>{{.OpenPorts}}</b>open ports</li>
</ul>
{{if or .LikelyFalse .OutOfScope}}<p class="muted">Not listed: {{.LikelyFalse}} addresses whose answers look manufactured (likely false),
and {{.OutOfScope}} outside the scope, which were never probed.</p>{{end}}

<h2>What is not covered</h2>
<p>A host missing from this report is only shown to be absent where an address is covered.
Unverified: probes were sent, nothing answered, and nothing could vouch for the silence.
Pending: not yet probed in full.</p>
{{if .Paused}}<p><b>The scan was paused when this was made.</b></p>{{end}}
{{if .Steps}}<table>
<thead><tr><th>Step not finished</th><th>Status</th><th class="num">Done</th><th class="num">Of</th></tr></thead>
<tbody>{{range .Steps}}<tr><td>{{.Title}}{{if .Note}}<div class="muted">{{.Note}}</div>{{end}}</td><td>{{.Status}}</td><td class="num">{{.Done}}</td><td class="num">{{.Total}}</td></tr>
{{end}}</tbody>
</table>{{end}}
{{if .Sum.Total}}<table>
<thead><tr><th>Subnet</th><th class="num">In scope</th><th class="num">Covered</th><th class="num">Unverified</th><th class="num">Pending</th></tr></thead>
<tbody>{{range .Gaps}}<tr><td class="mono">{{.Prefix}}</td><td class="num">{{.Total}}</td><td class="num">{{.Covered}}</td><td class="num">{{.Unverified}}</td><td class="num">{{.Pending}}</td></tr>
{{end}}{{with .Sum}}<tr><td><b>{{.Prefix}}</b></td><td class="num">{{.Total}}</td><td class="num">{{.Covered}}</td><td class="num">{{.Unverified}}</td><td class="num">{{.Pending}}</td></tr>{{end}}</tbody>
</table>
{{if .Whole}}<p class="muted">Subnets wholly covered, and not listed above: {{.Whole}}.</p>{{end}}
{{else}}<p><b>No coverage is recorded, so no address can be called empty.</b></p>{{end}}

<h2>Hosts</h2>
{{range .Subnets}}<h3>{{.Prefix}}</h3>
<table>
<thead><tr><th>Address</th><th>Names</th><th>Label</th><th>Open ports, service and version</th></tr></thead>
<tbody>{{range .Hosts}}<tr><td class="mono">{{.Address}}</td><td>{{range .Names}}<div>{{.}}</div>{{end}}</td><td>{{.Label}}</td><td>{{if .Ports}}<table class="ports"><tbody>{{range .Ports}}<tr><td class="mono">{{.Port}}</td><td>{{.Service}}</td><td>{{.Version}}{{if .Provisional}} <span class="muted">(provisional)</span>{{end}}</td></tr>{{end}}</tbody></table>{{else}}<span class="muted">none found</span>{{end}}</td></tr>
{{end}}</tbody>
</table>
{{else}}<p class="muted">No hosts to list.</p>
{{end}}
</body>
</html>
`))
