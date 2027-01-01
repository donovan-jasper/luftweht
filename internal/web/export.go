package web

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/donovan-jasper/luftweht/internal/core"
)

// exportName is the engagement an export belongs to. It answers the request
// itself when it returns false.
func (s *server) exportName(w http.ResponseWriter) (string, bool) {
	if s.opts.Engagement != "" {
		return s.opts.Engagement, true
	}
	sum, err := s.store.Summary()
	if err != nil {
		broken(w, err)
		return "", false
	}
	return sum.Engagement, true
}

// exportSet returns the hosts to export. With filter parameters that is what
// they match; without any it is every address known, including likely false and
// out of scope ones, each marked as such.
func (s *server) exportSet(w http.ResponseWriter, r *http.Request, u user, kind string) ([]core.Host, bool) {
	q := r.URL.Query()
	f, err := hostFilter(q)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	hosts, err := s.collect(f, f == (core.HostFilter{}) && !q.Has("outofscope"))
	if err != nil {
		broken(w, err)
		return nil, false
	}
	// No record, no export.
	action := "export " + kind
	if r.URL.RawQuery != "" {
		action += " " + r.URL.RawQuery
	}
	if err := s.store.Audit(u.Name, action); err != nil {
		broken(w, err)
		return nil, false
	}
	return hosts, true
}

// collect returns the matches of f in address order, or with all every address
// known.
func (s *server) collect(f core.HostFilter, all bool) ([]core.Host, error) {
	filters := []core.HostFilter{f}
	if all {
		filters = []core.HostFilter{
			{}, {Label: core.LabelLikelyFalse},
			{OutOfScope: true}, {OutOfScope: true, Label: core.LabelLikelyFalse},
		}
	}
	var hosts []core.Host
	seen := map[netip.Addr]bool{}
	for _, f := range filters {
		part, err := s.allHosts(f)
		if err != nil {
			return nil, err
		}
		for _, h := range part {
			if !seen[h.Addr] {
				seen[h.Addr] = true
				hosts = append(hosts, h)
			}
		}
	}
	slices.SortFunc(hosts, func(a, b core.Host) int { return a.Addr.Compare(b.Addr) })
	return hosts, nil
}

// fileName is the engagement as part of the name of a downloaded file.
func fileName(engagement string) string {
	name := strings.Map(func(r rune) rune {
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.') {
			return r
		}
		return '-'
	}, engagement)
	if name == "" {
		name = "luftweht"
	}
	return name
}

func attachment(w http.ResponseWriter, engagement, contentType, extension string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+fileName(engagement)+"-hosts."+extension+`"`)
}

// csvCell makes a value inert in a spreadsheet: control characters become
// spaces, semicolons become commas, and anything that would start a formula gets
// a leading quote.
//
// A spreadsheet that splits on ";" honors only the first quoted field of a line
// and reads later quotes as text, so a ";" anywhere in a value starts a cell.
func csvCell(v string) string {
	v = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r):
			return ' '
		case r == ';':
			return ','
		}
		return r
	}, v)
	t := strings.TrimLeftFunc(v, unicode.IsSpace)
	for _, p := range []string{"=", "+", "-", "@", "\uff1d", "\uff0b", "\uff0d", "\uff20"} {
		if strings.HasPrefix(t, p) {
			return "'" + v
		}
	}
	return v
}

// openPorts reads the open ports of each host, with what they were found to be.
func (s *server) openPorts(hosts []core.Host) ([][]core.Port, error) {
	out := make([][]core.Port, len(hosts))
	for i, h := range hosts {
		if len(h.OpenPorts) == 0 {
			continue
		}
		d, err := s.store.HostDetail(h.Addr)
		if err != nil {
			return nil, err
		}
		out[i] = slices.DeleteFunc(slices.Clone(d.Ports), func(p core.Port) bool { return p.State != core.StateOpen })
	}
	return out, nil
}

// cut keeps a value within what a spreadsheet cell holds.
func cut(v string) string {
	const most = 30000
	if len(v) <= most {
		return v
	}
	return strings.ToValidUTF8(v[:most], "") + " [cut]"
}

// writeRow quotes every field.
func writeRow(w io.Writer, fields ...string) error {
	for i, f := range fields {
		fields[i] = `"` + strings.ReplaceAll(csvCell(f), `"`, `""`) + `"`
	}
	_, err := fmt.Fprint(w, strings.Join(fields, ","), "\r\n")
	return err
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (s *server) exportCSV(w http.ResponseWriter, r *http.Request, u user) {
	hosts, ok := s.exportSet(w, r, u, "csv")
	if !ok {
		return
	}
	engagement, ok := s.exportName(w)
	if !ok {
		return
	}
	open, err := s.openPorts(hosts)
	if err != nil {
		broken(w, err)
		return
	}
	attachment(w, engagement, "text/csv; charset=utf-8", "csv")
	writeCSV(w, hosts, open) // an error means the client went away
}

// writeCSV writes the hosts, each with its open ports.
func writeCSV(w io.Writer, hosts []core.Host, open [][]core.Port) error {
	err := writeRow(w, "address", "label", "names", "macs", "sources", "open_ports", "flags",
		"out_of_scope", "answered", "seen", "recorded", "first_seen", "last_seen", "provisional", "provisional_ports",
		"services", "scripts")
	for i, h := range hosts {
		if err != nil {
			return err
		}
		var services, said []string
		for _, p := range open[i] {
			name := strconv.Itoa(p.Number) + "/" + p.Proto
			if text := strings.Join(strings.Fields(p.Service+" "+p.Product+" "+p.Version), " "); text != "" {
				services = append(services, name+" "+text)
			}
			for _, x := range p.Scripts {
				said = append(said, name+" "+x.ID+": "+x.Output)
			}
		}
		err = writeRow(w, h.Addr.String(), string(h.Label),
			strings.Join(h.Names, " "), strings.Join(h.MACs, " "), strings.Join(h.Sources, " "),
			strings.Join(h.OpenPorts, " "), strings.Join(h.Flags, " "),
			strconv.FormatBool(h.OutOfScope), strconv.FormatBool(h.Answered),
			strconv.FormatBool(h.Seen), strconv.FormatBool(h.Recorded),
			stamp(h.FirstSeen), stamp(h.LastSeen),
			strconv.FormatBool(h.Provisional), strings.Join(h.ProvisionalPorts, " "),
			cut(strings.Join(services, " | ")), cut(strings.Join(said, " | ")))
	}
	return err
}

func (s *server) exportJSON(w http.ResponseWriter, r *http.Request, u user) {
	hosts, ok := s.exportSet(w, r, u, "json")
	if !ok {
		return
	}
	engagement, ok := s.exportName(w)
	if !ok {
		return
	}
	open, err := s.openPorts(hosts)
	if err != nil {
		broken(w, err)
		return
	}
	attachment(w, engagement, "application/json; charset=utf-8", "json")
	writeJSON(w, http.StatusOK, s.jsonDocument(engagement, hosts, open))
}

// jsonDocument is the JSON export: the hosts, each with its open ports.
func (s *server) jsonDocument(engagement string, hosts []core.Host, open [][]core.Port) map[string]any {
	type exported struct {
		core.Host
		Ports []core.Port `json:"ports,omitempty"` // the open ones
	}
	out := make([]exported, len(hosts))
	for i, h := range hosts {
		out[i] = exported{h, open[i]}
	}
	return map[string]any{
		"engagement":  engagement,
		"exported_at": s.now().UTC(),
		"hosts":       out,
	}
}
