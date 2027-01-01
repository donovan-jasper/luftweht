package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/donovan-jasper/luftweht/internal/core"
)

// formats are what Export writes. Each takes the hosts the caller selected.
var formats = map[string]func(s *server, w io.Writer, engagement, filter string, hosts []core.Host) error{
	"hosts": func(_ *server, w io.Writer, _, _ string, hosts []core.Host) error {
		_, err := io.WriteString(w, hostsText(hosts))
		return err
	},
	"hosts-command": func(_ *server, w io.Writer, engagement, _ string, hosts []core.Host) error {
		_, err := io.WriteString(w, hostsCommand(engagement, hosts))
		return err
	},
	"report": (*server).writeReport,
	"csv": func(s *server, w io.Writer, _, _ string, hosts []core.Host) error {
		open, err := s.openPorts(hosts)
		if err != nil {
			return err
		}
		return writeCSV(w, hosts, open)
	},
	"json": func(s *server, w io.Writer, engagement, _ string, hosts []core.Host) error {
		open, err := s.openPorts(hosts)
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(s.jsonDocument(engagement, hosts, open))
	},
}

// Export writes everything the store knows in one format: "hosts",
// "hosts-command", "report", "csv" or "json". It is for the command line, whose
// user reads the database file anyway, so nothing is audited.
func Export(store core.Reader, format string, w io.Writer) error {
	write, ok := formats[format]
	if !ok {
		return errors.New("the format is hosts, hosts-command, report, csv or json")
	}
	s := New(store, Options{}).(*server)
	sum, err := store.Summary()
	if err != nil {
		return err
	}
	hosts, err := s.collect(core.HostFilter{}, true)
	if err != nil {
		return err
	}
	return write(s, w, sum.Engagement, "", hosts)
}

// exportFile answers an export of one of the formats that only this file serves
// over HTTP. suffix, if any, makes it a download. Nothing is sent until all of it
// is made, so that a failure is never a file cut short.
func (s *server) exportFile(format, contentType, suffix string) func(http.ResponseWriter, *http.Request, user) {
	return func(w http.ResponseWriter, r *http.Request, u user) {
		hosts, ok := s.exportSet(w, r, u, format)
		if !ok {
			return
		}
		engagement, ok := s.exportName(w)
		if !ok {
			return
		}
		var out bytes.Buffer
		if err := formats[format](s, &out, engagement, r.URL.RawQuery, hosts); err != nil {
			broken(w, err)
			return
		}
		w.Header().Set("Content-Type", contentType)
		if suffix != "" {
			w.Header().Set("Content-Disposition", `attachment; filename="`+fileName(engagement)+suffix+`"`)
		}
		w.Write(out.Bytes())
	}
}
