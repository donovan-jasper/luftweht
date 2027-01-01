package web

import (
	"cmp"
	"database/sql"
	"errors"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/donovan-jasper/luftweht/internal/core"
)

const (
	defaultLimit = 200
	maxLimit     = 1000
	maxQuery     = 200
	maxNote      = 4000 // characters
	maxPauseNote = 200  // characters
)

// list keeps an empty result a JSON array rather than null.
func list[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (s *server) engagement(stored string) string {
	return cmp.Or(s.opts.Engagement, stored)
}

func (s *server) summary(w http.ResponseWriter, _ *http.Request, _ user) {
	sum, err := s.store.Summary()
	if err != nil {
		broken(w, err)
		return
	}
	sum.Engagement = s.engagement(sum.Engagement)
	writeJSON(w, http.StatusOK, sum)
}

func (s *server) subnets(w http.ResponseWriter, _ *http.Request, _ user) {
	nets, err := s.store.Subnets()
	if err != nil {
		broken(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list(nets))
}

func (s *server) services(w http.ResponseWriter, _ *http.Request, _ user) {
	svc, err := s.store.Services()
	if err != nil {
		broken(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list(svc))
}

// number reads a non-negative integer parameter.
func number(q url.Values, name string, otherwise int64) (int64, error) {
	v := q.Get(name)
	if v == "" {
		return otherwise, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, errors.New(name + " must be a number, 0 or more")
	}
	return n, nil
}

func (s *server) events(w http.ResponseWriter, r *http.Request, _ user) {
	q := r.URL.Query()
	after, err := number(q, "after", 0)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	limit, err := number(q, "limit", defaultLimit)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if limit == 0 {
		limit = defaultLimit
	}
	ev, err := s.store.Events(after, int(min(limit, maxLimit)))
	if err != nil {
		broken(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list(ev))
}

// portKey accepts "445", "445/tcp" or "53/udp".
func portKey(v string) (string, error) {
	num, proto, ok := strings.Cut(strings.ToLower(strings.TrimSpace(v)), "/")
	if !ok {
		proto = "tcp"
	}
	n, err := strconv.Atoi(num)
	if err != nil || n < 1 || n > 65535 || (proto != "tcp" && proto != "udp" && proto != "sctp") {
		return "", errors.New("port must look like 445, 445/tcp or 53/udp")
	}
	return strconv.Itoa(n) + "/" + proto, nil
}

// hostFilter reads the filter parameters, without paging.
func hostFilter(q url.Values) (f core.HostFilter, err error) {
	f.Query = strings.TrimSpace(q.Get("q"))
	if len(f.Query) > maxQuery {
		return f, errors.New("search text is too long")
	}
	f.Label = core.Label(q.Get("label"))
	switch f.Label {
	case "", core.LabelConfirmed, core.LabelUnconfirmed, core.LabelLikelyFalse, core.LabelRecordedSilent:
	default:
		return f, errors.New("unknown label")
	}
	if v := strings.TrimSpace(q.Get("subnet")); v != "" {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return f, errors.New("subnet must look like 10.0.0.0/24")
		}
		f.Subnet = p.Masked()
	}
	if v := q.Get("port"); v != "" {
		if f.OpenPort, err = portKey(v); err != nil {
			return f, err
		}
	}
	f.Mismatch = q.Get("mismatch")
	switch f.Mismatch {
	case "", "recorded_silent", "seen_unrecorded":
	default:
		return f, errors.New("unknown mismatch filter")
	}
	if v := q.Get("outofscope"); v != "" {
		if f.OutOfScope, err = strconv.ParseBool(v); err != nil {
			return f, errors.New("outofscope must be true or false")
		}
	}
	return f, nil
}

// allHosts returns every match of f, however the store pages its answers.
func (s *server) allHosts(f core.HostFilter) ([]core.Host, error) {
	f.Limit, f.Offset = 100_000, 0
	var all []core.Host
	seen := map[netip.Addr]bool{}
	for {
		page, total, err := s.store.Hosts(f)
		if err != nil {
			return nil, err
		}
		for _, h := range page {
			// A scan writing between pages can shift a row into the next one.
			if !seen[h.Addr] {
				seen[h.Addr] = true
				all = append(all, h)
			}
		}
		f.Offset += len(page)
		if len(page) == 0 || f.Offset >= total {
			return all, nil
		}
	}
}

// hostOrders are the sort keys of /api/hosts. core.HostFilter has no ordering,
// so a sorted page is cut here from the full set of matches.
var hostOrders = map[string]func(a, b core.Host) int{
	"addr": func(a, b core.Host) int { return a.Addr.Compare(b.Addr) },
	"name": func(a, b core.Host) int {
		return strings.Compare(firstName(a), firstName(b))
	},
	"label":     func(a, b core.Host) int { return strings.Compare(string(a.Label), string(b.Label)) },
	"ports":     func(a, b core.Host) int { return cmp.Compare(len(a.OpenPorts), len(b.OpenPorts)) },
	"last_seen": func(a, b core.Host) int { return a.LastSeen.Compare(b.LastSeen) },
}

func firstName(h core.Host) string {
	if len(h.Names) == 0 {
		return ""
	}
	return strings.ToLower(h.Names[0])
}

func sortHosts(hosts []core.Host, key string, descending bool) {
	by := hostOrders[key]
	slices.SortFunc(hosts, func(a, b core.Host) int {
		// Hosts without a name go last in both directions.
		if key == "name" && (len(a.Names) == 0) != (len(b.Names) == 0) {
			if len(a.Names) == 0 {
				return 1
			}
			return -1
		}
		c := by(a, b)
		if descending {
			c = -c
		}
		return cmp.Or(c, a.Addr.Compare(b.Addr))
	})
}

func (s *server) hosts(w http.ResponseWriter, r *http.Request, _ user) {
	q := r.URL.Query()
	f, err := hostFilter(q)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	limit, err := number(q, "limit", defaultLimit)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	offset, err := number(q, "offset", 0)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if limit == 0 {
		limit = defaultLimit
	}
	f.Limit, f.Offset = int(min(limit, maxLimit)), int(min(offset, 1<<30))

	order, direction := q.Get("sort"), q.Get("order")
	if order != "" && hostOrders[order] == nil {
		fail(w, http.StatusBadRequest, "unknown sort key")
		return
	}
	if direction != "" && direction != "asc" && direction != "desc" {
		fail(w, http.StatusBadRequest, "order must be asc or desc")
		return
	}

	var hosts []core.Host
	var total int
	if order == "" {
		f.SilentLast = true
		hosts, total, err = s.store.Hosts(f)
	} else {
		if hosts, err = s.allHosts(f); err == nil {
			sortHosts(hosts, order, direction == "desc")
			total = len(hosts)
			start := min(f.Offset, total)
			hosts = hosts[start:min(start+f.Limit, total)]
		}
	}
	if err != nil {
		broken(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hosts": list(hosts), "total": total, "limit": f.Limit, "offset": f.Offset,
	})
}

// detail loads the host named in the path. It answers the request itself when
// it returns false.
func (s *server) detail(w http.ResponseWriter, r *http.Request) (netip.Addr, core.HostDetail, bool) {
	addr, err := netip.ParseAddr(r.PathValue("addr"))
	if err != nil {
		fail(w, http.StatusBadRequest, "not an IP address")
		return addr, core.HostDetail{}, false
	}
	d, err := s.store.HostDetail(addr)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, sql.ErrNoRows):
	case err != nil:
		broken(w, err)
		return addr, d, false
	case d.Host.Addr.IsValid() && (d.Host.Label != "" || len(d.Evidence) > 0 || len(d.Ports) > 0):
		return addr, d, true
	}
	fail(w, http.StatusNotFound, "nothing is known about this address")
	return addr, d, false
}

func (s *server) host(w http.ResponseWriter, r *http.Request, _ user) {
	addr, d, ok := s.detail(w, r)
	if !ok {
		return
	}
	notes, err := s.store.Notes(addr)
	if err != nil {
		broken(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host": d.Host, "evidence": list(d.Evidence), "ports": list(d.Ports), "notes": list(notes),
	})
}

func (s *server) addNote(w http.ResponseWriter, r *http.Request, u user) {
	var in struct{ Text string }
	if !readJSON(w, r, maxBody, &in) {
		return
	}
	text := strings.TrimSpace(in.Text)
	if text == "" || utf8.RuneCountInString(text) > maxNote {
		fail(w, http.StatusBadRequest, "a note needs 1 to "+strconv.Itoa(maxNote)+" characters")
		return
	}
	addr, _, ok := s.detail(w, r)
	if !ok {
		return
	}
	if err := s.store.AddNote(addr, u.Name, text); err != nil {
		broken(w, err)
		return
	}
	s.audit(u.Name, "note "+addr.String())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) pause(w http.ResponseWriter, r *http.Request, u user) {
	if u.Role != "admin" {
		fail(w, http.StatusForbidden, "only an admin can pause or resume")
		return
	}
	var in struct {
		Paused *bool
		Note   string
	}
	if !readJSON(w, r, maxBody, &in) {
		return
	}
	note := strings.TrimSpace(in.Note)
	if in.Paused == nil || utf8.RuneCountInString(note) > maxPauseNote {
		fail(w, http.StatusBadRequest, "send paused (true or false) and a note of at most "+strconv.Itoa(maxPauseNote)+" characters")
		return
	}
	// Stopping must work even if the audit log cannot be written; starting
	// probes again must not go unrecorded.
	if !*in.Paused {
		if err := s.store.Audit(u.Name, "resume"); err != nil {
			broken(w, err)
			return
		}
		if err := s.store.SetPaused(false, ""); err != nil {
			broken(w, err)
			return
		}
	} else {
		full := "paused by " + u.Name
		if note != "" {
			full += ": " + note
		}
		if err := s.store.SetPaused(true, full); err != nil {
			broken(w, err)
			return
		}
		s.audit(u.Name, "pause: "+note)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"paused": *in.Paused})
}
