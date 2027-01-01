package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/donovan-jasper/luftweht/internal/core"
)

const (
	defaultLimit = 200
	hostColumns  = `addr, label, flags, names, macs, sources, open_ports, out_of_scope,
		answered, seen, recorded, first_seen, last_seen, provisional, provisional_ports`
)

func scanHost(row interface{ Scan(...any) error }) (core.Host, error) {
	var h core.Host
	var addr, flags, names, macs, sources, open, provisional string
	var first, last int64
	err := row.Scan(&addr, &h.Label, &flags, &names, &macs, &sources, &open, &h.OutOfScope,
		&h.Answered, &h.Seen, &h.Recorded, &first, &last, &h.Provisional, &provisional)
	if err != nil {
		return h, err
	}
	if h.Addr, err = netip.ParseAddr(addr); err != nil {
		return h, err
	}
	for _, list := range []struct {
		text string
		into *[]string
	}{{flags, &h.Flags}, {names, &h.Names}, {macs, &h.MACs}, {sources, &h.Sources}, {open, &h.OpenPorts},
		{provisional, &h.ProvisionalPorts}} {
		if err := json.Unmarshal([]byte(list.text), list.into); err != nil {
			return h, err
		}
	}
	h.FirstSeen, h.LastSeen = fromNanos(first), fromNanos(last)
	return h, nil
}

func parsePort(s string) (number int, proto string, ok bool) {
	n, proto, ok := strings.Cut(s, "/")
	number, err := strconv.Atoi(n)
	return number, proto, ok && err == nil
}

// Hosts returns one page of matching hosts in address order, and the number of
// matches. With no Label, likely false hosts are left out.
func (s *Store) Hosts(f core.HostFilter) ([]core.Host, int, error) {
	where := []string{"listed", "out_of_scope = ?"}
	args := []any{f.OutOfScope}
	add := func(cond string, a ...any) {
		where = append(where, cond)
		args = append(args, a...)
	}
	if f.Label != "" {
		add("label = ?", f.Label)
	} else {
		add("label <> ?", core.LabelLikelyFalse)
	}
	if f.Query != "" {
		add("instr(search, ?) > 0", strings.ToLower(f.Query))
	}
	if f.Subnet.IsValid() {
		lo, hi := keyRange(f.Subnet)
		add("key BETWEEN ? AND ?", lo, hi)
	}
	if f.OpenPort != "" {
		number, proto, ok := parsePort(f.OpenPort)
		if !ok {
			return nil, 0, fmt.Errorf("port filter %q is not like 445/tcp", f.OpenPort)
		}
		add("addr IN (SELECT addr FROM ports WHERE state = 'open' AND proto = ? AND number = ?)", proto, number)
	}
	switch f.Mismatch {
	case "":
	case "recorded_silent":
		add("recorded AND NOT answered AND NOT seen")
	case "seen_unrecorded":
		add("(answered OR seen) AND NOT recorded")
	default:
		return nil, 0, fmt.Errorf("unknown mismatch filter %q", f.Mismatch)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = defaultLimit
	}

	by := "key"
	if f.SilentLast {
		by = "label = '" + string(core.LabelRecordedSilent) + "', key"
	}

	hosts, total := []core.Host{}, 0
	cond := " FROM hosts WHERE " + strings.Join(where, " AND ")
	err := s.read(func(tx *sql.Tx) error {
		if err := tx.QueryRow("SELECT COUNT(*)"+cond, args...).Scan(&total); err != nil {
			return err
		}
		if err := each(tx, func(rows *sql.Rows) error {
			h, err := scanHost(rows)
			hosts = append(hosts, h)
			return err
		}, "SELECT "+hostColumns+cond+" ORDER BY "+by+" LIMIT ? OFFSET ?",
			append(args, limit, max(f.Offset, 0))...); err != nil {
			return err
		}
		return addBanners(tx, hosts)
	})
	if err != nil {
		return nil, 0, err
	}
	return hosts, total, nil
}

// addBanners fills in what runs on the open ports of the hosts.
func addBanners(tx *sql.Tx, hosts []core.Host) error {
	at := make(map[string]int, len(hosts))
	addrs := make([]string, len(hosts))
	for i, h := range hosts {
		addrs[i] = h.Addr.String()
		at[addrs[i]] = i
	}
	list, err := json.Marshal(addrs)
	if err != nil {
		return err
	}
	return each(tx, func(rows *sql.Rows) error {
		var addr, proto, service, product, version string
		var number int
		if err := rows.Scan(&addr, &proto, &number, &service, &product, &version); err != nil {
			return err
		}
		text := strings.TrimSpace(product + " " + version)
		if product == "" {
			text = strings.TrimSpace(service + " " + version)
		}
		if i, ok := at[addr]; ok && text != "" {
			hosts[i].Banners = append(hosts[i].Banners, core.Banner{Port: fmt.Sprintf("%d/%s", number, proto), Text: text})
		}
		return nil
	}, `SELECT p.addr, p.proto, p.number, COALESCE(NULLIF(v.service, ''), p.service),
			COALESCE(v.product, ''), COALESCE(v.version, p.version)
		FROM ports p LEFT JOIN versions v USING (addr, proto, number)
		WHERE p.state = 'open' AND p.addr IN (SELECT value FROM json_each(?))
		ORDER BY p.number, p.proto`, string(list))
}

// HostDetail returns a host with its evidence, oldest first, and its ports.
func (s *Store) HostDetail(addr netip.Addr) (core.HostDetail, error) {
	d := core.HostDetail{Evidence: []core.Evidence{}, Ports: []core.Port{}}
	addr, err := normalize(addr)
	if err != nil {
		return d, err
	}
	a := addr.String()
	err = s.read(func(tx *sql.Tx) error {
		var err error
		d.Host, err = scanHost(tx.QueryRow("SELECT "+hostColumns+" FROM hosts WHERE addr = ?", a))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		err = each(tx, func(rows *sql.Rows) error {
			e := core.Evidence{Addr: addr}
			var at int64
			err := rows.Scan(&e.Source, &e.Kind, &e.Detail, &e.MAC, &e.Name, &e.TTL, &at)
			e.Time = fromNanos(at)
			d.Evidence = append(d.Evidence, e)
			return err
		}, "SELECT source, kind, detail, mac, name, ttl, time FROM evidence WHERE addr = ? ORDER BY time, rowid", a)
		if err != nil {
			return err
		}
		return each(tx, func(rows *sql.Rows) error {
			p := core.Port{Addr: addr}
			var at int64
			var scripts string
			err := rows.Scan(&p.Proto, &p.Number, &p.State, &p.Reason, &p.Service, &p.Version, &p.TTL, &at, &p.Provisional,
				&p.Product, &scripts)
			if err != nil {
				return err
			}
			p.Time = fromNanos(at)
			if err := json.Unmarshal([]byte(scripts), &p.Scripts); err != nil {
				return err
			}
			d.Ports = append(d.Ports, p)
			return nil
		}, `SELECT p.proto, p.number, p.state, p.reason, COALESCE(NULLIF(v.service, ''), p.service),
				COALESCE(v.version, p.version), p.ttl, p.time, p.provisional,
				COALESCE(v.product, ''), COALESCE(v.scripts, 'null')
			FROM ports p LEFT JOIN versions v USING (addr, proto, number)
			WHERE p.addr = ? ORDER BY p.proto, p.number`, a)
	})
	return d, err
}

// Addresses lists in-scope addresses that have any evidence, in address order.
func (s *Store) Addresses() ([]netip.Addr, error) {
	var addrs []netip.Addr
	err := s.read(func(tx *sql.Tx) error {
		return each(tx, addrRow(&addrs), `SELECT addr FROM hosts h WHERE out_of_scope = 0
			AND EXISTS (SELECT 1 FROM evidence e WHERE e.addr = h.addr) ORDER BY key`)
	})
	return addrs, err
}

// Alive lists in-scope addresses that answered or were seen, in address order.
func (s *Store) Alive() ([]netip.Addr, error) {
	var addrs []netip.Addr
	err := s.read(func(tx *sql.Tx) error {
		return each(tx, addrRow(&addrs),
			"SELECT addr FROM hosts WHERE out_of_scope = 0 AND (answered OR seen) ORDER BY key")
	})
	return addrs, err
}

func addrRow(into *[]netip.Addr) func(*sql.Rows) error {
	return func(rows *sql.Rows) error {
		var text string
		if err := rows.Scan(&text); err != nil {
			return err
		}
		a, err := netip.ParseAddr(text)
		*into = append(*into, a)
		return err
	}
}

// Unidentified lists the open ports that have not been identified, in address
// order, and counts those that have. A UDP port counts only once it is proven.
// Those of a machine with more than most open ports, or flagged as answering on
// every port, are counted as crowded and not listed.
func (s *Store) Unidentified(most int) (pending []core.Port, crowded, identified int, err error) {
	err = s.read(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT COUNT(*) FROM versions v JOIN hosts h ON h.addr = v.addr
			WHERE h.out_of_scope = 0`).Scan(&identified); err != nil {
			return err
		}
		return each(tx, func(rows *sql.Rows) error {
			var addr string
			p := core.Port{State: core.StateOpen}
			var full bool
			if err := rows.Scan(&addr, &p.Proto, &p.Number, &full); err != nil {
				return err
			}
			if full {
				crowded++
				return nil
			}
			a, err := netip.ParseAddr(addr)
			p.Addr = a
			pending = append(pending, p)
			return err
		}, `SELECT p.addr, p.proto, p.number, json_array_length(h.open_ports) > ? OR instr(h.flags, ?) > 0
			FROM ports p JOIN hosts h ON h.addr = p.addr
			WHERE p.state = 'open' AND h.out_of_scope = 0 AND (p.proto = 'tcp' OR p.proto = 'udp' AND p.provisional = 0)
				AND NOT EXISTS (SELECT 1 FROM versions v
					WHERE v.addr = p.addr AND v.proto = p.proto AND v.number = p.number)
			ORDER BY h.key, p.proto, p.number`, most, `"`+core.FlagAllPortsOpen+`"`)
	})
	return pending, crowded, identified, err
}

// Summary is the overview. Labels counts in-scope hosts.
func (s *Store) Summary() (core.Summary, error) {
	sum := core.Summary{Labels: map[core.Label]int{}, Steps: []core.StepProgress{}}
	err := s.read(func(tx *sql.Tx) error {
		var inScope string
		var updated int64
		err := tx.QueryRow("SELECT engagement, in_scope, paused, pause_note, revision, updated_at FROM meta").
			Scan(&sum.Engagement, &inScope, &sum.Paused, &sum.PauseNote, &sum.Revision, &updated)
		if err != nil {
			return err
		}
		sum.UpdatedAt = fromNanos(updated)
		if sum.InScope, err = strconv.ParseUint(inScope, 10, 64); err != nil {
			return err
		}
		err = each(tx, func(rows *sql.Rows) error {
			var out bool
			var label core.Label
			var n int
			if err := rows.Scan(&out, &label, &n); err != nil {
				return err
			}
			if out {
				sum.OutOfScope += n
			} else {
				sum.Labels[label] = n
			}
			return nil
		}, "SELECT out_of_scope, label, COUNT(*) FROM hosts WHERE listed GROUP BY out_of_scope, label")
		if err != nil {
			return err
		}
		return each(tx, func(rows *sql.Rows) error {
			var p core.StepProgress
			var at int64
			var activity sql.NullString
			err := rows.Scan(&p.ID, &p.Title, &p.Order, &p.Status, &p.Note, &p.Total, &p.Done, &p.Found, &at, &activity)
			if err != nil {
				return err
			}
			p.UpdatedAt = fromNanos(at)
			if activity.Valid && p.Status == "running" {
				if err := json.Unmarshal([]byte(activity.String), &p.Activity); err != nil {
					return err
				}
			}
			sum.Steps = append(sum.Steps, p)
			return nil
		}, `SELECT s.id, title, ord, status, note, total, done, found, updated_at, a.data
			FROM steps s LEFT JOIN activity a ON a.step = s.id ORDER BY ord, s.id`)
	})
	return sum, err
}

// Version reads the two change counters. Another process's writes show too.
func (s *Store) Version() (core.Version, error) {
	var v core.Version
	err := s.r.QueryRow("SELECT revision, pulse FROM meta").Scan(&v.Revision, &v.Pulse)
	return v, err
}

// Paused reports whether the run is paused.
func (s *Store) Paused() (bool, error) {
	var paused bool
	err := s.r.QueryRow("SELECT paused FROM meta").Scan(&paused)
	return paused, err
}

// everyAddress matches the steps that apply to all addresses. Listening, local
// segments and SMB apply only to some, so lacking them is not a gap.
const everyAddress = "(step = 'sweep' OR step GLOB 'sweep:*' OR step GLOB 'ports:*')"

// skippedUDP ends the id of a step that was run without UDP.
const skippedUDP = ":noudp"

// Subnets summarises each subnet given to SetMeta. An address is covered when
// it is done for every sweep or port step that is listed and not skipped, and no step of any
// kind is unproven for it.
func (s *Store) Subnets() ([]core.SubnetSummary, error) {
	type cell struct {
		core.SubnetSummary
		lo, hi []byte
	}
	var cells []cell
	// find returns the cell holding a sort key. Cells do not overlap.
	find := func(key []byte) *cell {
		i := sort.Search(len(cells), func(i int) bool { return string(cells[i].lo) > string(key) })
		if i == 0 || string(key) > string(cells[i-1].hi) {
			return nil
		}
		return &cells[i-1]
	}
	err := s.read(func(tx *sql.Tx) error {
		err := each(tx, func(rows *sql.Rows) error {
			var text string
			c := cell{SubnetSummary: core.SubnetSummary{Labels: map[core.Label]int{}}}
			if err := rows.Scan(&text, &c.Total); err != nil {
				return err
			}
			p, err := netip.ParsePrefix(text)
			c.Prefix = p
			c.lo, c.hi = keyRange(p)
			cells = append(cells, c)
			return err
		}, "SELECT prefix, total FROM subnets")
		if err != nil {
			return err
		}
		slices.SortFunc(cells, func(a, b cell) int { return strings.Compare(string(a.lo), string(b.lo)) })

		err = each(tx, func(rows *sql.Rows) error {
			var key []byte
			var label core.Label
			if err := rows.Scan(&key, &label); err != nil {
				return err
			}
			if c := find(key); c != nil {
				c.Labels[label]++
			}
			return nil
		}, "SELECT key, label FROM hosts WHERE listed AND out_of_scope = 0")
		if err != nil {
			return err
		}

		err = each(tx, func(rows *sql.Rows) error {
			var key []byte
			if err := rows.Scan(&key); err != nil {
				return err
			}
			if c := find(key); c != nil {
				c.Unverified++
			}
			return nil
		}, "SELECT key FROM coverage WHERE state = ? GROUP BY key", core.CoverageUnverified)
		if err != nil {
			return err
		}

		// The steps an address needs: every one listed and not skipped, except that a
		// step without UDP is not asked for once the step with UDP is listed.
		started := map[string]bool{}
		err = each(tx, func(rows *sql.Rows) error {
			var step string
			err := rows.Scan(&step)
			started[step] = true
			return err
		}, `SELECT step FROM coverage WHERE `+everyAddress+`
			UNION SELECT step FROM (SELECT id AS step FROM steps WHERE status <> 'skipped')
				WHERE `+everyAddress)
		if err != nil || len(started) == 0 {
			return err
		}
		var required []any
		for step := range started {
			if full, skipped := strings.CutSuffix(step, skippedUDP); !skipped || !started[full] {
				required = append(required, step)
			}
		}
		marks := strings.TrimSuffix(strings.Repeat("?,", len(required)), ",")
		return each(tx, func(rows *sql.Rows) error {
			var key []byte
			if err := rows.Scan(&key); err != nil {
				return err
			}
			if c := find(key); c != nil {
				c.Covered++
			}
			return nil
		}, `SELECT key FROM coverage GROUP BY key
			HAVING SUM(state = 'done' AND step IN (`+marks+`)) = ? AND SUM(state <> 'done') = 0`,
			append(required, len(required))...)
	})
	if err != nil {
		return nil, err
	}
	out := make([]core.SubnetSummary, len(cells))
	for i, c := range cells {
		out[i] = c.SubnetSummary
	}
	return out, nil
}

// Events returns log lines after afterID, oldest first. limit 0 means 200.
func (s *Store) Events(afterID int64, limit int) ([]core.Event, error) {
	if limit <= 0 {
		limit = defaultLimit
	}
	events := []core.Event{}
	err := s.read(func(tx *sql.Tx) error {
		return each(tx, func(rows *sql.Rows) error {
			var e core.Event
			var at int64
			err := rows.Scan(&e.ID, &at, &e.Level, &e.Message)
			e.Time = fromNanos(at)
			events = append(events, e)
			return err
		}, "SELECT id, time, level, message FROM events WHERE id > ? ORDER BY id LIMIT ?", afterID, limit)
	})
	return events, err
}

// Services counts the in-scope hosts offering each open port, most common
// first. Likely false hosts are left out, as in Hosts.
func (s *Store) Services() ([]core.Service, error) {
	services := []core.Service{}
	err := s.read(func(tx *sql.Tx) error {
		// Rows arrive with the most common service name of each port first.
		last := ""
		err := each(tx, func(rows *sql.Rows) error {
			var proto, name string
			var number, n int
			if err := rows.Scan(&proto, &number, &name, &n); err != nil {
				return err
			}
			port := strconv.Itoa(number) + "/" + proto
			if port != last {
				services = append(services, core.Service{Port: port})
				last = port
			}
			sv := &services[len(services)-1]
			sv.Hosts += n
			if sv.Service == "" {
				sv.Service = name
			}
			return nil
		}, `SELECT p.proto, p.number, COALESCE(NULLIF(v.service, ''), p.service) AS name, COUNT(*) AS n
			FROM ports p JOIN hosts h ON h.addr = p.addr LEFT JOIN versions v
				ON v.addr = p.addr AND v.proto = p.proto AND v.number = p.number
			WHERE p.state = 'open' AND h.out_of_scope = 0 AND h.label <> ?
			GROUP BY p.proto, p.number, name
			ORDER BY p.number, p.proto, n DESC, name`, core.LabelLikelyFalse)
		// Stable, so ties stay in port order.
		slices.SortStableFunc(services, func(a, b core.Service) int { return b.Hosts - a.Hosts })
		return err
	})
	return services, err
}

// Notes returns the comments on a host, oldest first.
func (s *Store) Notes(addr netip.Addr) ([]core.Note, error) {
	addr, err := normalize(addr)
	if err != nil {
		return nil, err
	}
	notes := []core.Note{}
	err = s.read(func(tx *sql.Tx) error {
		return each(tx, func(rows *sql.Rows) error {
			var n core.Note
			var at int64
			err := rows.Scan(&n.User, &n.Text, &at)
			n.Time = fromNanos(at)
			notes = append(notes, n)
			return err
		}, "SELECT user, text, time FROM notes WHERE addr = ? ORDER BY id", addr.String())
	})
	return notes, err
}

// User looks up an account.
func (s *Store) User(name string) (passwordHash, role string, ok bool, err error) {
	err = s.r.QueryRow("SELECT password_hash, role FROM users WHERE name = ?", name).Scan(&passwordHash, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	return passwordHash, role, err == nil, err
}

// UserCount is the number of accounts.
func (s *Store) UserCount() (int, error) {
	var n int
	err := s.r.QueryRow("SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}
