package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
)

// ensureHost creates the row for addr if it is missing.
func ensureHost(tx *sql.Tx, addr netip.Addr) error {
	_, err := tx.Exec("INSERT OR IGNORE INTO hosts (addr, key) VALUES (?, ?)", addr.String(), sortKey(addr))
	return err
}

// refresh recomputes the label and the other derived columns of one host.
func refresh(tx *sql.Tx, addr string, revision int64) error {
	var flagsJSON string
	if err := tx.QueryRow("SELECT flags FROM hosts WHERE addr = ?", addr).Scan(&flagsJSON); err != nil {
		return err
	}
	var flags []string
	if err := json.Unmarshal([]byte(flagsJSON), &flags); err != nil {
		return err
	}

	var (
		ev                    []core.Evidence
		ports                 []core.Port
		names, macs, sources  []string
		open, provisional     []string
		live, certain         bool
		answered, seen, known bool
		first, last           int64
	)
	span := func(from, to int64) {
		if first == 0 || from < first {
			first = from
		}
		last = max(last, to)
	}
	err := each(tx, func(rows *sql.Rows) error {
		var kind core.Kind
		var source, mac, name string
		var from, to int64
		if err := rows.Scan(&kind, &source, &mac, &name, &from, &to); err != nil {
			return err
		}
		ev = append(ev, core.Evidence{Kind: kind})
		switch {
		case source == core.SourceLive:
			live = true
		case kind != core.KindRecorded:
			certain = true
		}
		switch kind {
		case core.KindAnswered:
			answered = true
		case core.KindSeen:
			seen = true
		case core.KindRecorded:
			known = true
		}
		sources = append(sources, source)
		if mac != "" {
			macs = append(macs, mac)
		}
		if name != "" {
			names = append(names, name)
		}
		span(from, to)
		return nil
	}, "SELECT kind, source, mac, name, first_time, time FROM evidence WHERE addr = ?", addr)
	if err != nil {
		return err
	}
	err = each(tx, func(rows *sql.Rows) error {
		var proto string
		var number int
		var at int64
		var unconfirmed bool
		if err := rows.Scan(&proto, &number, &at, &unconfirmed); err != nil {
			return err
		}
		ports = append(ports, core.Port{Proto: proto, Number: number, State: core.StateOpen})
		name := strconv.Itoa(number) + "/" + proto
		open = append(open, name)
		if unconfirmed {
			provisional = append(provisional, name)
			live = true
		} else {
			certain = true
		}
		answered = true
		span(at, at)
		return nil
	}, "SELECT proto, number, time, provisional FROM ports WHERE addr = ? AND state = 'open' ORDER BY number, proto", addr)
	if err != nil {
		return err
	}

	search := strings.ToLower(strings.Join(slices.Concat([]string{addr}, names, macs, open), "\n"))
	_, err = tx.Exec(`UPDATE hosts SET label = ?, revision = ?, listed = ?, names = ?, macs = ?, sources = ?,
		open_ports = ?, answered = ?, seen = ?, recorded = ?, first_seen = ?, last_seen = ?, search = ?,
		provisional = ?, provisional_ports = ? WHERE addr = ?`,
		core.Assess(ev, ports, assessed(flags)), revision,
		// A row with only closed or silent ports is not a host.
		len(ev) > 0 || len(ports) > 0,
		jsonList(distinct(names)), jsonList(distinct(macs)), jsonList(distinct(sources)), jsonList(open),
		answered, seen, known, first, last, search,
		live && !certain, jsonList(provisional), addr)
	return err
}

// assessed adds to flags what core.Assess needs to weigh the ones it does not
// know.
func assessed(flags []string) []string {
	if slices.Contains(flags, FlagBlanketReply) {
		return append(slices.Clone(flags), core.FlagSharedMAC)
	}
	return flags
}

func distinct(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}

func jsonList(s []string) string {
	if len(s) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(s) // a []string always marshals
	return string(b)
}

// AddEvidence stores observations. The latest call decides whether an address
// is out of scope.
//
// A MAC not yet known for an address voids all its coverage, and its first
// answered or seen observation voids its "ports:" coverage. Callers must
// therefore add a step's evidence before marking that step covered.
func (s *Store) AddEvidence(outOfScope bool, ev ...core.Evidence) error {
	if len(ev) == 0 {
		return nil
	}
	return s.write(func(tx *sql.Tx) error {
		revision, err := bump(tx)
		if err != nil {
			return err
		}
		touched := map[string]bool{}
		for _, e := range ev {
			addr, err := normalize(e.Addr)
			if err != nil {
				return err
			}
			switch e.Kind {
			case core.KindAnswered, core.KindSeen, core.KindRecorded:
			default:
				return fmt.Errorf("unknown evidence kind %q", e.Kind)
			}
			a := addr.String()
			if err := ensureHost(tx, addr); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE hosts SET out_of_scope = ? WHERE addr = ?", outOfScope, a); err != nil {
				return err
			}
			mac := strings.ToLower(e.MAC)
			if mac != "" {
				if _, err := tx.Exec(`DELETE FROM coverage WHERE addr = ?1
					AND NOT EXISTS (SELECT 1 FROM evidence WHERE addr = ?1 AND mac = ?2)`, a, mac); err != nil {
					return err
				}
			}
			if e.Kind != core.KindRecorded {
				if _, err := tx.Exec(`DELETE FROM coverage WHERE addr = ?1 AND step GLOB 'ports:*'
					AND NOT EXISTS (SELECT 1 FROM evidence WHERE addr = ?1 AND kind IN ('answered', 'seen'))`, a); err != nil {
					return err
				}
			}
			at := nanos(e.Time)
			if _, err := tx.Exec(`INSERT INTO evidence (addr, source, kind, detail, mac, name, ttl, first_time, time)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (addr, source, kind, detail, mac, name) DO UPDATE SET
					ttl = CASE WHEN excluded.time >= time THEN excluded.ttl ELSE ttl END,
					first_time = MIN(first_time, excluded.first_time),
					time = MAX(time, excluded.time)`,
				a, e.Source, e.Kind, e.Detail, mac, e.Name, e.TTL, at, at); err != nil {
				return err
			}
			touched[a] = true
		}
		for a := range touched {
			if err := refresh(tx, a, revision); err != nil {
				return err
			}
		}
		return nil
	})
}

// portRank orders states by how much they say: a real reply beats silence.
func portRank(state string) int {
	switch state {
	case core.StateOpen:
		return 3
	case core.StateClosed:
		return 2
	case core.StateFiltered:
		return 1
	}
	return 0
}

// SavePorts keeps the most informative state of each port, so an open port is
// never downgraded. An empty or guessed service does not replace a detected one.
func (s *Store) SavePorts(ports ...core.Port) error {
	if len(ports) == 0 {
		return nil
	}
	return s.write(func(tx *sql.Tx) error {
		revision, err := bump(tx)
		if err != nil {
			return err
		}
		touched := map[string]bool{}
		for _, p := range ports {
			addr, err := normalize(p.Addr)
			if err != nil {
				return err
			}
			if p.Proto == "" || p.State == "" || p.Number < 0 || p.Number > 65535 {
				return fmt.Errorf("invalid port %d/%q state %q", p.Number, p.Proto, p.State)
			}
			a := addr.String()
			if err := ensureHost(tx, addr); err != nil {
				return err
			}
			touched[a] = true

			var old core.Port
			var at int64
			err = tx.QueryRow(`SELECT state, reason, service, version, ttl, time, provisional FROM ports
				WHERE addr = ? AND proto = ? AND number = ?`, a, p.Proto, p.Number).
				Scan(&old.State, &old.Reason, &old.Service, &old.Version, &old.TTL, &at, &old.Provisional)
			found := err == nil
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			next, nextAt := p, nanos(p.Time)
			if found {
				if portRank(p.State) < portRank(old.State) {
					continue
				}
				nextAt = max(nextAt, at)
				if p.Version == "" && (old.Version != "" || p.Service == "") {
					next.Service, next.Version = old.Service, old.Version
				}
				if p.State == old.State {
					// A confirmed state stays confirmed.
					next.Provisional = p.Provisional && old.Provisional
					if p.Reason == "" {
						next.Reason = old.Reason
					}
					if p.TTL == 0 {
						next.TTL = old.TTL
					}
				}
			}
			if _, err := tx.Exec(`INSERT OR REPLACE INTO ports
				(addr, proto, number, state, reason, service, version, ttl, time, provisional)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				a, p.Proto, p.Number, next.State, next.Reason, next.Service, next.Version, next.TTL, nextAt, next.Provisional); err != nil {
				return err
			}
		}
		for a := range touched {
			if err := refresh(tx, a, revision); err != nil {
				return err
			}
		}
		return nil
	})
}

// SaveVersions stores what identifying open ports said. An empty service keeps
// the one the port scan guessed.
func (s *Store) SaveVersions(ports ...core.Port) error {
	if len(ports) == 0 {
		return nil
	}
	return s.write(func(tx *sql.Tx) error {
		for _, p := range ports {
			addr, err := normalize(p.Addr)
			if err != nil {
				return err
			}
			scripts, err := json.Marshal(p.Scripts)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT OR REPLACE INTO versions
				(addr, proto, number, service, product, version, scripts, time) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				addr.String(), p.Proto, p.Number, p.Service, p.Product, p.Version, string(scripts), nanos(p.Time)); err != nil {
				return err
			}
		}
		_, err := bump(tx)
		return err
	})
}

// SetFlags replaces the host's doubt flags.
func (s *Store) SetFlags(addr netip.Addr, flags []string) error {
	addr, err := normalize(addr)
	if err != nil {
		return err
	}
	a, list := addr.String(), jsonList(distinct(slices.Clone(flags)))
	return s.write(func(tx *sql.Tx) error {
		old := "[]"
		err := tx.QueryRow("SELECT flags FROM hosts WHERE addr = ?", a).Scan(&old)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if old == list {
			return nil
		}
		revision, err := bump(tx)
		if err != nil {
			return err
		}
		if err := ensureHost(tx, addr); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE hosts SET flags = ? WHERE addr = ?", list, a); err != nil {
			return err
		}
		return refresh(tx, a, revision)
	})
}

// Pending returns those of addrs, in order, that lack CoverageDone for step.
// If step ends in a proof, done coverage must also hold all of it.
func (s *Store) Pending(step string, addrs []netip.Addr) ([]netip.Addr, error) {
	return s.coverage(step, core.CoverageDone, false, addrs)
}

// Unverified returns those of addrs, in order, whose coverage for step is
// unverified. If step ends in a proof, that coverage must also hold all of it.
func (s *Store) Unverified(step string, addrs []netip.Addr) ([]netip.Addr, error) {
	return s.coverage(step, core.CoverageUnverified, true, addrs)
}

// coverage returns those of addrs that have, or lack, coverage of one state
// holding what step asks. Unverified coverage holds what was sent either way.
func (s *Store) coverage(step, state string, having bool, addrs []netip.Addr) ([]netip.Addr, error) {
	step, asked, _ := strings.Cut(step, proofMark)
	need, err := parseProof(asked)
	if err != nil {
		return nil, err
	}
	var matched []netip.Addr
	err = s.read(func(tx *sql.Tx) error {
		done, err := tx.Prepare("SELECT proof, silent FROM coverage WHERE step = ? AND addr = ? AND state = ?")
		if err != nil {
			return err
		}
		defer done.Close()
		holds := map[string]bool{} // most rows carry the same proof
		for _, given := range addrs {
			addr, err := normalize(given)
			if err != nil {
				return err
			}
			var have, silent string
			err = done.QueryRow(step, addr.String(), state).Scan(&have, &silent)
			if errors.Is(err, sql.ErrNoRows) {
				if !having {
					matched = append(matched, given)
				}
				continue
			} else if err != nil {
				return err
			}
			if state == core.CoverageUnverified {
				have += " " + silent
			}
			ok, known := holds[have]
			if !known {
				p, err := parseProof(have)
				if err != nil {
					return err
				}
				ok = p.holds(need)
				holds[have] = ok
			}
			if ok == having {
				matched = append(matched, given)
			}
		}
		return nil
	})
	return matched, err
}

// Sent returns, for each of addrs, what the rows of any of steps say it was
// sent: proven, and with nothing to vouch for its silence.
func (s *Store) Sent(steps []string, addrs []netip.Addr) (proven, silent []string, err error) {
	proven, silent = make([]string, len(addrs)), make([]string, len(addrs))
	err = s.read(func(tx *sql.Tx) error {
		row, err := tx.Prepare("SELECT proof, silent FROM coverage WHERE step = ? AND addr = ?")
		if err != nil {
			return err
		}
		defer row.Close()
		merge := unions{}
		for i, given := range addrs {
			addr, err := normalize(given)
			if err != nil {
				return err
			}
			for _, step := range steps {
				var p, q string
				err := row.QueryRow(step, addr.String()).Scan(&p, &q)
				if errors.Is(err, sql.ErrNoRows) {
					continue
				} else if err != nil {
					return err
				}
				if proven[i], err = merge.of(proven[i], p); err != nil {
					return err
				}
				if silent[i], err = merge.of(silent[i], q); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return proven, silent, err
}

// unions remembers merged proofs: most rows carry the same ones.
type unions map[[2]string]string

func (u unions) of(a, b string) (string, error) {
	switch {
	case b == "" || a == b:
		return a, nil
	case a == "":
		return b, nil
	}
	key := [2]string{a, b}
	if both, ok := u[key]; ok {
		return both, nil
	}
	both, err := union(a, b)
	if err == nil {
		u[key] = both
	}
	return both, err
}

// AddProof records that each address was sent what sent lists, and whether
// something vouched for its silence, then states where step stands against need,
// which is everything it asks: done if all of need is proven, unverified if all
// of it was sent, and partial otherwise. The rows of the also steps count too.
// Nothing proven is ever taken away.
func (s *Store) AddProof(step, need, sent string, vouched bool, addrs []netip.Addr, also ...string) error {
	if len(addrs) == 0 {
		return nil
	}
	asked, err := parseProof(need)
	if err != nil {
		return err
	}
	return s.write(func(tx *sql.Tx) error {
		row, err := tx.Prepare("SELECT proof, silent, state FROM coverage WHERE step = ? AND addr = ?")
		if err != nil {
			return err
		}
		defer row.Close()
		put, err := tx.Prepare("INSERT OR REPLACE INTO coverage (step, addr, key, state, proof, silent) VALUES (?, ?, ?, ?, ?, ?)")
		if err != nil {
			return err
		}
		defer put.Close()
		merge := unions{}
		holds := map[string]bool{}
		all := func(have string) (bool, error) {
			if ok, known := holds[have]; known {
				return ok, nil
			}
			p, err := parseProof(have)
			if err != nil {
				return false, err
			}
			holds[have] = p.holds(asked)
			return holds[have], nil
		}
		for _, given := range addrs {
			addr, err := normalize(given)
			if err != nil {
				return err
			}
			var proven, silent, was string
			if vouched {
				proven = sent
			} else {
				silent = sent
			}
			for i, id := range append([]string{step}, also...) {
				var p, q, state string
				err := row.QueryRow(id, addr.String()).Scan(&p, &q, &state)
				if errors.Is(err, sql.ErrNoRows) {
					continue
				} else if err != nil {
					return err
				}
				if i == 0 {
					was = state
				}
				if proven, err = merge.of(p, proven); err != nil {
					return err
				}
				if silent, err = merge.of(q, silent); err != nil {
					return err
				}
			}
			done, err := all(proven)
			if err != nil {
				return err
			}
			// Where nothing is asked, silence still has to be vouched for.
			if len(asked) == 0 && !vouched && was != core.CoverageDone {
				done = false
			}
			state := core.CoverageDone
			if !done {
				both, err := merge.of(proven, silent)
				if err != nil {
					return err
				}
				sentAll, err := all(both)
				if err != nil {
					return err
				}
				if state = core.CoveragePartial; sentAll {
					state = core.CoverageUnverified
				}
			}
			if _, err := put.Exec(step, addr.String(), sortKey(addr), state, proven, silent); err != nil {
				return err
			}
		}
		_, err = bump(tx)
		return err
	})
}

// SetCoverage records the state of a step for each address. Done coverage keeps
// what was proven before, and partial coverage keeps all that was sent.
// Unproven coverage keeps nothing.
func (s *Store) SetCoverage(step, state string, addrs []netip.Addr) error {
	switch state {
	case core.CoverageDone, core.CoverageUnproven, core.CoverageUnverified, core.CoveragePartial:
	default:
		return fmt.Errorf("unknown coverage state %q", state)
	}
	if len(addrs) == 0 {
		return nil
	}
	step, sent, _ := strings.Cut(step, proofMark)
	return s.write(func(tx *sql.Tx) error {
		put, err := tx.Prepare("INSERT OR REPLACE INTO coverage (step, addr, key, state, proof, silent) VALUES (?, ?, ?, ?, ?, ?)")
		if err != nil {
			return err
		}
		defer put.Close()
		old, err := tx.Prepare("SELECT proof, silent FROM coverage WHERE step = ? AND addr = ?")
		if err != nil {
			return err
		}
		defer old.Close()
		merge := unions{}
		for _, addr := range addrs {
			addr, err := normalize(addr)
			if err != nil {
				return err
			}
			var proven, silent string
			if state != core.CoverageUnproven {
				err := old.QueryRow(step, addr.String()).Scan(&proven, &silent)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
			}
			switch state {
			case core.CoverageDone:
				proven, err = merge.of(proven, sent)
			case core.CoverageUnverified:
				silent, err = merge.of(silent, sent)
			}
			if err != nil {
				return err
			}
			if _, err := put.Exec(step, addr.String(), sortKey(addr), state, proven, silent); err != nil {
				return err
			}
		}
		_, err = bump(tx)
		return err
	})
}

// change runs one statement and bumps the revision with it.
func (s *Store) change(query string, args ...any) error {
	return s.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec(query, args...); err != nil {
			return err
		}
		_, err := bump(tx)
		return err
	})
}

// SetStep creates or replaces one step. A zero UpdatedAt means now.
func (s *Store) SetStep(p core.StepProgress) error {
	return s.change(`INSERT OR REPLACE INTO steps (id, title, ord, status, note, total, done, found, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Title, p.Order, p.Status, p.Note, p.Total, p.Done, p.Found, nanos(p.UpdatedAt))
}

// SetActivity records what a step is doing now. It moves the pulse, not the
// revision: nothing that was found has changed.
func (s *Store) SetActivity(step string, a *core.Activity) error {
	return s.write(func(tx *sql.Tx) error {
		var result sql.Result
		var err error
		switch {
		case a != nil:
			var data []byte
			if data, err = json.Marshal(a); err != nil {
				return err
			}
			result, err = tx.Exec("INSERT OR REPLACE INTO activity (step, data) VALUES (?, ?)", step, string(data))
		case step == "":
			result, err = tx.Exec("DELETE FROM activity")
		default:
			result, err = tx.Exec("DELETE FROM activity WHERE step = ?", step)
		}
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return err
		}
		_, err = tx.Exec("UPDATE meta SET pulse = pulse + 1")
		return err
	})
}

// SetPaused pauses or resumes the run.
func (s *Store) SetPaused(paused bool, note string) error {
	return s.change("UPDATE meta SET paused = ?, pause_note = ?", paused, note)
}

// Log appends one line to the run log.
func (s *Store) Log(level, message string) error {
	return s.change("INSERT INTO events (time, level, message) VALUES (?, ?, ?)",
		nanos(time.Now()), level, message)
}

// SetMeta replaces the engagement name and scope shape. total[i] is the number
// of in-scope addresses in subnets[i].
func (s *Store) SetMeta(engagement string, inScope uint64, subnets []netip.Prefix, total []int) error {
	if len(subnets) != len(total) {
		return fmt.Errorf("%d subnets but %d totals", len(subnets), len(total))
	}
	return s.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE meta SET engagement = ?, in_scope = ?",
			engagement, strconv.FormatUint(inScope, 10)); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM subnets"); err != nil {
			return err
		}
		for i, p := range subnets {
			if !p.IsValid() {
				return errors.New("invalid subnet")
			}
			if _, err := tx.Exec("INSERT OR REPLACE INTO subnets (prefix, total) VALUES (?, ?)",
				p.Masked().String(), total[i]); err != nil {
				return err
			}
		}
		_, err := bump(tx)
		return err
	})
}

// AddNote stores a teammate's comment on a host.
func (s *Store) AddNote(addr netip.Addr, user, text string) error {
	addr, err := normalize(addr)
	if err != nil {
		return err
	}
	return s.change("INSERT INTO notes (addr, user, text, time) VALUES (?, ?, ?, ?)",
		addr.String(), user, text, nanos(time.Now()))
}

// CreateUser adds an account, replacing any of the same name.
func (s *Store) CreateUser(name, passwordHash, role string) error {
	if name == "" {
		return errors.New("empty user name")
	}
	_, err := s.w.Exec("INSERT OR REPLACE INTO users (name, password_hash, role) VALUES (?, ?, ?)",
		name, passwordHash, role)
	return err
}

// Audit records something a user did.
func (s *Store) Audit(user, action string) error {
	_, err := s.w.Exec("INSERT INTO audit (time, user, action) VALUES (?, ?, ?)",
		nanos(time.Now()), user, action)
	return err
}
