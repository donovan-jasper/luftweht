package web

import (
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/donovan-jasper/luftweht/internal/core"
)

// fakeStore is an in-memory core.Reader.
type fakeStore struct {
	mu       sync.Mutex
	summary  core.Summary
	hosts    []core.Host
	details  map[netip.Addr]core.HostDetail
	subnets  []core.SubnetSummary
	events   []core.Event
	services []core.Service
	notes    map[netip.Addr][]core.Note
	users    map[string][2]string // name -> hash, role
	audit    []string

	paused     bool
	pauseNote  string
	lastFilter core.HostFilter
	maxLimit   int // when set, Hosts returns at most this many rows
	fail       error
	auditFail  error
	version    core.Version
}

func (f *fakeStore) Version() (core.Version, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.version, f.fail
}

var _ core.Reader = (*fakeStore)(nil)

func newFake() *fakeStore {
	return &fakeStore{
		details: map[netip.Addr]core.HostDetail{},
		notes:   map[netip.Addr][]core.Note{},
		users:   map[string][2]string{},
	}
}

func (f *fakeStore) add(h core.Host, ev []core.Evidence, ports []core.Port) {
	f.hosts = append(f.hosts, h)
	f.details[h.Addr] = core.HostDetail{Host: h, Evidence: ev, Ports: ports}
}

func (f *fakeStore) Summary() (core.Summary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.summary
	s.Paused, s.PauseNote = f.paused, f.pauseNote
	return s, f.fail
}

func (f *fakeStore) Hosts(q core.HostFilter) ([]core.Host, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastFilter = q
	var out []core.Host
	needle := strings.ToLower(q.Query)
	for _, h := range f.hosts {
		switch {
		case h.OutOfScope != q.OutOfScope,
			q.Label == "" && h.Label == core.LabelLikelyFalse,
			q.Label != "" && h.Label != q.Label,
			q.Subnet.IsValid() && !q.Subnet.Contains(h.Addr),
			q.OpenPort != "" && !slices.Contains(h.OpenPorts, q.OpenPort),
			q.Mismatch == "recorded_silent" && !(h.Recorded && !h.Answered && !h.Seen),
			q.Mismatch == "seen_unrecorded" && !((h.Answered || h.Seen) && !h.Recorded),
			needle != "" && !strings.Contains(strings.ToLower(h.Addr.String()+" "+
				strings.Join(h.Names, " ")+" "+strings.Join(h.MACs, " ")+" "+strings.Join(h.OpenPorts, " ")), needle):
			continue
		}
		out = append(out, h)
	}
	total := len(out)
	limit := q.Limit
	if limit == 0 {
		limit = 200
	}
	if f.maxLimit > 0 {
		limit = min(limit, f.maxLimit)
	}
	start := min(q.Offset, total)
	return out[start:min(start+limit, total)], total, f.fail
}

func (f *fakeStore) HostDetail(a netip.Addr) (core.HostDetail, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.details[a]
	if !ok {
		return core.HostDetail{}, fmt.Errorf("host %s: %w", a, fs.ErrNotExist)
	}
	return d, f.fail
}

func (f *fakeStore) Subnets() ([]core.SubnetSummary, error) { return f.subnets, f.fail }
func (f *fakeStore) Services() ([]core.Service, error)      { return f.services, f.fail }

func (f *fakeStore) Events(after int64, limit int) ([]core.Event, error) {
	var out []core.Event
	for _, e := range f.events {
		if e.ID > after && len(out) < limit {
			out = append(out, e)
		}
	}
	return out, f.fail
}

func (f *fakeStore) SetPaused(p bool, note string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paused, f.pauseNote = p, note
	return f.fail
}

func (f *fakeStore) Notes(a netip.Addr) ([]core.Note, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.notes[a], nil
}

func (f *fakeStore) AddNote(a netip.Addr, user, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notes[a] = append(f.notes[a], core.Note{User: user, Text: text})
	return f.fail
}

func (f *fakeStore) CreateUser(name, hash, role string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[name] = [2]string{hash, role}
	return nil
}

func (f *fakeStore) User(name string) (string, string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[name]
	return u[0], u[1], ok, nil
}

func (f *fakeStore) UserCount() (int, error) { return len(f.users), nil }

func (f *fakeStore) Audit(user, action string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.auditFail != nil {
		return f.auditFail
	}
	f.audit = append(f.audit, user+": "+action)
	return nil
}

func (f *fakeStore) audited(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.audit, func(s string) bool { return strings.Contains(s, sub) })
}
