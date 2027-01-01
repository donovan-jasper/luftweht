// Package core holds the types shared by discovery, storage and the dashboard.
package core

import (
	"net/netip"
	"time"
)

// Kind says how strongly a piece of evidence speaks for a machine existing.
type Kind string

const (
	// KindAnswered: the address itself replied to us.
	KindAnswered Kind = "answered"
	// KindSeen: we observed traffic or a neighbor entry for it, without a reply to our probe.
	KindSeen Kind = "seen"
	// KindRecorded: a client file, DNS or AD says it should exist.
	KindRecorded Kind = "recorded"
)

// Evidence is one observation about one address. Evidence is never merged or
// overwritten; duplicates (same Addr, Source, Kind, Detail, MAC, Name) only
// move Time forward.
type Evidence struct {
	Addr   netip.Addr `json:"addr"`
	Source string     `json:"source"` // "nmap:ping", "passive:arp", "dns:ptr", "ad:computer", "file:dhcp", "nxc:smb", ...
	Kind   Kind       `json:"kind"`
	Detail string     `json:"detail,omitempty"` // human readable: "echo-reply ttl=127", "syn-ack 445"
	MAC    string     `json:"mac,omitempty"`    // lower case, colon separated
	Name   string     `json:"name,omitempty"`
	TTL    int        `json:"ttl,omitempty"`
	Time   time.Time  `json:"time"`
}

// Port states, as nmap reports them.
const (
	StateOpen         = "open"
	StateClosed       = "closed"
	StateFiltered     = "filtered"
	StateOpenFiltered = "open|filtered"
)

// Port is the best known state of one port. An open port is never downgraded.
type Port struct {
	Addr    netip.Addr `json:"addr"`
	Proto   string     `json:"proto"` // tcp, udp, sctp
	Number  int        `json:"port"`
	State   string     `json:"state"`
	Reason  string     `json:"reason,omitempty"`
	Service string     `json:"service,omitempty"`
	Version string     `json:"version,omitempty"`
	TTL     int        `json:"ttl,omitempty"`
	Time    time.Time  `json:"time"`
	// Product and Scripts come from version detection and nmap's scripts. Both
	// are text chosen by the scanned machine.
	Product string   `json:"product,omitempty"`
	Scripts []Script `json:"scripts,omitempty"`
	// Provisional: nmap printed the port as open, and no finished result has
	// confirmed it. It is shown, and proves nothing.
	Provisional bool `json:"provisional,omitempty"`
}

// Script is the output of one nmap script.
type Script struct {
	ID     string `json:"id"`
	Output string `json:"output"`
}

// Label is the verdict on whether a real machine is at an address.
type Label string

const (
	LabelConfirmed      Label = "confirmed"       // it answered in a way we trust
	LabelUnconfirmed    Label = "unconfirmed"     // something answered or was seen, but it may be a middlebox
	LabelLikelyFalse    Label = "likely_false"    // the answers look manufactured
	LabelRecordedSilent Label = "recorded_silent" // records say it exists, nothing answered or was seen
)

// Flag names a reason to doubt a host's answers.
const (
	FlagAllPortsOpen    = "control-ports-open" // random control ports answered open
	FlagSharedMAC       = "shared-mac"         // one MAC answers for many addresses (proxy ARP)
	FlagIdenticalPorts  = "identical-port-set" // many addresses with the same open ports
	FlagTTLMismatch     = "ttl-mismatch"       // replies come from a different distance than the rest of the host
	FlagResetOnlyAnswer = "reset-only"         // the only sign of life is a TCP reset
)

// Host is one address with everything known about it.
type Host struct {
	Addr       netip.Addr `json:"addr"`
	Label      Label      `json:"label"`
	Flags      []string   `json:"flags"`
	Names      []string   `json:"names"`
	MACs       []string   `json:"macs"`
	Sources    []string   `json:"sources"`    // distinct evidence sources
	OpenPorts  []string   `json:"open_ports"` // "445/tcp"
	OutOfScope bool       `json:"out_of_scope"`
	Answered   bool       `json:"answered"`
	Seen       bool       `json:"seen"`
	Recorded   bool       `json:"recorded"`
	FirstSeen  time.Time  `json:"first_seen"`
	LastSeen   time.Time  `json:"last_seen"`
	// Provisional: all that says the host answered was read while nmap was
	// still running.
	Provisional      bool     `json:"provisional,omitempty"`
	ProvisionalPorts []string `json:"provisional_ports"` // those of OpenPorts
	// Banners says what runs on open ports, where that is known.
	Banners []Banner `json:"banners,omitempty"`
}

// Banner is the service found on an open port.
type Banner struct {
	Port string `json:"port"` // "445/tcp"
	Text string `json:"text"` // product and version, or the service name
}

// HostDetail is a Host with its raw rows.
type HostDetail struct {
	Host     Host       `json:"host"`
	Evidence []Evidence `json:"evidence"`
	Ports    []Port     `json:"ports"`
}

// HostFilter selects hosts. Zero values mean "no restriction".
type HostFilter struct {
	Query      string // substring of address, name, MAC or "port/proto"
	Label      Label
	Subnet     netip.Prefix
	OpenPort   string // "445/tcp"
	Mismatch   string // "recorded_silent" or "seen_unrecorded"
	OutOfScope bool   // true: only out-of-scope hosts; false: only in-scope hosts
	Limit      int    // 0 means 200
	Offset     int
	SilentLast bool // recorded but silent hosts after all others
}

// Coverage states for (step, address).
const (
	CoverageDone     = "done"     // proven: every probe accounted for
	CoverageUnproven = "unproven" // ran, but the result cannot be trusted; run again
	// CoverageUnverified: everything was sent and nothing answered, but no canary
	// could vouch for the silence. It is not done.
	CoverageUnverified = "unverified"
	// CoveragePartial: some of what the step sends has gone out. What is proven
	// of it is kept, and only the rest is sent.
	CoveragePartial = "partial"
)

// SourceLive is the source of evidence read from nmap while it runs. It marks
// the observation as provisional.
const SourceLive = "nmap:live"

// Activity is what a running step is doing, as measured.
type Activity struct {
	Since     time.Time `json:"since"` // the slice under way started
	Slice     int       `json:"slice"` // from 1
	Slices    int       `json:"slices"`
	Addresses int       `json:"addresses"` // in this slice
	Probes    int       `json:"probes"`    // to each address in this slice; 0 for ARP
	Processes int       `json:"processes"` // nmap processes running now
	Sent      int64     `json:"sent"`      // packets nmap has printed as sent in this slice
	Expected  int64     `json:"expected"`  // packets the slice is expected to take
	Rate      float64   `json:"rate"`      // packets a second, lately; 0 while unmeasured
	Remaining int64     `json:"remaining"` // seconds for what this pass has left; 0 unknown
	Open      int       `json:"open"`      // open ports printed in this slice
	UpdatedAt time.Time `json:"updated_at"`
}

// Version says how far the database has moved on.
type Version struct {
	Revision int64 `json:"revision"` // what was found, or is done, has changed
	Pulse    int64 `json:"pulse"`    // the measured activity of a step has changed
}

// StepProgress is the state of one discovery step.
type StepProgress struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Order     int       `json:"order"`
	Status    string    `json:"status"` // pending, running, done, skipped, failed
	Note      string    `json:"note,omitempty"`
	Total     int       `json:"total"`
	Done      int       `json:"done"`
	Found     int       `json:"found"` // addresses this step got an answer from
	UpdatedAt time.Time `json:"updated_at"`
	Activity  *Activity `json:"activity,omitempty"` // only while it runs
}

// Event is one line of the run log.
type Event struct {
	ID      int64     `json:"id"`
	Time    time.Time `json:"time"`
	Level   string    `json:"level"` // info, warn, error
	Message string    `json:"message"`
}

// Summary is the overview shown on the dashboard.
type Summary struct {
	Engagement string         `json:"engagement"`
	InScope    uint64         `json:"in_scope"`
	Labels     map[Label]int  `json:"labels"`
	OutOfScope int            `json:"out_of_scope"`
	Steps      []StepProgress `json:"steps"`
	Paused     bool           `json:"paused"`
	PauseNote  string         `json:"pause_note,omitempty"`
	Revision   int64          `json:"revision"` // grows on every change
	UpdatedAt  time.Time      `json:"updated_at"`
}

// SubnetSummary is one cell of the subnet map (a /24, or /64 for IPv6).
type SubnetSummary struct {
	Prefix  netip.Prefix  `json:"prefix"`
	Labels  map[Label]int `json:"labels"`
	Covered int           `json:"covered"` // addresses with every started step done
	Total   int           `json:"total"`   // in-scope addresses
	// Unverified counts the addresses with silence no canary vouched for.
	Unverified int `json:"unverified"`
}

// Service is one port offered by one or more hosts.
type Service struct {
	Port    string `json:"port"` // "445/tcp"
	Service string `json:"service"`
	Hosts   int    `json:"hosts"`
}

// Note is a teammate's comment on a host.
type Note struct {
	User string    `json:"user"`
	Text string    `json:"text"`
	Time time.Time `json:"time"`
}

// Reader is what the dashboard needs.
type Reader interface {
	// Version is cheap, and is asked often to learn of changes.
	Version() (Version, error)
	Summary() (Summary, error)
	Hosts(f HostFilter) (hosts []Host, total int, err error)
	HostDetail(addr netip.Addr) (HostDetail, error)
	Subnets() ([]SubnetSummary, error)
	Events(afterID int64, limit int) ([]Event, error)
	SetPaused(paused bool, note string) error
	Services() ([]Service, error)
	Notes(addr netip.Addr) ([]Note, error)
	AddNote(addr netip.Addr, user, text string) error

	// Accounts. Password hashing belongs to the caller.
	CreateUser(name, passwordHash, role string) error // replaces an existing user of that name
	User(name string) (passwordHash, role string, ok bool, err error)
	UserCount() (int, error)
	Audit(user, action string) error
}

// Writer is what discovery needs.
type Writer interface {
	// AddEvidence stores observations. outOfScope marks addresses that must not be probed.
	AddEvidence(outOfScope bool, ev ...Evidence) error
	SavePorts(ports ...Port) error
	// SaveVersions stores what version detection and scripts said of open ports,
	// which are then identified.
	SaveVersions(ports ...Port) error
	// Unidentified lists the open ports, UDP ones only if proven, that have not
	// been identified, and counts those that have. The ports of a machine with
	// more than most open, or flagged as answering on every port, are only
	// counted, as crowded.
	Unidentified(most int) (pending []Port, crowded, identified int, err error)
	// Alive lists in-scope addresses that answered or were seen.
	Alive() ([]netip.Addr, error)
	// SetFlags replaces the host's doubt flags.
	SetFlags(addr netip.Addr, flags []string) error
	// Pending returns those of addrs that lack CoverageDone for step.
	Pending(step string, addrs []netip.Addr) ([]netip.Addr, error)
	// Unverified returns those of addrs whose coverage for step is
	// CoverageUnverified and holds everything step asks.
	Unverified(step string, addrs []netip.Addr) ([]netip.Addr, error)
	SetCoverage(step, state string, addrs []netip.Addr) error
	// Sent returns, for each address, what the coverage of any of steps says it
	// was sent: proven, and unverified.
	Sent(steps []string, addrs []netip.Addr) (proven, silent []string, err error)
	// AddProof adds what was sent to a step's coverage and states where the
	// step stands against need, which is everything it asks.
	AddProof(step, need, sent string, vouched bool, addrs []netip.Addr, also ...string) error
	SetStep(p StepProgress) error
	// SetActivity records what a step is doing now. nil removes it, and an
	// empty step with nil removes all of them.
	SetActivity(step string, a *Activity) error
	// Addresses lists in-scope addresses that have any evidence.
	Addresses() ([]netip.Addr, error)
	HostDetail(addr netip.Addr) (HostDetail, error)
	Paused() (bool, error)
	SetPaused(paused bool, note string) error
	Log(level, message string) error
	SetMeta(engagement string, inScope uint64, subnets []netip.Prefix, total []int) error
}
