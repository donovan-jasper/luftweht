# Host Discovery and Team Dashboard Implementation Plan

**Goal:** Find every host in scope by every discovery method, and show the results live on a login-protected dashboard.

**Architecture:** Leaf packages behind the types in `internal/core`, an engine in `internal/discover`, and one new binary `cmd/luftweht-discover` with `scan`, `serve` and `user` commands. The scanner process runs as root; the dashboard process does not; they share one SQLite file in WAL mode. The old scanner and viewer stay untouched.

**Tech Stack:** Go 1.25, nmap, SQLite (`mattn/go-sqlite3`), `go-ldap/ldap/v3`, `miekg/dns`, `x/crypto/argon2`, `x/term`; dashboard in plain HTML, CSS and JavaScript embedded with `go:embed`.

**Spec:** `docs/superpowers/specs/2026-12-31-thorough-discovery-design.md`

## Global Constraints

- Dependencies are fixed in `go.mod`. No `go get`, no `go mod tidy`, no downloads. Build and test with `GOPROXY=off`.
- `internal/core` is the contract. Do not change its types without saying so in the task report.
- Tests never touch a real network: fake binaries and loopback only.
- Never emit `-T4`, `-T5`, `--min-rate`, `--host-timeout` or `--defeat-icmp-ratelimit`. Per machine `-T3`; careful and OT targets `--scan-delay 400ms`.
- Shared-path ceiling 1,000 probes a second (200 over a VPN) split with `--max-rate` across concurrent processes; none on attached segments; ARP `--max-rate 10`.
- Excluded addresses and ports are never probed, by any method. Out-of-scope addresses are stored and never probed.
- Only a real reply is evidence. `-Pn` "up" is not.
- All scanned or imported text is untrusted: escape it in HTML, neutralise it in CSV.
- The domain account is optional. One bind attempt on one domain controller; the password is never stored or logged.

## Review Focus

1. A subnet where every address answers (firewall or proxy ARP): labelled, not reported as thousands of hosts.
2. A run interrupted or killed mid-step: restarting repeats only unproven work.
3. A hostile hostname (`<script>`, `=cmd|…`) from DNS, DHCP, SMB or a client file: inert on the page and in CSV.
4. A target typo or an oversized range: refused before any packet.
5. nmap exits 0 with a partial or warning-laden result: addresses stay unproven.

---

### Task 1: Store

**Files:** `internal/store/*.go`

**Produces:** `func Open(path string) (*Store, error)`, `func (*Store) Close() error`; `*Store` satisfies `core.Reader` and `core.Writer`.

- [ ] Tables: hosts (addr, label, flags, out_of_scope, revision), evidence (unique on addr+source+kind+detail+mac+name), ports (unique on addr+proto+number), coverage (step, addr, state), steps, events, notes, users, audit, meta. WAL, `busy_timeout`, safe for two processes.
- [ ] Label recomputed with `core.Assess` on every evidence, port or flag write; `revision` grows on every change.
- [ ] Tests: open port not downgraded by later filtered/closed; duplicate evidence only moves time; `Pending` omits only `done`; a new MAC for an address deletes its coverage; first answered/seen evidence for an address deletes its `ports:*` coverage; out-of-scope hosts excluded from `Addresses()` and default `Hosts`; default `Hosts` hides only `likely_false` when `Label` is empty; `Mismatch` filters; `Services` counts; reopening the file keeps coverage.

### Task 2: Scope and nmap

**Files:** `internal/scope/*.go`, `internal/nmapx/*.go`

**Produces:**
```go
// scope
type Options struct{ Targets, Exclude, Careful, OT []string }
func Parse(o Options) (*Scope, error) // CIDR, single address, a.b.c.d-e; IPv4 and IPv6; >1<<20 addresses is an error
func (*Scope) Contains(a netip.Addr) bool // in targets and not excluded
func (*Scope) Careful(a netip.Addr) bool
func (*Scope) OT(a netip.Addr) bool
func (*Scope) Addresses() []netip.Addr // sorted, excluded removed
func (*Scope) Subnets() []netip.Prefix // /24 or /64 groups

// nmapx
type Job struct{ Args []string; Targets []netip.Addr }
type Result struct {
	Evidence []core.Evidence
	Ports    []core.Port
	Proven   map[netip.Addr]bool // targets whose negative results can be trusted
	Warnings []string
}
type Runner interface{ Run(ctx context.Context, job Job, onOpen func(core.Port)) (Result, error) }
func NewRunner(bin string) Runner // targets via -iL -, XML via -oX to a temp file, stdout parsed for "Discovered open port"
func TopPorts(servicesFile, proto string, n int) ([]int, error)
func FindServicesFile(nmapBin string) (string, error)
```

- [ ] Reuse `nmap.ParseXML` from `internal/nmap`; extend its structs there only if a field is missing (reason_ip, reason_ttl, extraports, runstats).
- [ ] Ping jobs (`-sn -v`): an up host with a real reason is `KindAnswered` with reason and TTL; `user-set` or `localhost-response` is nothing; MAC and vendor attach to it.
- [ ] Port jobs: open, closed, or an unreachable sent by the target itself is `KindAnswered`; `no-response` is not; `udp-response` makes UDP open, silence stays `open|filtered` and is not evidence.
- [ ] Proven requires exit 0, runstats success, no retransmission-cap or sendto warning, and (port jobs) ports listed plus extraports equal to ports requested. Partial XML from a killed run yields open ports and nothing proven. Table-driven tests with XML fixtures for each rule.

### Task 3: Passive listening and client files

**Files:** `internal/passive/*.go`, `internal/imports/*.go`

**Produces:**
```go
func passive.Listen(ctx context.Context, iface string, emit func(core.Evidence)) error // runs `tcpdump -l -n -e`, receive only
func passive.ParseLine(line string, now time.Time) []core.Evidence
func passive.Neighbors(ctx context.Context) ([]core.Evidence, error) // `ip neigh` on Linux, `arp -an` on macOS
func imports.Parse(r io.Reader, format string, exported time.Time) ([]core.Evidence, error) // format "auto" detects
func imports.ParseFile(path, format string, exported time.Time) ([]core.Evidence, error)
```

- [ ] Passive: ARP, DHCP, mDNS, LLMNR, NBNS, SSDP and any IP source on the wire → `KindSeen` with MAC, and name when the line carries one. Ignore 0.0.0.0, multicast, broadcast.
- [ ] Neighbours: complete entries only; incomplete or failed ones are skipped.
- [ ] Imports → `KindRecorded`, source `file:<format>`: cisco-arp (IOS and NX-OS), junos-arp, isc-leases, dnsmasq-leases, kea-csv, windows-dhcp-csv, dns-zone, windows-dns-csv, ad-computers-csv, csv (ip,name,mac by header). A fixture test per format; a file where no address parses is an error.

### Task 4: DNS, Active Directory, NetExec

**Files:** `internal/dnsdisc/*.go`, `internal/addisc/*.go`, `internal/nxc/*.go`

**Produces:**
```go
func dnsdisc.SystemResolver() (server netip.Addr, domain string, err error) // from resolv.conf
func dnsdisc.Reverse(ctx context.Context, server netip.AddrPort, addrs []netip.Addr, qps int, emit func(core.Evidence)) error
func dnsdisc.DomainControllers(ctx context.Context, server netip.AddrPort, domain string) ([]core.Evidence, error) // SRV _ldap._tcp.dc._msdcs, KindRecorded
func dnsdisc.ZoneTransfer(ctx context.Context, server netip.AddrPort, zone string) ([]core.Evidence, error)
type addisc.Info struct{ Domain, BaseDN, DCName string }
func addisc.RootDSE(ctx context.Context, dc string) (addisc.Info, error) // anonymous
type addisc.Result struct{ Evidence []core.Evidence; Subnets []netip.Prefix; Unresolved []string }
func addisc.Query(ctx context.Context, dc, user, password string, dns netip.AddrPort) (addisc.Result, error)
var addisc.ErrBadCredentials error
func nxc.Find() (string, bool)
func nxc.SMB(ctx context.Context, bin string, targets []netip.Addr, maxThreads int) ([]core.Evidence, error) // never passes credentials
```

- [ ] Reverse honours `qps` and cancellation; PTR names are `KindRecorded`, source `dns:ptr`. Test against an in-process `miekg/dns` server.
- [ ] AD: LDAPS then LDAP with StartTLS; plain LDAP bind only with an explicit option. Paged search of computers and DCs, AD-integrated DNS zones (`dnsNode` records), and `CN=Subnets,CN=Sites`. Exactly one bind call; bad password returns `ErrBadCredentials`. Decoding of `dnsRecord` and subnet names tested with byte fixtures.
- [ ] NetExec output parsed for address, name, domain, OS and signing → `KindAnswered`, source `nxc:smb`.

### Task 5: Dashboard

**Files:** `internal/web/*.go`, `internal/web/static/{index.html,app.js,style.css}`

**Consumes:** `core.Reader`.

**Produces:**
```go
type Options struct{ Engagement string; SecureCookies bool }
func New(store core.Reader, o Options) http.Handler
func HashPassword(password string) (string, error) // argon2id; at least 12 characters
func CheckPassword(hash, password string) bool
```

- [ ] API: `POST /api/login`, `POST /api/logout`, `GET /api/me`, `/api/summary`, `/api/subnets`, `/api/hosts` (q, label, subnet, port, mismatch, outofscope, limit, offset), `/api/hosts/{addr}`, `/api/services`, `/api/events`, `POST /api/hosts/{addr}/notes`, `POST /api/pause` (admin), `GET /api/export.csv`, `/api/export.json`.
- [ ] Every route except login and static files needs a session; POSTs need the CSRF header; cookie `HttpOnly`, `SameSite=Strict`, `Secure`; 5 failed logins per name and address lock it for 15 minutes; strict CSP; logins, notes, pause and exports audited.
- [ ] Pages: overview (step progress, label counts, pause state, events), subnet map (one square per address), hosts table with server-side search and filters, host page (evidence timeline, ports, notes), services. Poll `/api/summary` every 3 s and reload only when `revision` changes. Text is set with `textContent`, never `innerHTML`.
- [ ] Tests: 401 without a session, 403 without CSRF and for a member pausing, throttling, CSV cell starting `=+-@` is prefixed with `'`, headers present.

### Task 6: Engine and command

**Files:** `internal/discover/*.go`, `cmd/luftweht-discover/*.go`, `cmd/luftweht-discover/e2e_test.go`

**Consumes:** everything above.

**Produces:** `luftweht-discover scan -d FILE TARGET...`, `serve -d FILE`, `user add -d FILE NAME --role admin|member`.

- [ ] Steps in order, each recorded with `SetStep`: `listen` (runs for the whole scan), `files`, `dns`, `ad`, `local`, `sweep`, `ports:top100`, `ports:top1000`, `smb`. A step with nothing to do is `skipped` with a note.
- [ ] `local`: `-sn -n -PR --max-rate 10` on attached IPv4 subnets; IPv6 all-nodes ping on attached links. Port steps on attached subnets target only addresses that answered ARP; the rest get the note "no ARP reply".
- [ ] `sweep`: `-sn -n -v -PE -PP -PM -PS<list> -PA<list> -PU<list> -PY -PO --max-retries 2 -T3`, lists as in the spec. OT addresses get `-PE` and `-PS` limited to `--ot-ports`.
- [ ] `ports:top100`: `-Pn -n -v -sS -sU --reason --max-retries 2 -T3`, TCP top 100 plus the core UDP list, every address. `ports:top1000`: TCP top 1,000 and UDP top 100 minus what top100 covered.
- [ ] Targets go in groups (default 64 for port steps, 256 for sweep) run by `--parallel` (default 16) nmap processes; only `Pending` addresses; a group's proven addresses get `CoverageDone`, the rest `CoverageUnproven` and one retry per run.
- [ ] Three random high TCP ports per answering address as controls; all open → `FlagAllPortsOpen`. One MAC on more than 8 addresses → `FlagSharedMAC`. Only-reset → `FlagResetOnlyAnswer`. 16 or more hosts in a subnet with the same non-empty open set → `FlagIdenticalPorts`.
- [ ] Canaries: one known open TCP port per subnet (`--known IP:PORT`, else the first found), checked every 30 s; a failure discards that subnet's negatives for the running group; three in a row pauses the run.
- [ ] Pause is honoured between groups. Ctrl-C keeps proven work. `--repeat N --every DUR` re-sweeps addresses with no answer.
- [ ] Flags: `--exclude`, `--exclude-ports`, `--careful`, `--ot`, `--ot-ports`, `--known`, `--ceiling`, `--vpn`, `--iface`, `--import FILE[:FORMAT[:DATE]]`, `--dns`, `--domain`, `--ad-user` (password from `LUFTWEHT_AD_PASSWORD` or a prompt), `--zone-transfer`, `--no-nxc`, `--no-passive`, `--plan` (print steps, targets and nmap arguments, send nothing), `--allow-unprivileged` (development only).
- [ ] `scan` refuses without root. `serve` refuses root-less nothing but refuses an unspecified listen address without `--listen-any`, serves HTTPS with a certificate generated next to the database, prints its fingerprint, and refuses to start with no users.
- [ ] End-to-end test with a fake nmap script: scan, then serve, then log in and read hosts; second scan runs no nmap for covered addresses.
- [ ] Delete `internal/deps/`. Update README with a short section on the new command.
