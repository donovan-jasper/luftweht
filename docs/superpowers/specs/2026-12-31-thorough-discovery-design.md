# Luftweht: thorough discovery and team dashboard

## Intent

Find every host and service on a client network, TCP and UDP, without upsetting the client. Use every discovery method first, then prove every port, resuming after any interruption. Show results as they arrive on a dashboard teammates can open.

## Goals

1. Every in-scope address is probed, whether or not it answers anything.
2. An initial sweep with all discovery methods and common ports, then a full scan that never repeats proven work.
3. Nothing is called done without proof. Everything not done is listed.
4. False positives are labelled and hidden by default, never deleted.
5. A hosted, login-protected dashboard.

## Non-goals and anti-goals

- Not a vulnerability scanner. No exploitation, no password guessing, no intrusive nmap scripts.
- Never claim 100% of hosts. A powered-off or fully filtering machine can be invisible from one position.
- Failure means: "complete" when it is not; a burst, printed page or crashed controller at the client; two clients' data mixed.

## Approaches considered

| Approach | Trade-off | Verdict |
|---|---|---|
| Patch the current pipeline | Smallest. Its index-based port chunks cannot express "these ports, minus what is done", and it keeps no evidence. | Not enough for these requirements. |
| Keep the nmap handling; rewrite scheduler, database and dashboard | Larger. Gets resumable coverage, early results and evidence. | **Proposed.** |
| Buy runZero | Free edition stops at 100 assets; client data goes to its cloud. | Rejected. |

Keep: nmap XML parsing (`ParseXML` only; delete the host filtering in `ToModelHosts`), process runner, port-range and scope helpers, loopback smoke harness, visual style.

## Speed and safety

All machines are scanned at once, so run time is set by the slowest single machine, not by the number of addresses. Total traffic therefore grows with scope, and the limit that matters is whatever that traffic shares.

- **Per machine:** `-T3`, dynamic. Never two scan processes against one machine.
- **Parallelism:** one nmap run limits how many probes it keeps in flight, so split the scope into groups and run many nmap processes side by side. Builder: measure group size and process count in the lab. Target: doubling the number of addresses does not noticeably change run time while no ceiling binds.
- **Shared paths:** each firewall, VPN or routed link has its own ceiling, split with `--max-rate` among the processes using it. Start at 1,000 probes a second through a firewall and 200 over a VPN; raise while canaries stay healthy, back off on loss. Directly attached segments have no total ceiling.
- **Fragile devices, OT and subnets marked careful:** nmap's T2 pace, `--scan-delay 400ms` (2.5 a second per machine).
- **ARP** is paced at about 10 a second, including the ARP nmap sends before a port scan, because some switches shut a port that sends ARP too fast.
- Never: `-T4`/`-T5`, `--min-rate`, `--host-timeout`, `--defeat-icmp-ratelimit`.
- **Exclusion list** (addresses and ports), enforced on every kind of traffic.
- **OT subnets** are marked before the first packet. An approved port list limits every active probe there, including discovery and canaries, with no version probes.
- **Probe file:** ship a reviewed copy of nmap's, without the SNMPv1 `public` probe (a password guess) and the BackOrifice probes (they trip antivirus). Keep SNMPv3 discovery.
- **Version and script scan (like `nmap -sVC`).** Every open port gets version detection and nmap's default scripts as soon as it is found, not at the end of the run. Design choices: `-sV` at normal intensity with `--script "default and safe and not (intrusive or brute or external or snmp-* or backorifice-info or netbus-info or ftp-bounce or dns-recursion)"`, so no script guesses a password or talks to an outside host (anonymous FTP sign-in is still tried). It counts against the shared cap, never runs alongside another process on the same machine, and skips OT targets, printers' raw ports (9100-9107) and machines with implausibly many open ports. Results are stored per port and shown on the dashboard.
- Before starting, send the client's security team the scanner address and hours.

## Stage 1: discovery (the priority; built first)

Cheapest and quietest sources first. Each step's findings feed the later ones.

1. **Listen** for the whole engagement, never replying: ARP, DHCP, mDNS, LLMNR, NetBIOS, SSDP; plus the scanner's neighbour table.
2. **Client files:** DHCP leases, switch and router ARP and MAC tables, DNS and AD exports, CSV.
3. **DNS:** find servers and domain, ask for the domain controllers (SRV), reverse-look-up every address in scope. Zone transfer is optional and off by default.
4. **AD without a password:** the domain controller's basic domain details (anonymous rootDSE).
5. **AD with a low-privilege account, only if one is provided** (never required): computers, domain controllers, DNS zones (resolving records without addresses), and the subnet list from Sites and Services. One test bind against one domain controller; a rejected password stops the step. The password is given at run time and is never saved.
6. **Local segments:** ARP and IPv6 neighbour discovery.
7. **Every address:** ICMP echo, timestamp and netmask; TCP SYN and ACK on 21,22,23,25,53,80,110,135,139,143,443,445,993,1433,1521,3306,3389,5432,5900,5985,8080,8443; UDP 53,123,137,500,623,1900,5353 and one unused high port; SCTP INIT; IP-protocol ping.
8. **All addresses, silent ones included:** TCP top 100 plus core UDP (53,67,69,88,111,123,137,138,161,162,177,389,427,443,445,500,514,520,623,631,1434,1701,1812,1900,2049,3389,3702,4500,5060,5353,5355,5683,10001,11211), then TCP top 1,000.
9. **Identify:** NetExec SMB on hosts with SMB open (on by default; it logs an anonymous sign-in, and can be turned off; it never receives passwords), certificate names, version probes.
10. **Compare:** recorded but silent, and seen but unrecorded.

Any new name or address is looked up and probed. Anything outside scope, including subnets found in AD, is only listed until the client approves it. Step 7 repeats at different times of day.

## Port order

Every machine is worked in parallel; none waits for another block. The common 1,000 ports come first, on every machine (top 100, then the rest of the 1,000; machines with signs of life first within each). Only when the common 1,000 are done everywhere do the remaining ports start, on every machine. Order: common 1,000 TCP, then the top 100 UDP, then the remaining TCP ports, then the remaining UDP ports (UDP 101 to 1,000 first, then every other UDP port, on every machine whether or not it replies on closed ports). The remaining ports are finished on machines with signs of life (all three remaining steps) before any of them starts on silent addresses. (UDP's common ports go before the remaining TCP, and that early UDP pass is the top 100. UDP 101 to 1,000 still covers every machine, and the remaining ports go most common first.) No machine gets its remaining ports while another still lacks its common 1,000, except where that other machine cannot currently be scanned.

## Additions from the 2026-12-31 estimate review

- **Internal service ports** outside the common 1,000 go on every address in the same pass as the top 100: 1514, 1515, 2375, 2376, 2379, 4505, 4506, 5601, 5671, 5672, 6379, 6443, 8006, 9092, 9200, 9300, 9389, 9392, 9401, 9443, 9997, 10050, 10051, 10250, 11211, 27017, 47001, 55000, 61616 (skip any already in the top 100).
- **Order among machines with signs of life:** machines that answered go before machines only named in DNS or an import.
- **To test:** a machine that rate-limits closed-port replies must not have a whole deep UDP slice voided by nmap's retransmission warning.

## Stage 2: full scan

6. UDP top 100, every machine.
7. All remaining TCP ports.
8. UDP ports 101 to 1,000 by frequency, then all other UDP ports, every machine.

Steps 7 and 8 run on machines with signs of life first, then on silent addresses.

Runs automatically after stage 1. Every address gets all ports, silent or not, all machines at once. Where a shared ceiling binds, machines with signs of life go first. An admin can skip silent subnets, and they are then listed as not done.

### Rough time

| One silent machine (two sends per port) | Time |
|---|---|
| All TCP ports, if nmap sustains 100 probes a second at it | about 20 min |
| All TCP ports, at 25 a second | about 90 min |
| All UDP ports, machine answering about one closed port a second | over 18 h |

These hold for any number of addresses while no shared ceiling binds. Where one does, time is about addresses x 65,535 x 2 / ceiling: one /24 behind a 1,000 a second firewall path takes about 9 h. The dynamic pace is nmap's choice, so measure it in the lab. The program estimates from the real scope before starting.

## Stopping and resuming

- Progress is saved batch by batch (5 to 10 minutes of work).
- Quitting, a crash, a reboot or a dropped network loses only the batch in flight. Open ports already seen are kept; only the "nothing there" results are discarded.
- Restarting continues automatically, with no prompts and nothing deleted. Pause and allowed hours work the same way.
- Open ports appear as soon as nmap prints them (`-v`), marked provisional until the batch's XML proves them.

## When a result counts

- A port range is proven only if nmap's XML accounts for every port and there is no retransmission-cap or send-error warning. Capture normal output as well as XML. `--max-retries` is set explicitly; after a fixed number of redos the range is listed as not done.
- **Canaries:** one known-live port per routed subnet (a UDP one such as DNS too, where possible), checked every 30 s during a batch. On failure, that subnet pauses and the batch's negative results are discarded. With no canary, results are marked unverified.
- A proof is tied to the address, MAC and time. A new MAC, name or sign of life voids earlier "nothing there" results, so a machine that was asleep is scanned again. The dashboard shows each proof's age.
- Routed subnets are scanned with `-Pn`. On local segments nmap cannot port-scan a machine that does not answer ARP, so "no ARP reply" is its own state and ARP is repeated.
- Every observation is kept. "Open" is never downgraded by later silence.

## False positives

1. An address is a host only if something really answered. `-Pn` listing it as up is not evidence.
2. **Control probes:** a few random unlikely ports per address. If they answer "open", that address answers everything.
3. **Who answered:** flag replies whose TTL differs from the machine's others, identical port sets across a subnet, and one MAC answering many addresses (proxy ARP; confirm with IP-level probes).
4. **Make each open TCP port talk:** banner, TLS or version probe. A handshake with no data stays unconfirmed.
5. **UDP counts as open only with a real reply.** Silence is "no answer".
6. Recheck suspect and unconfirmed ports later; mark flapping ones.

Labels: **confirmed**, **unconfirmed**, **recorded but silent** and **likely false**, each with its reason. Only likely false is hidden by default, so a weakly seen host is never missed.

## Evidence instead of a score

One row per observation: source, kind, address, MAC, raw line, time. The dashboard shows a chip per source with its age. Chips are not added up, because sources depend on each other. Two saved filters: **recorded but silent** and **seen but unrecorded**.

Client files accepted: Cisco IOS/NX-OS and Juniper ARP and MAC tables; ISC, dnsmasq, Kea and Windows DHCP leases; DNS zone or Windows DNS export; AD computer export; generic CSV. Each needs its export time. Addresses learned outside scope are listed and never probed.

## Dashboard

- **Overview:** both stages with progress and estimated time, current rate, pause, canary and error status.
- **Subnet map:** one square per address, coloured by state.
- **Hosts:** server-side search, filter and sort; names, MAC vendor, evidence chips, TCP and UDP ports by label.
- **Host page:** evidence timeline, ports with state and reason, notes.
- **Services:** every host offering a given port or service.
- **Export:** CSV and JSON, with spreadsheet formulas neutralised.

Live updates send only what changed. Usable with 10,000 hosts.

## Hosting and security

- One box, one engagement, one database file. Linux with root is required; macOS is for development. The program refuses to start rather than falling back to weaker scans.
- **Two processes:** a small privileged scanner that enforces scope, exclusions and rate, and an unprivileged web and import process.
- Proposed: runs on the scanner box, listening only on loopback and the team's VPN or Tailscale address, never a client-facing one. Using a VPN out of a client network needs their written approval. Disk encrypted.
- Alternative: a central server the scanner pushes to. Client data then leaves their network.
- HTTPS, individual accounts (admin and member), every route needs a login, login throttling, audit log, CSRF protection, strict content security policy, all scanned and imported text escaped. Only admins change scope, rate, exclusions or OT marks.
- Stored credentials stay, admin-only, encrypted with a key that is not kept beside the database.

## Testing

Fake-nmap tests for scheduling, proof and false-positive rules. A local container lab with a ping-silent host, UDP services, a fake-everything firewall, packet loss and a mid-run link drop. A packet capture confirming which probes are sent. Browser checks of the dashboard. The lab needs Docker running.

## Left to the builder

Schema details, batch sizes, page layout, libraries.

## Hosting decision

Builder's call: on the scanner box, as proposed above.
