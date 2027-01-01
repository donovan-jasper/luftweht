# Luftweht

Network discovery with nmap: finds the hosts and open ports in scope, shows them
on a live dashboard and exports the results.

## Download

```bash
git clone https://github.com/donovan-jasper/luftweht.git
cd luftweht
CGO_ENABLED=0 go build -o luftweht-discover ./cmd/luftweht-discover
```

Needs Go 1.26 or newer to build, and Linux with nmap to scan (macOS is for
development). tcpdump and NetExec are used if installed. To build for another
machine, add `GOOS=linux GOARCH=amd64` (or `arm64`).

## Run

```bash
# 1. Make a dashboard account (password of 12 characters or more)
./luftweht-discover user add -d acme.db sam --role admin

# 2. See what would be sent. Nothing is sent.
./luftweht-discover scan --plan 10.20.0.0/22

# 3. Scan. Run the same command again to resume.
sudo ./luftweht-discover scan -d acme.db 10.20.0.0/22

# 4. Open the dashboard at https://127.0.0.1:8443
./luftweht-discover serve -d acme.db

# 5. Export: hosts, hosts-command, report, csv or json
./luftweht-discover export -d acme.db --format csv -o hosts.csv
```

Add `--vpn` to `scan` if the targets are reached over a VPN. The dashboard uses a
self-signed certificate and prints its fingerprint. `scan --help` lists the other
options.

The older scanner and viewer need Node and a C compiler:

```bash
make build
./luftweht 10.0.0.0/24
./luftweht-viewer -db scan_results.db -password <password>   # http://localhost:8080
```

## Repository layout

| Path | Contents |
|---|---|
| `cmd/luftweht-discover` | the discovery tool: `scan`, `serve`, `user`, `export` |
| `internal/discover` | the scan engine |
| `internal/nmapx`, `dnsdisc`, `addisc`, `passive`, `imports`, `nxc` | discovery methods |
| `internal/store` | the database |
| `internal/web` | the dashboard (Vue source in `ui/`, built files in `static/`) |
| `internal/core`, `scope`, `models`, `nmap` | shared types, target handling and nmap output |
| `cmd/scanner`, `internal/orchestrator`, `db`, `config` | the older scanner |
| `viewer` | the older web viewer |
| `docs` | design notes |
