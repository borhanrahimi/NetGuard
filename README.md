# NetGuard

A lightweight network monitoring and security tool for home and small-office networks, built with Python.

NetGuard's goal is to answer three questions: **What is on my network? What changed? Is anything exposed that shouldn't be?**

> **Status:** early development. See the [roadmap](docs/ROADMAP.md).

## Current Features

- Show the computer's hostname and local IP address
- Scan any TCP ports or port ranges on a host (`--ports 1-1024`)
- Classify ports as open, closed, or filtered
- Fast concurrent scanning with a thread pool
- Service name lookup (22 → ssh, 443 → https)
- Discover devices on the local network with IP, MAC, hostname, and manufacturer (no root needed)
- Spot randomized (private) MAC addresses used by phones and laptops
- Save discovered devices and scan history in SQLite
- Save a **baseline** of your normal network and get alerts when it changes: new devices, devices gone, ports opened or closed
- Flag risky services (Telnet, FTP, SMB, RDP, VNC, exposed databases, ...) with info / warning / critical severities
- Keep an alert history
- Watch the network on a schedule and get notified on the desktop, by webhook (Slack, Discord, ...), or by email
- Browse scan history and export scans, devices, and alerts as JSON or CSV
- Web dashboard (React) and REST API (FastAPI): devices, alert timeline, scan history

## Planned Features

- CI, Docker image, and demo screenshots
- ARP spoofing (man-in-the-middle) detection and an "accepted risks" list
- Better device names (mDNS / Bonjour), custom device names, and baselines for several networks
- Dashboard login, a "Trust this device" button, charts over time, and a phone-friendly layout
- Software version detection and warnings about known vulnerabilities (CVEs)
- UPnP router exposure check, certificate checks, and weekly email reports
- Install with `pipx install netguard` and run as a background service

See the [roadmap](docs/ROADMAP.md) for details.

## Getting Started

Requires Python 3.10+.

```bash
git clone https://github.com/borhanrahimi/NetGuard.git
cd NetGuard
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

The web dashboard also needs Node.js 18+ to build once:

```bash
cd frontend
npm install
npm run build      # writes the dashboard into src/netguard/web/dist
cd ..
```

## Usage

```bash
netguard info                              # hostname and local IP
netguard scan                              # a few common ports on localhost
netguard scan --host 192.168.1.1 -p 1-1024 # a port range on another host
netguard scan -p 22,80,443 --all           # also list closed / filtered ports
netguard scan --help                       # all options

netguard update-vendors                    # one-time: download the MAC vendor list
netguard discover                          # find devices on your /24 network and save them
netguard discover -n 10.0.0.0/24 --no-save # a specific network, without saving
netguard devices                           # every device seen so far

netguard check                             # find devices, scan their ports, report alerts
netguard baseline save                     # mark the latest check as "normal"
netguard baseline                          # show the baseline
netguard baseline save --merge             # accept new devices, keep ones that are off
netguard alerts --severity warning         # alert history
```

Typical first run: `netguard check`, look over the devices, then `netguard baseline save`. From then on, `netguard check` tells you what changed. Phones and tablets that were asleep during the first check will show up later as "new"; once you recognize them, add them with `netguard baseline save --merge`.

### Continuous monitoring

```bash
netguard watch --desktop                    # check every 15 minutes, pop up new alerts
netguard watch -i 1h --webhook https://hooks.slack.com/services/...
netguard history                            # past scans
netguard export scans -f csv -o scans.csv   # history as CSV (or JSON, the default)
netguard export alerts                      # alerts as JSON
```

`watch` prints a short report for every check, but only sends a notification for alerts that weren't there the check before, so an open MySQL port doesn't ping you every 15 minutes. `--notify-level` (default `warning`) sets the minimum severity to notify about.

Email uses SMTP settings from environment variables, so the password never ends up in your shell history:

```bash
export NETGUARD_SMTP_HOST=smtp.gmail.com NETGUARD_SMTP_USER=me@gmail.com
export NETGUARD_SMTP_PASSWORD=...   # for Gmail, an app password
netguard watch --email me@gmail.com
```

To run checks from the OS scheduler instead of keeping `watch` open, use `check --fail-on`, which exits with code 1 when there is an alert at that level. For example, with cron:

```
*/30 * * * * /path/to/NetGuard/.venv/bin/netguard check --desktop --fail-on warning
```

Example output:

```
$ netguard info
=== NETWORK INFORMATION ===
Computer name: my-laptop.lan
Local IP address: 192.168.1.43

$ netguard scan -p 1-1024
Scanning 127.0.0.1: 1024 ports

PORT    STATE     SERVICE
22      open      ssh
80      open      http

Scanned 1024 ports in 0.38s: 2 open, 1022 closed, 0 filtered

$ netguard discover
Discovering devices on 192.168.1.0/24 (254 addresses)

IP              MAC                VENDOR                      HOSTNAME
192.168.1.1     dc:08:da:d2:14:11  ASKEY COMPUTER CORP         router.lan
192.168.1.68    ce:73:6d:1e:05:a7  (randomized MAC)            iphone.lan
192.168.1.91    b4:e2:5b:68:e1:7d  HP Inc.                     printer.lan

Found 3 devices in 8.49s
Saved as scan #1 in /Users/me/.netguard/netguard.db

$ netguard check
Checking 192.168.1.0/24: finding devices, then scanning 27 ports on each

IP              DEVICE                        OPEN PORTS
192.168.1.1     router.lan                    53 (dns), 80 (http), 443 (https)
192.168.1.37    camera.lan                    23 (telnet), 554 (rtsp)

Found 18 devices with 5 open ports in 11.0s
Compared with the baseline from 2026-12-15 14:39.

CRITICAL  New open port 23 (telnet) on 192.168.1.37 (camera.lan, AltoBeam Inc.): unencrypted login; top target of IoT botnets
WARNING   New device on the network: 192.168.1.66 (Apple, Inc., 3c:22:fb:00:00:66)
INFO      Known device not seen: 192.168.1.91 (printer.lan, HP Inc.)

3 alerts: 1 critical, 1 warning, 1 info
Saved as scan #5
```

| Option | Default | Description |
|---|---|---|
| `--host` | `127.0.0.1` | Host name or IP address to scan |
| `-p`, `--ports` | a few common ports | Ports to scan, e.g. `22,80,443` or `1-1024` |
| `--timeout` | `0.5` | Seconds to wait for each port |
| `--workers` | `100` | Number of ports checked at the same time |
| `-a`, `--all` | off | Also list closed and filtered ports |

`netguard discover` options:

| Option | Default | Description |
|---|---|---|
| `-n`, `--network` | the /24 around this computer | Network to sweep, e.g. `192.168.1.0/24` (at most 4096 addresses) |
| `--timeout` | `1.0` | Seconds to wait for each ping reply |
| `--workers` | `64` | Number of hosts pinged at the same time |
| `--db` | `~/.netguard/netguard.db` | Database file (also used by `netguard devices`) |
| `--no-save` | off | Print the results without saving them |

### Web dashboard

```bash
netguard serve                  # then open http://127.0.0.1:8000
```

The dashboard shows every device (online or not, new or in the baseline, with risky ports highlighted), an alert timeline you can filter by severity, and the scan history with each scan's devices. It refreshes itself every 30 seconds, so leave `netguard watch` running in another terminal and the page stays current. The REST API behind it is documented at <http://127.0.0.1:8000/docs>.

`serve` only listens on this computer by default. `--host 0.0.0.0` makes it reachable from other devices, but there is no login, so anyone on the network could see your device list.

`netguard check` and `netguard watch` take `--network`, `--db`, and the same `-p/--ports`, `--timeout`, and `--workers` as `scan` (default ports: 27 common and risky ones), plus the notification options `--desktop`, `--webhook URL`, `--email ADDRESS`, and `--notify-level`. `watch` adds `-i/--interval` (default `15m`) and `--count`.

NetGuard keeps its database and vendor list in `~/.netguard/`; set `NETGUARD_HOME` to use another folder.

## Development

```bash
pytest          # run the Python tests
ruff check .    # lint
ruff format .   # format

cd frontend
npm test        # dashboard tests (Vitest)
npm run dev     # dashboard with hot reload at http://localhost:5173 (needs `netguard serve` running)
```

## Project Structure

```
netguard/
├── pyproject.toml          # package metadata and dependencies
├── src/netguard/
│   ├── api.py              # read-only REST API (FastAPI) + serves the dashboard
│   ├── cli/                # the `netguard` command, one module per command group
│   ├── detector.py         # compare a scan with the baseline, produce alerts
│   ├── discovery.py        # LAN device discovery (ping sweep + ARP cache)
│   ├── export.py           # JSON / CSV export of history
│   ├── host_info.py        # hostname and local IP detection
│   ├── notify.py           # desktop, webhook, and email notifications
│   ├── paths.py            # where NetGuard stores its files
│   ├── port_scanner.py     # TCP port scanning
│   ├── risk.py             # risky services and severity levels
│   ├── storage.py          # SQLite: devices, scans, baseline, alerts
│   └── vendors.py          # MAC address → manufacturer lookup
├── frontend/               # React + TypeScript dashboard (Vite)
├── tests/                  # unit tests
└── docs/                   # roadmap, architecture, case study
```

## Documentation

- [Changelog](CHANGELOG.md): what changed in each version
- [Roadmap](docs/ROADMAP.md): phases and progress
- [Architecture](docs/ARCHITECTURE.md): design, components, and key decisions
- [Case Study](docs/CASE_STUDY.md): the problem, approach, and lessons learned

## License

[MIT](LICENSE)

## Responsible Use

NetGuard is intended **only for networks you own or have explicit permission to test**. Unauthorized scanning may be illegal in your jurisdiction.
