# NetGuard

[![CI](https://github.com/borhanrahimi/NetGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/borhanrahimi/NetGuard/actions/workflows/ci.yml)
[![Python 3.10–3.13](https://img.shields.io/badge/python-3.10%E2%80%933.13-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A lightweight network monitoring and security tool for home and small-office networks, built with Python.

NetGuard's goal is to answer three questions: **What is on my network? What changed? Is anything exposed that shouldn't be?**

![NetGuard dashboard: summary cards and the device list, with risky ports highlighted](docs/images/dashboard-devices.png)

> **Status:** alpha. Usable day to day; see the [roadmap](docs/ROADMAP.md) for what's next.

## Current Features

- Show the computer's hostname and local IP address
- Scan any TCP ports or port ranges on a host (`--ports 1-1024`)
- Classify ports as open, closed, or filtered
- Fast concurrent scanning with a thread pool
- Service name lookup (22 → ssh, 443 → https)
- Discover devices on the local network with IP, MAC, hostname, and manufacturer (no root needed)
- Learn device names and types over mDNS / Bonjour ("Living Room TV", printer, speaker), and give devices your own names
- Keep a separate baseline for each network (home, office), picked automatically
- Recognize phones and laptops whose private (randomized) MAC address changed
- Spot randomized (private) MAC addresses used by phones and laptops
- Save discovered devices and scan history in SQLite
- Save a **baseline** of your normal network and get alerts when it changes: new devices, devices gone, ports opened or closed
- Flag risky services (Telnet, FTP, SMB, RDP, VNC, exposed databases, ...) with info / warning / critical severities
- Keep an alert history
- Detect ARP spoofing (man-in-the-middle): the router's MAC changing, or one device answering for several addresses
- Notice devices online at unusual times, such as the printer at 3 AM
- Accept alerts you intended (like a database you run on purpose) so they stop warning
- Watch the network on a schedule and get notified on the desktop, by webhook (Slack, Discord, ...), or by email
- Browse scan history and export scans, devices, and alerts as JSON or CSV
- Web dashboard (React) and REST API (FastAPI): devices, alert timeline, scan history
- Optional dashboard login, device renaming, and baseline updates
- Docker image with the CLI and the dashboard

## Planned Features

- Charts over time and a phone-friendly layout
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
netguard name 192.168.1.31 "Living room speaker"  # your own name for a device
netguard networks                          # saved networks; 'networks rename 1 Home'
netguard alerts --severity warning         # alert history, with IDs
netguard accept 12 --note "my dev database" # stop alerting about something intended
netguard accepted                          # what you have accepted
netguard unaccept 1                        # alert about it again
```

Typical first run: `netguard check`, look over the devices, then `netguard baseline save --name Home`. From then on, `netguard check` tells you what changed. Phones and tablets that were asleep during the first check will show up later as "new"; once you recognize them, add them with `netguard baseline save --merge`.

### Several networks and device names

Each network gets its own baseline. Check at home, save with `baseline save --name Home`; check at the office, save with `--name Office`. From then on `check` picks the right one by itself. A network is recognized by its address range and its router's MAC address, since many homes use the same 192.168.1.0/24, so a friend's network is not mistaken for yours. If your router's MAC suddenly changes while your own devices are still there, NetGuard still treats it as home, so the ARP spoofing alert below can fire.

Devices that announce themselves over mDNS / Bonjour (printers, TVs, speakers, Apple devices, smart-home gear) show up with their own names and a type. Give any device your own name with `netguard name IP-or-MAC "Name"`; it is used everywhere, including alerts. Phones and laptops that switch to a new private MAC address are recognized by the name they announce, and their baseline entry and name move to the new address.

### Smarter alerts

- **ARP spoofing.** An attacker on your Wi-Fi can pretend to be the router and read everyone's traffic (a man-in-the-middle attack). `check` looks up your router's address and raises a critical alert if it answers with a different MAC than in the baseline, or if one device answers for the router and other addresses too. If you really replaced the router, run `netguard baseline save`. One MAC answering for several other addresses is only a warning, because Wi-Fi range extenders do that normally.
- **Unusual times.** NetGuard learns when each device is online. If the printer has never been seen around 3 AM in checks on at least 3 different nights, and it shows up at 3 AM, you get a warning. Leave `netguard watch` running for a few days for this to work; it only compares with checks that actually ran at that hour.
- **Accepted risks.** Some alerts are about things you did on purpose, like MySQL on your own laptop. Find the alert's ID with `netguard alerts`, then `netguard accept ID --note "why"`. Later checks hide it (and say how many they hid); `netguard unaccept` brings it back. New devices are accepted with `netguard baseline save --merge` instead.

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

The dashboard shows every device (online or not, new or in the baseline, with risky ports highlighted), an alert timeline you can filter by severity, and the scan history with each scan's devices. It refreshes itself every 30 seconds, so leave `netguard watch` running in another terminal and the page stays current. Each section refreshes independently. If a request fails, the dashboard marks saved results as stale and shows their last successful refresh time. Sections without prior results appear as unavailable. Click **Refresh** to retry immediately. The REST API behind it is documented at <http://127.0.0.1:8000/docs>.

![The alert timeline, newest first and most severe first within each check](docs/images/dashboard-alerts.png)

No scans yet? `python scripts/demo_data.py` writes `demo.db`, a made-up home network with a day of history; open it with `netguard serve --db demo.db`. The screenshots above come from it.

Use **Load older** in Alerts or Scan history to browse beyond the first 200 alerts or 100 scans. Counts show loaded rows. Filters apply to those rows.

### Dashboard access

By default, `serve` listens on localhost. Anyone who can reach it can read network data. Device changes are disabled until you configure a password.

To enable login, choose a unique password of at least 16 characters. In zsh or Bash, enter it at the hidden prompt and press Return.

```bash
printf 'Dashboard password: '
read -rs NETGUARD_PASSWORD
export NETGUARD_PASSWORD
netguard serve
```

Open <http://127.0.0.1:8000> and enter that password. **Rename** changes the device name everywhere the CLI uses it. **Trust this device** adds one online device to the latest scan's network baseline. Review the network, IP, MAC and ports before confirming. This action requires a scan with port results and a saved network profile. If the scan changes, refresh and review again.

Use **Log out** to revoke the session. Sessions expire after one hour. Reloading the page requires a new login because the browser keeps the token in memory. To reset the password, restart the server with a new value. Restarting clears all sessions. Ten failed logins in one minute pause sign-ins for everyone until the oldest failure leaves that window.

With a password set, network data requires an `Authorization: Bearer <token>` header. Obtain the token with `POST /api/login` and a JSON body containing `password`. Health, the dashboard shell and API documentation remain public. Keep the server local or use an HTTPS reverse proxy for remote access.

`netguard check` and `netguard watch` take `--network`, `--db`, and the same `-p/--ports`, `--timeout`, and `--workers` as `scan` (default ports: 27 common and risky ones), plus the notification options `--desktop`, `--webhook URL`, `--email ADDRESS`, and `--notify-level`. `watch` adds `-i/--interval` (default `15m`) and `--count`.

NetGuard keeps its database and vendor list in `~/.netguard/`; set `NETGUARD_HOME` to use another folder.

### Docker

The image contains the CLI and the built dashboard, so it needs neither Python nor Node on the host:

```bash
docker build -t netguard .
docker run -d --name netguard -p 127.0.0.1:8000:8000 -v netguard-data:/data netguard
```

For login, export the password as above and add `-e NETGUARD_PASSWORD` before the final `netguard` image name. Recreate the container with the same volume to change the password.

The dashboard is then at <http://127.0.0.1:8000>. The database lives in the `netguard-data` volume, and the container runs as a normal user, not root.

Scanning needs the container to be on your LAN, not on Docker's private network. On Linux, use the host's network:

```bash
docker run --rm --network host -v netguard-data:/data netguard update-vendors
docker run --rm --network host -v netguard-data:/data netguard check
docker run --rm --network host -v netguard-data:/data netguard baseline save
```

On macOS and Windows, Docker runs inside a virtual machine that can't see the LAN's devices, so run the scans with the Python package there and use Docker for the dashboard only (or skip Docker).

## Development

```bash
pytest                # run the Python tests
pytest --cov          # ... with a coverage report (fails under 90%)
ruff check .          # lint
ruff format .         # format

cd frontend
npm test              # dashboard tests (Vitest)
npm run coverage      # ... with a coverage report
npm run lint          # lint (oxlint)
npm run format        # format (Prettier)
npm run dev           # dashboard with hot reload at http://localhost:5173 (needs `netguard serve` running)
```

GitHub Actions runs all of these on every push and pull request: the Python suite on 3.10, 3.11, 3.12, and 3.13, the dashboard checks and build, and a Docker build that starts the container and calls its API.

## Project Structure

```
netguard/
├── pyproject.toml          # package metadata and dependencies
├── Dockerfile              # two-stage image: build the dashboard, then the Python package
├── .github/workflows/      # CI: tests, lint, coverage, Docker build
├── src/netguard/
│   ├── activity.py         # when each device is usually online; unusual times
│   ├── api.py              # REST API (FastAPI) + serves the dashboard
│   ├── cli/                # the `netguard` command, one module per command group
│   ├── detector.py         # compare a scan with the baseline, ARP spoofing, alerts
│   ├── discovery.py        # LAN device discovery (ping sweep + ARP cache)
│   ├── export.py           # JSON / CSV export of history
│   ├── host_info.py        # hostname, local IP, and router address
│   ├── mdns.py             # device names and types over mDNS / Bonjour
│   ├── networks.py         # which saved network (and baseline) a scan belongs to
│   ├── notify.py           # desktop, webhook, and email notifications
│   ├── paths.py            # where NetGuard stores its files
│   ├── port_scanner.py     # TCP port scanning
│   ├── risk.py             # risky services and severity levels
│   ├── storage.py          # SQLite: devices, scans, baseline, alerts
│   └── vendors.py          # MAC address → manufacturer lookup
├── frontend/               # React + TypeScript dashboard (Vite)
├── scripts/demo_data.py    # made-up network for screenshots and trying the dashboard
├── tests/                  # unit tests
└── docs/                   # roadmap, architecture, case study, screenshots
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
