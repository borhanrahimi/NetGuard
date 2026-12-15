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

## Planned Features

- Baseline the network and detect changes (new devices, newly opened ports)
- Flag risky exposed services
- Scan history and continuous monitoring
- Web dashboard (FastAPI + React)

## Getting Started

Requires Python 3.10+.

```bash
git clone https://github.com/borhanrahimi/NetGuard.git
cd NetGuard
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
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

NetGuard keeps its database and vendor list in `~/.netguard/`; set `NETGUARD_HOME` to use another folder.

## Development

```bash
pytest          # run the tests
ruff check .    # lint
ruff format .   # format
```

## Project Structure

```
netguard/
├── pyproject.toml          # package metadata and dependencies
├── src/netguard/
│   ├── cli.py              # command-line entry point
│   ├── discovery.py        # LAN device discovery (ping sweep + ARP cache)
│   ├── host_info.py        # hostname and local IP detection
│   ├── paths.py            # where NetGuard stores its files
│   ├── port_scanner.py     # TCP port scanning
│   ├── storage.py          # SQLite persistence for devices and scans
│   └── vendors.py          # MAC address → manufacturer lookup
├── tests/                  # unit tests
└── docs/                   # roadmap, architecture, case study
```

## Documentation

- [Roadmap](docs/ROADMAP.md): phases and progress
- [Architecture](docs/ARCHITECTURE.md): design, components, and key decisions
- [Case Study](docs/CASE_STUDY.md): the problem, approach, and lessons learned

## Responsible Use

NetGuard is intended **only for networks you own or have explicit permission to test**. Unauthorized scanning may be illegal in your jurisdiction.
