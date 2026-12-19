# Architecture

This document describes how NetGuard is designed and why. Components marked *(planned)* are not yet implemented — see the [roadmap](ROADMAP.md).

## Goals

- **Defensive by design** — monitor networks the user owns; detect unexpected changes.
- **Simple to run** — a single Python package, no external services required.
- **Modular** — scanning, storage, detection, and presentation are independent so each can be tested and replaced on its own.

## High-level overview

```mermaid
flowchart LR
    CLI[CLI] --> Scanner
    Scanner --> Discovery["Device Discovery"]
    Scanner --> Ports["Port Scanner"]
    Discovery --> Storage[(SQLite)]
    Ports --> Storage
    Storage --> Detector["Change Detector"]
    Detector --> Risk["Risk Rules"]
    Detector --> Alerts["Alerts"]
    Alerts --> Notify["Notifications: desktop / webhook / email"]
    Storage --> Export["Export: JSON / CSV"]
    Storage <--> API["REST API (FastAPI)"]
    API --> Dashboard["React Dashboard"]
```

## Components

| Module | Responsibility | Status |
|---|---|---|
| `host_info` | Hostname, local IP, and the default gateway (router) from the OS routing table | Done |
| `port_scanner` | Concurrent TCP connect scan; reports open / closed / filtered and service names | Done |
| `discovery` | Find devices on the LAN: ping sweep, then read the OS ARP cache; reverse DNS for hostnames | Done |
| `vendors` | MAC → manufacturer from the IEEE OUI list; detects randomized MACs | Done |
| `mdns` | mDNS / DNS-SD client (standard library): asks for service types, then their instances; parses DNS messages; device names and types | Done |
| `networks` | Recognize which saved network a scan belongs to: address range + router MAC, or known devices (pure function) | Done |
| `storage` | Persist devices and scans in SQLite (baselines in Phase 3) | Done |
| `detector` | Compare a scan against the baseline and emit alerts with severities; ARP spoofing signs; which alerts an accepted risk covers (pure functions, no I/O) | Done |
| `activity` | Learn when each device is usually online and flag unusual times (pure functions, no I/O) | Done |
| `risk` | Table of risky ports with a severity and a plain-language reason | Done |
| `notify` | Desktop (osascript / notify-send), webhook (JSON POST), and email (SMTP + STARTTLS) notifiers | Done |
| `export` | History as JSON or CSV | Done |
| `cli/` | The `netguard` command (argparse). One module per command group: `scanning` (info, scan, discover, devices, update-vendors), `monitoring` (check, watch, alerts, history, export), `baseline`, `risks` (accept, accepted, unaccept), `identity` (name, networks), `web` (serve); each registers its own subcommands | Done |
| `api` | FastAPI app over the database; serves the built dashboard | Done |
| `frontend/` | React + TypeScript dashboard (Vite), built into `src/netguard/web/dist` | Done |

## Build and delivery

- **CI** (`.github/workflows/ci.yml`): ruff lint and format checks plus `pytest --cov` on Python 3.10 – 3.13; oxlint, Prettier, Vitest with coverage, and a production build for the dashboard; a Docker build that starts the container and checks `/api/health`, `/api/summary`, and the dashboard page.
- **Docker** (`Dockerfile`): stage one builds the dashboard with Node; stage two installs the Python package with the built files inside, runs as a non-root user, and keeps data in `/data` (`NETGUARD_HOME`). Scanning needs `--network host` on Linux.

### Design rule: scanning returns data, it does not print

Every scanner returns structured results (dataclasses). Only the presentation layer (CLI, API) formats output. This keeps the core logic testable and lets the same results feed the terminal, the database, and the dashboard.

## Data model

Data lives in `~/.netguard/` (override with `NETGUARD_HOME`). The schema version is stored in SQLite's `PRAGMA user_version`; `storage.MIGRATIONS` upgrades older databases in place, each step in one transaction, so saved history is never lost.

```mermaid
erDiagram
    SCAN ||--o{ SCAN_DEVICE : saw
    SCAN ||--o{ SCAN_PORT : found
    SCAN ||--o{ ALERT : raised
    DEVICE ||--o{ ACCEPTED_RISK : "is allowed"
    DEVICE ||--o{ SCAN_DEVICE : "seen as"
    NETWORK ||--o{ SCAN : "recognized in"
    NETWORK ||--o{ BASELINE_DEVICE : "normally has"
    BASELINE_DEVICE ||--o{ BASELINE_PORT : "normally has"
    DEVICE {
        string mac PK
        string ip "latest"
        string hostname
        string vendor
        string alias "name the user gave it"
        string mdns_name "name it announces"
        string device_type
        datetime first_seen
        datetime last_seen
    }
    NETWORK {
        int id PK
        string name
        string cidr
        string gateway_mac "router when baseline saved"
    }
    SCAN {
        int id PK
        string network
        datetime started_at
        datetime finished_at
        string checked_ports "NULL for discovery-only"
        string gateway "router IP"
        int network_id FK
    }
    SCAN_DEVICE {
        int scan_id FK
        string ip
        string mac FK "NULL if unknown"
        string hostname
    }
    SCAN_PORT {
        int scan_id FK
        string ip
        int port "open ports only"
        string service
    }
    BASELINE_DEVICE {
        int network_id PK
        string mac PK
        string ip
        string checked_ports
        datetime added_at
    }
    BASELINE_PORT {
        int network_id FK
        string mac FK
        int port
    }
    ALERT {
        int id PK
        int scan_id FK
        string severity
        string kind
        string message
        string ip
        int port
    }
    ACCEPTED_RISK {
        int id PK
        string scope "port / shared_mac / unusual_time"
        string mac
        int port "only for scope port"
        string note
        datetime accepted_at
    }
```

## Change detection

`netguard check` runs discovery, scans the same ports on every device with one shared thread pool, and passes the result to `detector.compare(baseline, hosts, gateway)` and `activity.unusual_time_alerts(history, hosts, now)`. Accepted risks are removed, and the scan and its alerts are saved together:

| Change | Severity |
|---|---|
| The router's IP answers with a different MAC than in the baseline | critical |
| One MAC answers for the router's IP and other addresses | critical |
| New open port that is a risky service | critical |
| Risky service open (even if already in the baseline) | per rule: warning or critical |
| New device (MAC not in the baseline) | warning |
| New open port (not risky) | warning |
| One MAC answers for several addresses (not the router) | warning |
| Known device online at an hour when it has never been seen | warning |
| Port closed, or known device not seen | info |

A port only counts as opened or closed if it was checked both in the baseline and in the current scan, so changing `--ports` never causes false alerts. Without a baseline, only risky services are reported.

Devices are identified by **MAC address** rather than IP, because IPs change with DHCP. Devices whose MAC can't be read are still recorded in the scan, but not tracked as devices.

### Networks

Each network has its own baseline. `networks.recognize` picks the saved network for a scan: same address range and same router MAC; otherwise, same range and at least one of its baseline devices present (not counting the router). Matching on the range alone would confuse every home on 192.168.1.0/24; matching on the router MAC alone would make ARP spoofing look like a new network instead of raising the alarm. A network that isn't recognized gets no baseline comparison, only risky-service and shared-MAC checks, until the user saves one. Saving a baseline records the router's MAC it saw.

### Device identity

`mdns.browse` sends DNS-SD queries from an ordinary port, so devices reply by unicast ("legacy unicast", RFC 6762 §6.7) and NetGuard never needs port 5353. It runs in a background thread during the ping sweep. Names come only from services where people choose them (AirPlay, Cast, printers, ...), never IDs or UUIDs, and are stripped of control characters; they are only displayed.

A device's announced mDNS hostname is preferred over the router's DNS name, because routers often number theirs (`iphone-761.lan`) per MAC, while the device's own name stays the same. `detector.match_rotated_macs` uses it: a new randomized MAC matches a missing randomized baseline MAC with the same hostname, if that hostname is unique on both sides. The check then moves the baseline entry, custom name, and accepted risks to the new MAC.

### ARP spoofing

ARP has no authentication, so any device can claim "192.168.1.1 is at my MAC" and receive the traffic meant for the router. The ARP cache that discovery already reads shows two traces of this: the router's IP mapping to a MAC other than the baseline's, and one MAC mapping to several IPs (the attacker's own address plus the one it impersonates). The router's IP comes from the OS routing table (`route -n get default`, `/proc/net/route`, `route print`) and is only used if it lies inside the network being checked. Wi-Fi range extenders legitimately answer for their clients with one MAC, so a shared MAC is only critical when it includes the router.

### Unusual times

`activity.unusual_time_alerts` compares the current hour (local time, ±1 hour) with the last 30 days of scans of this network. A device is flagged only if checks ran in that window on at least 3 different days, it was seen in none of them, and it has been seen at least 5 times overall. Requiring checks at that hour avoids the obvious trap: if NetGuard only ever runs in the daytime, nothing is "unusual" at night. Once a device is seen in a window, that window is normal for it.

### Accepted risks

`netguard accept ID` stores what an alert is about as a *scope*: `port` (a device + port, covering both "risky service" and "port opened"), `shared_mac`, or `unusual_time`. `detector.acceptance_key` maps an alert to its scope, and `check` drops matching alerts before saving them, so accepted risks disappear from the CLI, notifications, and the dashboard alike. New devices are accepted by adding them to the baseline instead, and a changed router MAC can never be accepted.

## Continuous monitoring

`netguard watch` calls the same `run_check` as `check` in a loop with `time.sleep(interval)` between runs. Errors in one run (for example, Wi-Fi briefly down) are printed and the loop carries on; Ctrl+C stops it cleanly.

Notifications go through `notify.notify(notifiers, alerts, …)`. Each notifier has a `send(notification)` method and raises `NotifyError` on failure, so one broken channel never stops the others. Between runs, `watch` remembers the alerts of the previous check by `(kind, mac or ip, port)` and only sends ones that are new, so a persistent alert notifies once, and again only if it goes away and comes back.

## Web API and dashboard

`netguard serve` runs `api.create_app(db_path)` with uvicorn. Authenticated writes use SQLite transactions for renames and baseline additions. Scanning stays in `check` and `watch`, which write to the same SQLite file. The dashboard polls every 30 seconds, so a running `watch` shows up on its own.

| Endpoint | Returns |
|---|---|
| `GET /api/summary` | Latest scan, device and baseline counts, open ports, alert counts of the latest check |
| `GET /api/devices` | Every device ever seen, with online / in-baseline flags and open ports from its latest port check |
| `GET /api/alerts?limit=&severity=&after=` | Recent alerts, newest scan first |
| `GET /api/scans?limit=&before=` | Scan history |
| `GET /api/scans/{id}` | One scan with its devices, open ports, and alerts |
| `GET /api/baseline?network_id=` | The known-good devices and their ports (default: the latest scan's network) |
| `GET /api/networks` | Saved networks with their router MAC and baseline size |
| `POST /api/login`, `POST /api/logout` | Issue or revoke an in-memory bearer session |
| `POST /api/devices/{mac}/rename` | Set a device alias |
| `POST /api/devices/{mac}/trust` | Verify the latest scan and merge one host into its network baseline |
| `GET /api/health` | Liveness check |

Pass the last scan ID as `before` or the last alert ID as `after`. Alerts sort by descending scan ID and ascending alert ID within each scan. Both cursors exclude the previous page’s last row.

Each port in a response carries its service name and risk level, so the dashboard can highlight risky ports without repeating the risk rules. Each request opens its own SQLite connection; FastAPI may open it in one worker thread and use it in another, so the API connects with `check_same_thread=False` (safe because a connection is never shared between requests).

The React app (`frontend/`) has no router or state library: one `App` component loads the four endpoints in parallel and passes the data to `SummaryCards`, `DevicesTable`, `AlertsTimeline`, and `ScansTable`. `npm run build` writes static files into the Python package, and FastAPI serves them at `/`. During development, `npm run dev` proxies `/api` to a running `netguard serve`.

## Key decisions

| Decision | Choice | Reason |
|---|---|---|
| Language | Python | Strong networking ecosystem (`socket`, `scapy`), fast to iterate |
| Port scan method | TCP connect scan | Works without root privileges; reliable |
| Device discovery | Ping sweep + OS ARP cache | No root needed (unlike crafting raw ARP packets with `scapy`); pinging fills the ARP cache, which also reveals hosts that ignore ping |
| Vendor lookup | IEEE OUI CSV, downloaded on demand | Complete and authoritative; keeps the package small and dependency-free |
| Baseline | Its own tables, saved from a chosen scan | The user decides what "normal" is; `--merge` adds devices without dropping ones that happen to be off |
| Detector | Pure function over plain dataclasses | Every rule is unit-testable without a database or network |
| ARP spoofing detection | From the ARP cache discovery already reads | No root or packet capture needed; catches the attack while it is active during a check |
| Unusual-time rule | Compare only with checks that ran at that hour | Avoids flagging everything at hours NetGuard never runs; learns from new sightings automatically |
| Accepting alerts | By alert ID, stored as a scope (device + port, ...) | The user picks from what they see; one entry keeps covering future checks |
| mDNS | Own small client on the standard library | Keeps the CLI dependency-free; only queries and parsing are needed, not publishing |
| Network identity | Address range + router MAC, falling back to known devices | Tells same-range networks apart without hiding ARP spoofing at home |
| Rotated MACs | Match by the device's own hostname, only if unique; still alert (info) | Hostnames can be spoofed, so a match is never silent |
| Scheduling | Built-in `watch` loop, plus exit codes for cron | Works the same on every OS with nothing to install; cron/launchd users still get a clean hook |
| Notifications | Standard library only (`subprocess`, `urllib`, `smtplib`) | No dependencies; a webhook covers Slack, Discord, ntfy, and custom tools |
| Secrets | SMTP password from environment variables | Never typed on the command line, so never in shell history or `ps` output |
| Storage | SQLite | Zero setup, single file, sufficient for one network |
| Concurrency | Thread pool | Network I/O–bound workload; simple and effective |
| CLI parsing | `argparse` | Standard library, no extra dependency; subcommands built in |
| Service names | Built-in table, then the OS services database | Same answer on every OS for common ports, still covers the rest |
| API | FastAPI | Without a password only reads are available. With a password, data routes require an explicit bearer header. The server accepts no session cookies. |
| Web extras | `pip install ".[web]"` | The CLI keeps zero dependencies; only the dashboard needs FastAPI and uvicorn |
| Dashboard | React + TypeScript + Vite, served by FastAPI | One process and one port; types mirror the API models |
| Binding | `127.0.0.1` by default | Network data is public unless a password is configured. `--host 0.0.0.0` prints a warning |

Larger decisions can be recorded as ADRs in `docs/adr/` as the project grows.

## Security & ethics

NetGuard is intended **only for networks you own or are authorized to test**. Scanning networks without permission may be illegal. The tool performs non-intrusive TCP connect scans and does not attempt exploitation.

Data from the network (such as hostnames) is treated as untrusted: desktop notifications pass it to `osascript` as arguments rather than inside the script, and CSV exports prefix cells that start with `=`, `+`, `-`, or `@` so spreadsheets don't run them as formulas.
