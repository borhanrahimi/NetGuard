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
    API["REST API (planned)"] --> Scanner
    Scanner --> Discovery["Device Discovery"]
    Scanner --> Ports["Port Scanner"]
    Discovery --> Storage[(SQLite)]
    Ports --> Storage
    Storage --> Detector["Change Detector"]
    Detector --> Risk["Risk Rules"]
    Detector --> Alerts["Alerts"]
    Alerts --> Notify["Notifications: desktop / webhook / email"]
    Storage --> Export["Export: JSON / CSV"]
    API --> Dashboard["React Dashboard (planned)"]
```

## Components

| Module | Responsibility | Status |
|---|---|---|
| `host_info` | Hostname and local IP detection | Done |
| `port_scanner` | Concurrent TCP connect scan; reports open / closed / filtered and service names | Done |
| `discovery` | Find devices on the LAN: ping sweep, then read the OS ARP cache; reverse DNS for hostnames | Done |
| `vendors` | MAC → manufacturer from the IEEE OUI list; detects randomized MACs | Done |
| `storage` | Persist devices and scans in SQLite (baselines in Phase 3) | Done |
| `detector` | Compare a scan against the baseline and emit alerts with severities (pure functions, no I/O) | Done |
| `risk` | Table of risky ports with a severity and a plain-language reason | Done |
| `notify` | Desktop (osascript / notify-send), webhook (JSON POST), and email (SMTP + STARTTLS) notifiers | Done |
| `export` | History as JSON or CSV | Done |
| `cli` | `info`, `scan`, `discover`, `devices`, `check`, `watch`, `baseline`, `alerts`, `history`, `export`, `update-vendors` (argparse) | Done |
| `api` + dashboard | FastAPI backend and React frontend | Planned |

### Design rule: scanning returns data, it does not print

Every scanner returns structured results (dataclasses). Only the presentation layer (CLI, API) formats output. This keeps the core logic testable and lets the same results feed the terminal, the database, and the dashboard.

## Data model

Data lives in `~/.netguard/` (override with `NETGUARD_HOME`). The schema version is stored in SQLite's `PRAGMA user_version`; `storage.MIGRATIONS` upgrades older databases in place, each step in one transaction, so saved history is never lost.

```mermaid
erDiagram
    SCAN ||--o{ SCAN_DEVICE : saw
    SCAN ||--o{ SCAN_PORT : found
    SCAN ||--o{ ALERT : raised
    DEVICE ||--o{ SCAN_DEVICE : "seen as"
    BASELINE_DEVICE ||--o{ BASELINE_PORT : "normally has"
    DEVICE {
        string mac PK
        string ip "latest"
        string hostname
        string vendor
        datetime first_seen
        datetime last_seen
    }
    SCAN {
        int id PK
        string network
        datetime started_at
        datetime finished_at
        string checked_ports "NULL for discovery-only"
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
        string mac PK
        string ip
        string checked_ports
        datetime added_at
    }
    BASELINE_PORT {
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
```

## Change detection

`netguard check` runs discovery, scans the same ports on every device with one shared thread pool, saves the scan, and passes it to `detector.compare(baseline, hosts)`:

| Change | Severity |
|---|---|
| New open port that is a risky service | critical |
| Risky service open (even if already in the baseline) | per rule: warning or critical |
| New device (MAC not in the baseline) | warning |
| New open port (not risky) | warning |
| Port closed, or known device not seen | info |

A port only counts as opened or closed if it was checked both in the baseline and in the current scan, so changing `--ports` never causes false alerts. Without a baseline, only risky services are reported.

Devices are identified by **MAC address** rather than IP, because IPs change with DHCP. Devices whose MAC can't be read are still recorded in the scan, but not tracked as devices.

If the network being checked is not the one the baseline was saved from (a laptop on another Wi-Fi), the baseline is skipped and only risky services are reported.

## Continuous monitoring

`netguard watch` calls the same `run_check` as `check` in a loop with `time.sleep(interval)` between runs. Errors in one run (for example, Wi-Fi briefly down) are printed and the loop carries on; Ctrl+C stops it cleanly.

Notifications go through `notify.notify(notifiers, alerts, …)`. Each notifier has a `send(notification)` method and raises `NotifyError` on failure, so one broken channel never stops the others. Between runs, `watch` remembers the alerts of the previous check by `(kind, mac or ip, port)` and only sends ones that are new, so a persistent alert notifies once, and again only if it goes away and comes back.

## Key decisions

| Decision | Choice | Reason |
|---|---|---|
| Language | Python | Strong networking ecosystem (`socket`, `scapy`), fast to iterate |
| Port scan method | TCP connect scan | Works without root privileges; reliable |
| Device discovery | Ping sweep + OS ARP cache | No root needed (unlike crafting raw ARP packets with `scapy`); pinging fills the ARP cache, which also reveals hosts that ignore ping |
| Vendor lookup | IEEE OUI CSV, downloaded on demand | Complete and authoritative; keeps the package small and dependency-free |
| Baseline | Its own tables, saved from a chosen scan | The user decides what "normal" is; `--merge` adds devices without dropping ones that happen to be off |
| Detector | Pure function over plain dataclasses | Every rule is unit-testable without a database or network |
| Scheduling | Built-in `watch` loop, plus exit codes for cron | Works the same on every OS with nothing to install; cron/launchd users still get a clean hook |
| Notifications | Standard library only (`subprocess`, `urllib`, `smtplib`) | No dependencies; a webhook covers Slack, Discord, ntfy, and custom tools |
| Secrets | SMTP password from environment variables | Never typed on the command line, so never in shell history or `ps` output |
| Storage | SQLite | Zero setup, single file, sufficient for one network |
| Concurrency | Thread pool | Network I/O–bound workload; simple and effective |
| CLI parsing | `argparse` | Standard library, no extra dependency; subcommands built in |
| Service names | Built-in table, then the OS services database | Same answer on every OS for common ports, still covers the rest |
| API | FastAPI | Typed, auto-generated docs, async-ready |

Larger decisions can be recorded as ADRs in `docs/adr/` as the project grows.

## Security & ethics

NetGuard is intended **only for networks you own or are authorized to test**. Scanning networks without permission may be illegal. The tool performs non-intrusive TCP connect scans and does not attempt exploitation.

Data from the network (such as hostnames) is treated as untrusted: desktop notifications pass it to `osascript` as arguments rather than inside the script, and CSV exports prefix cells that start with `=`, `+`, `-`, or `@` so spreadsheets don't run them as formulas.
