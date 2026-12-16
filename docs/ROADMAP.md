# Roadmap

NetGuard is built in phases. Each phase ends with something usable, tested, and documented.

**Status legend:** ✅ Done · 🚧 In progress · ⏳ Planned

## Phase 0 — Prototype ✅

- [x] Detect hostname and local IP address
- [x] Check a fixed list of TCP ports on localhost

## Phase 1 — Solid foundation ✅

Goal: turn the prototype into a well-structured, testable Python package.

- [x] Package layout (`src/netguard/`) with `pyproject.toml` and a `netguard` command
- [x] Scanners return structured data (dataclasses); only the CLI prints
- [x] CLI with subcommands (`netguard info`, `netguard scan`)
- [x] Configurable target host and port ranges (`--host`, `--ports 1-1024`)
- [x] Report three port states: **open**, **closed**, **filtered**
- [x] Concurrent scanning with a thread pool
- [x] Service name lookup (22 → ssh, 443 → https)
- [x] Unit tests with `pytest`, linting with `ruff`

## Phase 2 — Device discovery ✅

Goal: know what is on the local network.

- [x] Discover devices on the LAN (concurrent ping sweep + OS ARP cache, no root needed)
- [x] Record IP, MAC address, hostname (reverse DNS), and hardware vendor (IEEE OUI list)
- [x] Detect randomized / private MAC addresses
- [x] Persist scans and devices in SQLite (`netguard discover`, `netguard devices`)

## Phase 3 — Change detection ✅

Goal: the core security feature. Alert when the network deviates from normal.

- [x] Save a **baseline** of known devices and their open ports (`netguard baseline save`, `--merge`)
- [x] Detect new / unknown devices joining the network
- [x] Detect newly opened or closed ports
- [x] Detect devices going offline
- [x] Flag risky services (Telnet, FTP, SMB, RDP, VNC, ADB, Docker API, exposed databases)
- [x] Severity levels for alerts (info / warning / critical), saved as alert history
- [x] `netguard check`: discover + port scan + compare in one command
- [x] Upgrade existing databases in place (schema migrations)

## Phase 4 — Continuous monitoring ✅

- [x] Scheduled scans (`netguard watch --interval 15m`; `check --fail-on` exit codes for cron)
- [x] Notifications (desktop, email, or webhook), each alert sent once instead of every check
- [x] Scan history and export (`netguard history`, `netguard export … --format json|csv`)
- [x] Skip baseline comparison when checking a different network than the baseline's

## Phase 5 — Dashboard ✅

- [x] REST API with FastAPI (read-only, typed responses, OpenAPI docs at `/docs`)
- [x] React dashboard: device list, alert timeline, scan history
- [x] `netguard serve`, listening on localhost only by default
- [x] Dashboard tests with Vitest and Testing Library

## Phase 6 — Production polish ⏳

- [ ] CI with GitHub Actions (tests + lint on every push)
- [ ] Docker image
- [ ] Demo screenshots / GIF in the README
- [ ] Finalize the [case study](CASE_STUDY.md)
