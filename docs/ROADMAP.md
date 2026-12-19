# Roadmap

NetGuard is built in phases. Each phase ends with something usable, tested, and documented.

**Status legend:** ✅ Done · 🚧 In progress · ⏳ Planned

## Next release plan

The four dashboard milestones are complete. See the [setup instructions](../README.md#dashboard-access) to enable login and writes.

### 1. Make refresh reliable ✅

Each dashboard section refreshes independently. A failed request leaves the
other sections usable, and late responses cannot overwrite a newer refresh.

- [x] Add a Vitest case where alerts fail while a newer summary succeeds.
      Show the new summary, retain the last alerts with a stale label and last
      successful refresh time, and clear the warning on recovery.
- [x] Ignore late results from superseded requests. Test a slow automatic
      refresh finishing after a manual refresh and verify the newer data stays visible.

### 2. Make older history accessible ✅

`frontend/src/api.ts` displays pages of 200 alerts and 100 scans. Tab badges count the
returned rows. At 15-minute intervals, 100 scans cover barely a day.

- [x] Add optional cursor pagination to the list routes in `src/netguard/api.py`
      and their storage queries. Preserve existing response bodies and severity filters.
- [x] Label counts as loaded rows and add “Load older” to both views. Test with
      201 alerts and 101 scans. Insert a record between pages and verify every
      original row appears once and refresh preserves the user's place.

### 3. Add login ✅

- [x] Document local and Docker setup, first login, credential reset and logout.
      Keep the health check usable by CI and document which reads require login.
- [x] Add server-side session checks and CSRF protection. Test missing, expired
      and revoked sessions and cookie-only requests before enabling any writes.

### 4. Ship rename first, then trust ✅

- [x] Reuse CLI naming logic. Verify a rename survives reload and appears in
      the CLI. Test invalid names and rejected writes leave SQLite unchanged.
- [x] Preview the selected network and exact baseline changes before confirmation.
      Reject stale selections if the network changes. Test with two networks and
      verify only the intended baseline changes, even after a repeated click.

After these milestones, finish Phase 9 with keyboard and 360px mobile checks,
then charts using full-period aggregates. Verify daily totals against stored
history beyond the first page. Re-estimate Phases 10 and 11 after this release.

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

## Phase 6 — Production polish ✅

- [x] CI with GitHub Actions (tests + lint on every push and pull request)
- [x] Test on every supported Python version (3.10 – 3.13)
- [x] Lint and format the dashboard code in CI (oxlint / Prettier)
- [x] Test coverage reports (`pytest --cov` with a 90% floor, `npm run coverage`)
- [x] Docker image (two-stage build, non-root user, smoke-tested in CI)
- [x] Demo screenshots in the README, made from a made-up network (`scripts/demo_data.py`)
- [x] Finalize the [case study](CASE_STUDY.md)

## Phase 7 — Smarter alerts ✅

Goal: catch real attacks, and stop repeating alerts the user has already accepted.

- [x] Detect ARP spoofing (possible man-in-the-middle): the router's MAC address changes, or one MAC claims several IPs
- [x] "Accepted risks" list: mark a specific alert (e.g. MySQL on my laptop) as known so it stops warning (`netguard accept ID`, `accepted`, `unaccept`)
- [x] Learn when each device is usually online and flag unusual activity (e.g. the printer at 3 AM)

## Phase 8 — Better device identity ✅

Goal: fewer "Unknown device" rows and fewer false "new device" alerts.

- [x] Discover device names and types over mDNS / Bonjour (printers, TVs, speakers), with no extra packages
- [x] Let users give devices their own names (`netguard name 192.168.1.31 "Living room speaker"`)
- [x] Recognize a known device whose randomized MAC address changed (match by its own mDNS hostname)
- [x] Separate baselines for several networks (home, office), recognized by address range + router MAC (`netguard networks`)

## Phase 9 — Dashboard actions 🚧

Manage devices and network baselines from the browser.

- [x] Login for the dashboard (required before any action that changes data)
- [x] "Trust this device" button to add a device to the baseline
- [x] Rename devices from the dashboard
- [ ] Charts over time: devices online and alerts per day
- [ ] Phone-friendly layout

## Phase 10 — Deeper security checks ⏳

Goal: not just which ports are open, but whether what runs on them is safe.

- [ ] Identify the software and version behind open ports (service banners)
- [ ] Warn about outdated software with known vulnerabilities (CVE lookup)
- [ ] Detect devices that opened ports on the router to the internet (UPnP)
- [ ] Warn about HTTPS certificates that are expired, about to expire, or self-signed
- [ ] Weekly summary report by email

## Phase 11 — Easy install ⏳

- [ ] Publish on PyPI (`pipx install netguard`)
- [ ] Run as a background service that starts with the computer (launchd / systemd)
