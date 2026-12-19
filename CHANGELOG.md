# Changelog

All notable changes to NetGuard. Versions follow the [roadmap](docs/ROADMAP.md) phases.

## [0.8.0] - 2026-12-18

### Added
- mDNS / Bonjour discovery (standard library only): devices' own names ("Living Room TV") and types (printer, media player, speaker, Apple device, smart home, computer). Runs during the ping sweep, so checks take no longer; `--no-mdns` turns it off.
- `netguard name DEVICE "My name"` (and `--clear`): your own device names, shown in the CLI, alerts, and dashboard.
- One baseline per network. A network is recognized by its address range and router MAC, or by its known devices if the router's MAC changed (so ARP spoofing at home is still caught). `baseline save --name Home`, `netguard networks`, `networks rename`, `networks remove`.
- A known device whose private (randomized) MAC changed is recognized by its hostname: an info alert instead of "new device" + "device not seen", and its baseline entry, name, and accepted risks move to the new MAC.
- The router is labeled as such. The dashboard shows device names and types, and the network's name.
- API: `name`, `mdns_name`, `device_type` on devices; `network` in the summary; `GET /api/networks`; `GET /api/baseline?network_id=`.
- Database schema version 4; existing databases (and their baseline) upgrade automatically.

### Changed
- A device's own mDNS hostname is preferred over the router's name for it.
- Hostnames from the network are cleaned of control characters before they are shown.
- Device exports include `name`, `mdns_name`, and `device_type`.

## [0.7.0] - 2026-12-18

### Added
- ARP spoofing detection: a critical alert when the router answers with a different MAC than in the baseline, or when one MAC answers for the router and other addresses; a warning when one MAC answers for several other addresses.
- The router's address is read from the OS routing table (macOS, Linux, Windows).
- Accepted risks: `netguard accept ID` stops an alert about something intended (such as a port you opened), `netguard accepted` lists them, `netguard unaccept ID` undoes it. `check` says how many accepted alerts it hid.
- Unusual activity: a warning when a known device is online at an hour when earlier checks, on at least 3 days, never saw it.
- Database schema version 3 (`accepted_risks`); existing databases upgrade automatically.

### Changed
- `netguard alerts` shows each alert's ID.

## [0.6.0] - 2026-12-17

### Added
- GitHub Actions CI: lint, format check, and tests on Python 3.10 – 3.13; dashboard lint, format check, tests, and build; Docker build with a smoke test.
- Test coverage reports for Python (`pytest --cov`, fails under 90%) and the dashboard (`npm run coverage`).
- Dashboard linting with oxlint and formatting with Prettier.
- Docker image: the CLI and the dashboard, running as a non-root user with data in a volume.
- `scripts/demo_data.py`: a made-up network for screenshots and trying the dashboard.
- Dashboard screenshots in the README; tests for `netguard serve`.

### Fixed
- The dashboard's tab bar was a `<nav>` element with `role="tablist"`, which overrides the element's own meaning for screen readers; it is now a `<div>`.

## [0.5.0] - 2026-12-16

### Added
- Web dashboard (React + TypeScript): device list, alert timeline, scan history.
- Read-only REST API (FastAPI) with OpenAPI docs at `/docs`.
- `netguard serve`, listening on localhost only by default.
- MIT license, package metadata, and this changelog.

### Changed
- `netguard alerts` and the API list the newest scan first, and within a scan the most severe alert first.
- The command-line code is split into a `netguard.cli` package with one module per command group.

## [0.4.0] - 2026-12-16

### Added
- `netguard watch` runs checks on a schedule; `check --fail-on` gives cron-friendly exit codes.
- Desktop, webhook, and email notifications, each alert sent once instead of every check.
- `netguard history` and `netguard export` (JSON / CSV).
- Checks on a different network than the baseline's skip the comparison.

## [0.3.0] - 2026-12-15

### Added
- Baseline of known devices and open ports (`netguard baseline save`, `--merge`).
- `netguard check`: alerts for new devices, devices offline, ports opened or closed.
- Risky service rules with info / warning / critical severities, and alert history.
- Database schema migrations.

## [0.2.0] - 2026-12-15

### Added
- LAN device discovery without root (ping sweep + ARP cache), with hostnames.
- MAC vendor lookup from the IEEE list; randomized MAC detection.
- SQLite storage of devices and scans (`netguard discover`, `netguard devices`).

## [0.1.0] - 2026-10-27

### Added
- Installable package with the `netguard` command (`info`, `scan`).
- Port ranges, open / closed / filtered states, concurrent scanning, service names.
- Unit tests and linting.
