# Changelog

All notable changes to NetGuard. Versions follow the [roadmap](docs/ROADMAP.md) phases.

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
