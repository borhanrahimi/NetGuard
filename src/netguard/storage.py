"""Save discovery results, port scans, the baseline, and alerts in SQLite.

Devices are identified by MAC address, because IP addresses change with DHCP.
Every run is saved as a scan, with the devices it saw and their open ports, so
any scan can be compared with the baseline.
"""

import ipaddress
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from netguard.activity import Presence
from netguard.detector import Alert, AlertKind, Host
from netguard.discovery import Device, normalize_mac
from netguard.networks import NetworkProfile
from netguard.paths import data_dir
from netguard.port_scanner import PortResult, PortState
from netguard.risk import Severity

# Each entry upgrades the database by one version; MIGRATIONS[0] creates version 1.
# The current version is kept in SQLite's built-in `PRAGMA user_version`. Existing
# databases are upgraded in place, so saved history is never lost.
MIGRATIONS = [
    # Version 1 (Phase 2): devices and discovery scans.
    """
    CREATE TABLE devices (
        mac         TEXT PRIMARY KEY,
        ip          TEXT NOT NULL,      -- most recent IP address
        hostname    TEXT,
        vendor      TEXT,
        first_seen  TEXT NOT NULL,      -- ISO 8601 timestamps, UTC
        last_seen   TEXT NOT NULL
    );

    CREATE TABLE scans (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        network     TEXT NOT NULL,
        started_at  TEXT NOT NULL,
        finished_at TEXT NOT NULL
    );

    -- Which devices each scan saw. mac is NULL when the MAC could not be read.
    CREATE TABLE scan_devices (
        scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        ip          TEXT NOT NULL,
        mac         TEXT REFERENCES devices(mac),
        hostname    TEXT,
        PRIMARY KEY (scan_id, ip)
    );
    """,
    # Version 2 (Phase 3): open ports, the baseline, and alerts.
    """
    -- Comma-separated ports this scan checked; NULL if it did not check ports.
    ALTER TABLE scans ADD COLUMN checked_ports TEXT;

    CREATE TABLE scan_ports (
        scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        ip          TEXT NOT NULL,
        port        INTEGER NOT NULL,
        service     TEXT,
        PRIMARY KEY (scan_id, ip, port)
    );

    CREATE TABLE baseline_devices (
        mac           TEXT PRIMARY KEY,
        ip            TEXT NOT NULL,
        hostname      TEXT,
        vendor        TEXT,
        checked_ports TEXT NOT NULL,    -- comma-separated, may be empty
        added_at      TEXT NOT NULL,
        scan_id       INTEGER REFERENCES scans(id)
    );

    CREATE TABLE baseline_ports (
        mac         TEXT NOT NULL REFERENCES baseline_devices(mac) ON DELETE CASCADE,
        port        INTEGER NOT NULL,
        PRIMARY KEY (mac, port)
    );

    CREATE TABLE alerts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        created_at  TEXT NOT NULL,
        severity    TEXT NOT NULL,
        kind        TEXT NOT NULL,
        message     TEXT NOT NULL,
        ip          TEXT NOT NULL,
        mac         TEXT,
        port        INTEGER
    );
    """,
    # Version 3 (Phase 7): alerts the user has accepted as known and intended.
    """
    CREATE TABLE accepted_risks (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        scope       TEXT NOT NULL,      -- 'port', 'shared_mac', or 'unusual_time'
        mac         TEXT NOT NULL,
        port        INTEGER,            -- only for scope 'port'
        note        TEXT,
        accepted_at TEXT NOT NULL
    );
    -- NULLs never conflict in a UNIQUE index, so compare ports as -1 instead.
    CREATE UNIQUE INDEX accepted_risks_unique ON accepted_risks (scope, mac, IFNULL(port, -1));
    """,
    # Version 4 (Phase 8): device names and types, and one baseline per network.
    """
    ALTER TABLE devices ADD COLUMN alias TEXT;          -- the name the user gave it
    ALTER TABLE devices ADD COLUMN mdns_name TEXT;      -- the name it announces (Bonjour)
    ALTER TABLE devices ADD COLUMN device_type TEXT;    -- e.g. "printer", "router"

    CREATE TABLE networks (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT NOT NULL,
        cidr        TEXT NOT NULL,
        gateway_mac TEXT,               -- the router's MAC when the baseline was saved
        created_at  TEXT NOT NULL
    );

    ALTER TABLE scans ADD COLUMN gateway TEXT;          -- the router's IP during the scan
    ALTER TABLE scans ADD COLUMN network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL;

    -- The existing baseline becomes the baseline of the network it was saved on.
    INSERT INTO networks (name, cidr, created_at)
    SELECT scans.network, scans.network, MIN(baseline_devices.added_at)
    FROM baseline_devices JOIN scans ON scans.id = baseline_devices.scan_id
    GROUP BY scans.network;
    INSERT INTO networks (name, cidr, created_at)  -- saved without a scan: keep, unmatched
    SELECT 'Baseline', 'unknown', MIN(added_at) FROM baseline_devices
    WHERE scan_id IS NULL HAVING COUNT(*) > 0;
    UPDATE scans SET network_id = (SELECT id FROM networks WHERE cidr = scans.network);

    -- SQLite can't change a primary key, so the baseline tables are rebuilt.
    CREATE TABLE baseline_devices_v4 (
        network_id    INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
        mac           TEXT NOT NULL,
        ip            TEXT NOT NULL,
        hostname      TEXT,
        vendor        TEXT,
        checked_ports TEXT NOT NULL,
        added_at      TEXT NOT NULL,
        scan_id       INTEGER REFERENCES scans(id),
        PRIMARY KEY (network_id, mac)
    );
    INSERT INTO baseline_devices_v4
    SELECT
        COALESCE(
            (SELECT network_id FROM scans WHERE scans.id = old.scan_id),
            (SELECT id FROM networks WHERE cidr = 'unknown')
        ),
        old.mac, old.ip, old.hostname, old.vendor, old.checked_ports, old.added_at, old.scan_id
    FROM baseline_devices AS old;
    CREATE TABLE baseline_ports_copy AS
        SELECT b.network_id, p.mac, p.port
        FROM baseline_ports AS p JOIN baseline_devices_v4 AS b ON b.mac = p.mac;
    DROP TABLE baseline_ports;
    DROP TABLE baseline_devices;
    ALTER TABLE baseline_devices_v4 RENAME TO baseline_devices;

    CREATE TABLE baseline_ports (
        network_id  INTEGER NOT NULL,
        mac         TEXT NOT NULL,
        port        INTEGER NOT NULL,
        PRIMARY KEY (network_id, mac, port),
        FOREIGN KEY (network_id, mac)
            REFERENCES baseline_devices(network_id, mac) ON DELETE CASCADE
    );
    INSERT INTO baseline_ports SELECT network_id, mac, port FROM baseline_ports_copy;
    DROP TABLE baseline_ports_copy;
    """,
]

SCHEMA_VERSION = len(MIGRATIONS)


@dataclass
class StoredDevice:
    mac: str
    ip: str
    hostname: str | None
    vendor: str | None
    first_seen: datetime
    last_seen: datetime
    alias: str | None = None
    mdns_name: str | None = None
    device_type: str | None = None

    @property
    def name(self) -> str | None:
        """The name to show: the user's own, else the one the device announces."""
        return self.alias or self.mdns_name


@dataclass
class ScanRecord:
    id: int
    network: str
    started_at: datetime
    finished_at: datetime
    device_count: int
    checked_ports: list[int] | None  # None for discovery-only scans
    alert_count: int = 0
    gateway: str | None = None  # the router's IP during the scan
    network_id: int | None = None  # the saved network it was recognized as


@dataclass
class StoredAlert:
    id: int
    scan_id: int
    created_at: datetime
    alert: Alert


@dataclass
class AcceptedRisk:
    id: int
    scope: str  # 'port', 'shared_mac', or 'unusual_time'
    mac: str
    port: int | None
    note: str | None
    accepted_at: datetime
    # The device as last seen, for display; None if it was never saved.
    ip: str | None = None
    name: str | None = None

    @property
    def key(self) -> tuple[str, str, int | None]:
        """Matches detector.acceptance_key of the alerts this covers."""
        return (self.scope, self.mac, self.port)


def default_db_path() -> Path:
    return data_dir() / "netguard.db"


def connect(path: Path | str, check_same_thread: bool = True) -> sqlite3.Connection:
    """Open (and if needed create or upgrade) the database.

    check_same_thread=False lets a connection move between threads, as long as only
    one thread uses it at a time (the web API opens it in one worker thread and
    uses it in another).
    """
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=check_same_thread)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")

    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version > SCHEMA_VERSION:
        conn.close()
        raise RuntimeError(f"database {path} was made by a newer version of NetGuard")
    for number, migration in enumerate(MIGRATIONS[version:], start=version + 1):
        # BEGIN ... COMMIT makes each upgrade all-or-nothing.
        try:
            conn.executescript(f"BEGIN; {migration}; PRAGMA user_version = {number}; COMMIT;")
        except sqlite3.Error:
            conn.rollback()
            conn.close()
            raise
    return conn


def join_ports(ports: Iterable[int]) -> str:
    return ",".join(str(port) for port in sorted(ports))


def split_ports(text: str | None) -> list[int]:
    return [int(port) for port in text.split(",")] if text else []


# --- Scans -------------------------------------------------------------------


def save_scan(
    conn: sqlite3.Connection,
    network: str,
    devices: Iterable[Device],
    started_at: datetime,
    finished_at: datetime,
    checked_ports: list[int] | None = None,
    port_results: dict[str, list[PortResult]] | None = None,
    gateway: str | None = None,
    network_id: int | None = None,
) -> int:
    """Save one run and update the known devices. Returns the scan id.

    checked_ports and port_results (IP -> results) are given when the run also
    scanned ports; only open ports are stored.
    """
    seen = finished_at.isoformat()
    with conn:  # one transaction: either everything is saved or nothing is
        cursor = conn.execute(
            "INSERT INTO scans (network, started_at, finished_at, checked_ports, gateway,"
            " network_id) VALUES (?, ?, ?, ?, ?, ?)",
            (
                network,
                started_at.isoformat(),
                finished_at.isoformat(),
                None if checked_ports is None else join_ports(checked_ports),
                gateway,
                network_id,
            ),
        )
        scan_id = cursor.lastrowid
        for device in devices:
            if device.mac:
                # Insert a new device, or update a known one but keep its first_seen.
                # COALESCE keeps the old hostname/vendor if this scan didn't find one.
                conn.execute(
                    """
                    INSERT INTO devices
                        (mac, ip, hostname, vendor, mdns_name, device_type, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (mac) DO UPDATE SET
                        ip = excluded.ip,
                        hostname = COALESCE(excluded.hostname, devices.hostname),
                        vendor = COALESCE(excluded.vendor, devices.vendor),
                        mdns_name = COALESCE(excluded.mdns_name, devices.mdns_name),
                        device_type = COALESCE(excluded.device_type, devices.device_type),
                        last_seen = excluded.last_seen
                    """,
                    (
                        device.mac,
                        device.ip,
                        device.hostname,
                        device.vendor,
                        device.mdns_name,
                        device.device_type,
                        seen,
                        seen,
                    ),
                )
            conn.execute(
                "INSERT INTO scan_devices (scan_id, ip, mac, hostname) VALUES (?, ?, ?, ?)",
                (scan_id, device.ip, device.mac, device.hostname),
            )
        for ip, results in (port_results or {}).items():
            conn.executemany(
                "INSERT INTO scan_ports (scan_id, ip, port, service) VALUES (?, ?, ?, ?)",
                [(scan_id, ip, r.port, r.service) for r in results if r.state == PortState.OPEN],
            )
    return scan_id


def list_devices(conn: sqlite3.Connection) -> list[StoredDevice]:
    """All devices ever seen, sorted by IP address."""
    rows = conn.execute("SELECT * FROM devices").fetchall()
    devices = [stored_device(row) for row in rows]
    return sorted(devices, key=lambda d: ipaddress.ip_address(d.ip))


def stored_device(row: sqlite3.Row) -> StoredDevice:
    return StoredDevice(
        mac=row["mac"],
        ip=row["ip"],
        hostname=row["hostname"],
        vendor=row["vendor"],
        first_seen=datetime.fromisoformat(row["first_seen"]),
        last_seen=datetime.fromisoformat(row["last_seen"]),
        alias=row["alias"],
        mdns_name=row["mdns_name"],
        device_type=row["device_type"],
    )


def find_device(conn: sqlite3.Connection, ip_or_mac: str) -> StoredDevice | None:
    """A device by MAC address, or by IP address (the device seen there most recently)."""
    try:
        ipaddress.ip_address(ip_or_mac)
    except ValueError:
        row = conn.execute(
            "SELECT * FROM devices WHERE mac = ?", (normalize_mac(ip_or_mac),)
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT * FROM devices WHERE ip = ? ORDER BY last_seen DESC LIMIT 1", (ip_or_mac,)
        ).fetchone()
    return stored_device(row) if row else None


def set_alias(conn: sqlite3.Connection, mac: str, alias: str | None) -> None:
    """Give a device its own name, or remove it with None."""
    with conn:
        conn.execute("UPDATE devices SET alias = ? WHERE mac = ?", (alias, mac))


SCAN_QUERY = """
    SELECT scans.*, COUNT(scan_devices.ip) AS device_count,
        (SELECT COUNT(*) FROM alerts WHERE alerts.scan_id = scans.id) AS alert_count
    FROM scans LEFT JOIN scan_devices ON scan_devices.scan_id = scans.id
    WHERE {where}
    GROUP BY scans.id
    ORDER BY scans.id DESC
    LIMIT ?
"""


def list_scans(
    conn: sqlite3.Connection, limit: int = 10, before: int | None = None
) -> list[ScanRecord]:
    """The most recent scans, newest first. limit=-1 returns all of them."""
    if before is not None:
        return fetch_scans(conn, "scans.id < ?", (before,), limit)
    return fetch_scans(conn, "1 = 1", (), limit)


def get_scan(conn: sqlite3.Connection, scan_id: int) -> ScanRecord | None:
    scans = fetch_scans(conn, "scans.id = ?", (scan_id,), 1)
    return scans[0] if scans else None


def fetch_scans(
    conn: sqlite3.Connection, where: str, params: tuple, limit: int
) -> list[ScanRecord]:
    rows = conn.execute(SCAN_QUERY.format(where=where), (*params, limit)).fetchall()
    return [
        ScanRecord(
            id=row["id"],
            network=row["network"],
            started_at=datetime.fromisoformat(row["started_at"]),
            finished_at=datetime.fromisoformat(row["finished_at"]),
            device_count=row["device_count"],
            alert_count=row["alert_count"],
            gateway=row["gateway"],
            network_id=row["network_id"],
            checked_ports=None
            if row["checked_ports"] is None
            else split_ports(row["checked_ports"]),
        )
        for row in rows
    ]


def load_scan_hosts(conn: sqlite3.Connection, scan_id: int) -> list[Host]:
    """The devices a scan saw, with their open ports, sorted by IP address."""
    scan = conn.execute("SELECT checked_ports FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan is None:
        raise ValueError(f"no scan with id {scan_id}")
    checked = set(split_ports(scan["checked_ports"]))

    rows = conn.execute(
        """
        SELECT scan_devices.ip, scan_devices.mac, scan_devices.hostname, devices.vendor,
            COALESCE(devices.alias, devices.mdns_name) AS name
        FROM scan_devices LEFT JOIN devices ON devices.mac = scan_devices.mac
        WHERE scan_devices.scan_id = ?
        """,
        (scan_id,),
    ).fetchall()
    hosts = {
        row["ip"]: Host(
            ip=row["ip"],
            mac=row["mac"],
            hostname=row["hostname"],
            vendor=row["vendor"],
            checked_ports=set(checked),
            name=row["name"],
        )
        for row in rows
    }
    for row in conn.execute("SELECT ip, port FROM scan_ports WHERE scan_id = ?", (scan_id,)):
        if row["ip"] in hosts:
            hosts[row["ip"]].open_ports.add(row["port"])
    return sorted(hosts.values(), key=lambda h: ipaddress.ip_address(h.ip))


def latest_open_ports(conn: sqlite3.Connection) -> dict[str, list[int]]:
    """MAC -> open ports from the newest port-checking scan that saw each device.

    Devices that were never port-checked are missing from the result.
    """
    rows = conn.execute(
        """
        WITH latest AS (
            SELECT scan_devices.mac, MAX(scan_devices.scan_id) AS scan_id
            FROM scan_devices JOIN scans ON scans.id = scan_devices.scan_id
            WHERE scans.checked_ports IS NOT NULL AND scan_devices.mac IS NOT NULL
            GROUP BY scan_devices.mac
        )
        SELECT latest.mac, scan_ports.port
        FROM latest
        JOIN scan_devices
            ON scan_devices.scan_id = latest.scan_id AND scan_devices.mac = latest.mac
        LEFT JOIN scan_ports
            ON scan_ports.scan_id = latest.scan_id AND scan_ports.ip = scan_devices.ip
        """
    ).fetchall()
    ports: dict[str, list[int]] = {}
    for row in rows:
        ports.setdefault(row["mac"], [])
        if row["port"] is not None:
            ports[row["mac"]].append(row["port"])
    return {mac: sorted(found) for mac, found in ports.items()}


def presence_history(conn: sqlite3.Connection, network: str, since: datetime) -> list[Presence]:
    """Every scan of this network since a time, oldest first, with the MACs it saw."""
    rows = conn.execute(
        """
        SELECT scans.id, scans.finished_at, scan_devices.mac
        FROM scans LEFT JOIN scan_devices ON scan_devices.scan_id = scans.id
        WHERE scans.network = ? AND scans.finished_at >= ?
        ORDER BY scans.id
        """,
        (network, since.isoformat()),
    ).fetchall()
    scans: dict[int, Presence] = {}
    for row in rows:
        presence = scans.setdefault(row["id"], Presence(datetime.fromisoformat(row["finished_at"])))
        if row["mac"]:
            presence.macs.add(row["mac"])
    return list(scans.values())


# --- Networks ----------------------------------------------------------------


def list_networks(conn: sqlite3.Connection) -> list[NetworkProfile]:
    rows = conn.execute(
        """
        SELECT networks.*, COUNT(baseline_devices.mac) AS baseline_devices
        FROM networks LEFT JOIN baseline_devices ON baseline_devices.network_id = networks.id
        GROUP BY networks.id ORDER BY networks.id
        """
    ).fetchall()
    return [
        NetworkProfile(
            id=row["id"],
            name=row["name"],
            cidr=row["cidr"],
            gateway_mac=row["gateway_mac"],
            created_at=datetime.fromisoformat(row["created_at"]),
            baseline_devices=row["baseline_devices"],
        )
        for row in rows
    ]


def get_network(conn: sqlite3.Connection, network_id: int) -> NetworkProfile | None:
    return next((n for n in list_networks(conn) if n.id == network_id), None)


def create_network(
    conn: sqlite3.Connection,
    name: str,
    cidr: str,
    gateway_mac: str | None,
    created_at: datetime,
) -> int:
    with conn:
        cursor = conn.execute(
            "INSERT INTO networks (name, cidr, gateway_mac, created_at) VALUES (?, ?, ?, ?)",
            (name, cidr, gateway_mac, created_at.isoformat()),
        )
    return cursor.lastrowid


def update_network(
    conn: sqlite3.Connection,
    network_id: int,
    name: str | None = None,
    gateway_mac: str | None = None,
) -> None:
    """Change a network's name and/or router MAC; None leaves a value as it is."""
    with conn:
        conn.execute(
            "UPDATE networks SET name = COALESCE(?, name), gateway_mac = COALESCE(?, gateway_mac)"
            " WHERE id = ?",
            (name, gateway_mac, network_id),
        )


def remove_network(conn: sqlite3.Connection, network_id: int) -> bool:
    """Forget a network and its baseline (scans are kept). False if there was none."""
    with conn:
        cursor = conn.execute("DELETE FROM networks WHERE id = ?", (network_id,))
    return cursor.rowcount > 0


def set_scan_network(conn: sqlite3.Connection, scan_id: int, network_id: int) -> None:
    with conn:
        conn.execute("UPDATE scans SET network_id = ? WHERE id = ?", (network_id, scan_id))


# --- Baseline ----------------------------------------------------------------


def save_baseline(
    conn: sqlite3.Connection,
    network_id: int,
    hosts: Iterable[Host],
    added_at: datetime,
    scan_id: int | None = None,
    merge: bool = False,
) -> int:
    """Make these hosts the known-good state of a network. Returns how many were saved.

    With merge=False the network's old baseline is replaced; with merge=True these
    hosts are added or updated and every other known device is kept.
    Hosts without a MAC address are skipped: they can't be recognized later.
    """
    count = 0
    with conn:
        if not merge:
            conn.execute("DELETE FROM baseline_devices WHERE network_id = ?", (network_id,))
        for host in hosts:
            if not host.mac:
                continue
            conn.execute(
                """
                INSERT INTO baseline_devices
                    (network_id, mac, ip, hostname, vendor, checked_ports, added_at, scan_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (network_id, mac) DO UPDATE SET
                    ip = excluded.ip,
                    hostname = excluded.hostname,
                    vendor = excluded.vendor,
                    checked_ports = excluded.checked_ports,
                    added_at = excluded.added_at,
                    scan_id = excluded.scan_id
                """,
                (
                    network_id,
                    host.mac,
                    host.ip,
                    host.hostname,
                    host.vendor,
                    join_ports(host.checked_ports),
                    added_at.isoformat(),
                    scan_id,
                ),
            )
            conn.execute(
                "DELETE FROM baseline_ports WHERE network_id = ? AND mac = ?",
                (network_id, host.mac),
            )
            conn.executemany(
                "INSERT INTO baseline_ports (network_id, mac, port) VALUES (?, ?, ?)",
                [(network_id, host.mac, port) for port in sorted(host.open_ports)],
            )
            count += 1
    return count


def load_baseline(conn: sqlite3.Connection, network_id: int) -> dict[str, Host] | None:
    """A network's baseline as MAC -> Host, or None if it has none."""
    rows = conn.execute(
        """
        SELECT baseline_devices.*, COALESCE(devices.alias, devices.mdns_name) AS name
        FROM baseline_devices LEFT JOIN devices ON devices.mac = baseline_devices.mac
        WHERE baseline_devices.network_id = ?
        """,
        (network_id,),
    ).fetchall()
    if not rows:
        return None
    baseline = {
        row["mac"]: Host(
            ip=row["ip"],
            mac=row["mac"],
            hostname=row["hostname"],
            vendor=row["vendor"],
            checked_ports=set(split_ports(row["checked_ports"])),
            name=row["name"],
        )
        for row in rows
    }
    ports = conn.execute("SELECT mac, port FROM baseline_ports WHERE network_id = ?", (network_id,))
    for row in ports:
        baseline[row["mac"]].open_ports.add(row["port"])
    return baseline


def baseline_macs(conn: sqlite3.Connection) -> dict[int, set[str]]:
    """Network id -> the MACs in its baseline, for recognizing networks."""
    macs: dict[int, set[str]] = {}
    for row in conn.execute("SELECT network_id, mac FROM baseline_devices"):
        macs.setdefault(row["network_id"], set()).add(row["mac"])
    return macs


def baseline_saved_at(conn: sqlite3.Connection, network_id: int) -> datetime | None:
    """When a network's baseline was last changed."""
    value = conn.execute(
        "SELECT MAX(added_at) FROM baseline_devices WHERE network_id = ?", (network_id,)
    ).fetchone()[0]
    return datetime.fromisoformat(value) if value else None


def move_device_identity(conn: sqlite3.Connection, network_id: int, old: str, new: str) -> None:
    """A known device now uses a new MAC: move its baseline entry, name, and accepted risks."""
    with conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO baseline_devices
                (network_id, mac, ip, hostname, vendor, checked_ports, added_at, scan_id)
            SELECT network_id, ?, ip, hostname, vendor, checked_ports, added_at, scan_id
            FROM baseline_devices WHERE network_id = ? AND mac = ?
            """,
            (new, network_id, old),
        )
        conn.execute(
            "UPDATE OR IGNORE baseline_ports SET mac = ? WHERE network_id = ? AND mac = ?",
            (new, network_id, old),
        )
        conn.execute(
            "DELETE FROM baseline_devices WHERE network_id = ? AND mac = ?", (network_id, old)
        )
        conn.execute(
            """
            UPDATE devices SET alias = (SELECT alias FROM devices WHERE mac = ?)
            WHERE mac = ? AND alias IS NULL
            """,
            (old, new),
        )
        conn.execute("UPDATE OR IGNORE accepted_risks SET mac = ? WHERE mac = ?", (new, old))


# --- Alerts ------------------------------------------------------------------


def save_alerts(
    conn: sqlite3.Connection, scan_id: int, alerts: Iterable[Alert], created_at: datetime
) -> None:
    with conn:
        conn.executemany(
            """
            INSERT INTO alerts (scan_id, created_at, severity, kind, message, ip, mac, port)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    scan_id,
                    created_at.isoformat(),
                    a.severity.value,
                    a.kind.value,
                    a.message,
                    a.ip,
                    a.mac,
                    a.port,
                )
                for a in alerts
            ],
        )


def list_alerts(
    conn: sqlite3.Connection,
    limit: int = 20,
    min_severity: Severity = Severity.INFO,
    scan_id: int | None = None,
    after: tuple[int, int] | None = None,
) -> list[StoredAlert]:
    """The most recent alerts at or above a severity (limit=-1: all).

    Newest scan first; within a scan, in the order they were raised (most severe
    first, as the detector sorts them). With scan_id, only that scan's alerts.
    """
    allowed = [s.value for s in Severity if s.rank >= min_severity.rank]
    placeholders = ",".join("?" * len(allowed))
    where = f"severity IN ({placeholders})"
    params: list = list(allowed)
    if after is not None:
        where += " AND (scan_id < ? OR (scan_id = ? AND id > ?))"
        params.extend([after[0], after[0], after[1]])
    if scan_id is not None:
        where += " AND scan_id = ?"
        params.append(scan_id)
    rows = conn.execute(
        f"SELECT * FROM alerts WHERE {where} ORDER BY scan_id DESC, id ASC LIMIT ?",
        (*params, limit),
    ).fetchall()
    return [stored_alert(row) for row in rows]


def get_alert(conn: sqlite3.Connection, alert_id: int) -> StoredAlert | None:
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    return stored_alert(row) if row else None


def stored_alert(row: sqlite3.Row) -> StoredAlert:
    return StoredAlert(
        id=row["id"],
        scan_id=row["scan_id"],
        created_at=datetime.fromisoformat(row["created_at"]),
        alert=Alert(
            severity=Severity(row["severity"]),
            kind=AlertKind(row["kind"]),
            message=row["message"],
            ip=row["ip"],
            mac=row["mac"],
            port=row["port"],
        ),
    )


# --- Accepted risks ----------------------------------------------------------


def accept_risk(
    conn: sqlite3.Connection,
    key: tuple[str, str, int | None],
    accepted_at: datetime,
    note: str | None = None,
) -> int | None:
    """Accept a risk, keyed as detector.acceptance_key. Returns its id, or None if it
    was already accepted."""
    scope, mac, port = key
    with conn:
        cursor = conn.execute(
            "INSERT OR IGNORE INTO accepted_risks (scope, mac, port, note, accepted_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (scope, mac, port, note, accepted_at.isoformat()),
        )
    return cursor.lastrowid if cursor.rowcount else None


def list_accepted_risks(conn: sqlite3.Connection) -> list[AcceptedRisk]:
    rows = conn.execute(
        """
        SELECT accepted_risks.*, devices.ip AS device_ip,
            COALESCE(devices.hostname, devices.vendor) AS device_name
        FROM accepted_risks LEFT JOIN devices ON devices.mac = accepted_risks.mac
        ORDER BY accepted_risks.id
        """
    ).fetchall()
    return [
        AcceptedRisk(
            id=row["id"],
            scope=row["scope"],
            mac=row["mac"],
            port=row["port"],
            note=row["note"],
            accepted_at=datetime.fromisoformat(row["accepted_at"]),
            ip=row["device_ip"],
            name=row["device_name"],
        )
        for row in rows
    ]


def remove_accepted_risk(conn: sqlite3.Connection, risk_id: int) -> bool:
    """Returns False if there was no accepted risk with that id."""
    with conn:
        cursor = conn.execute("DELETE FROM accepted_risks WHERE id = ?", (risk_id,))
    return cursor.rowcount > 0
