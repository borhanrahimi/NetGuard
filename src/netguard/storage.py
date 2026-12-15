"""Save discovery results in a SQLite database.

Devices are identified by MAC address, because IP addresses change with DHCP.
Every discovery run is also saved as a scan, with the devices seen in it, so
later phases can compare one scan against another.
"""

import ipaddress
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from netguard.discovery import Device
from netguard.paths import data_dir

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac         TEXT PRIMARY KEY,
    ip          TEXT NOT NULL,      -- most recent IP address
    hostname    TEXT,
    vendor      TEXT,
    first_seen  TEXT NOT NULL,      -- ISO 8601 timestamps, UTC
    last_seen   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    network     TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    finished_at TEXT NOT NULL
);

-- Which devices each scan saw. mac is NULL when the MAC could not be read.
CREATE TABLE IF NOT EXISTS scan_devices (
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip          TEXT NOT NULL,
    mac         TEXT REFERENCES devices(mac),
    hostname    TEXT,
    PRIMARY KEY (scan_id, ip)
);
"""


@dataclass
class StoredDevice:
    mac: str
    ip: str
    hostname: str | None
    vendor: str | None
    first_seen: datetime
    last_seen: datetime


@dataclass
class ScanRecord:
    id: int
    network: str
    started_at: datetime
    finished_at: datetime
    device_count: int


def default_db_path() -> Path:
    return data_dir() / "netguard.db"


def connect(path: Path | str) -> sqlite3.Connection:
    """Open (and if needed create) the database."""
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")

    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version > SCHEMA_VERSION:
        conn.close()
        raise RuntimeError(f"database {path} was made by a newer version of NetGuard")
    conn.executescript(SCHEMA)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    return conn


def save_scan(
    conn: sqlite3.Connection,
    network: str,
    devices: Iterable[Device],
    started_at: datetime,
    finished_at: datetime,
) -> int:
    """Save one discovery run and update the known devices. Returns the scan id."""
    seen = finished_at.isoformat()
    with conn:  # one transaction: either everything is saved or nothing is
        cursor = conn.execute(
            "INSERT INTO scans (network, started_at, finished_at) VALUES (?, ?, ?)",
            (network, started_at.isoformat(), finished_at.isoformat()),
        )
        scan_id = cursor.lastrowid
        for device in devices:
            if device.mac:
                # Insert a new device, or update a known one but keep its first_seen.
                # COALESCE keeps the old hostname/vendor if this scan didn't find one.
                conn.execute(
                    """
                    INSERT INTO devices (mac, ip, hostname, vendor, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT (mac) DO UPDATE SET
                        ip = excluded.ip,
                        hostname = COALESCE(excluded.hostname, devices.hostname),
                        vendor = COALESCE(excluded.vendor, devices.vendor),
                        last_seen = excluded.last_seen
                    """,
                    (device.mac, device.ip, device.hostname, device.vendor, seen, seen),
                )
            conn.execute(
                "INSERT INTO scan_devices (scan_id, ip, mac, hostname) VALUES (?, ?, ?, ?)",
                (scan_id, device.ip, device.mac, device.hostname),
            )
    return scan_id


def list_devices(conn: sqlite3.Connection) -> list[StoredDevice]:
    """All devices ever seen, sorted by IP address."""
    rows = conn.execute("SELECT * FROM devices").fetchall()
    devices = [
        StoredDevice(
            mac=row["mac"],
            ip=row["ip"],
            hostname=row["hostname"],
            vendor=row["vendor"],
            first_seen=datetime.fromisoformat(row["first_seen"]),
            last_seen=datetime.fromisoformat(row["last_seen"]),
        )
        for row in rows
    ]
    return sorted(devices, key=lambda d: ipaddress.ip_address(d.ip))


def list_scans(conn: sqlite3.Connection, limit: int = 10) -> list[ScanRecord]:
    """The most recent scans, newest first."""
    rows = conn.execute(
        """
        SELECT scans.*, COUNT(scan_devices.ip) AS device_count
        FROM scans LEFT JOIN scan_devices ON scan_devices.scan_id = scans.id
        GROUP BY scans.id
        ORDER BY scans.id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [
        ScanRecord(
            id=row["id"],
            network=row["network"],
            started_at=datetime.fromisoformat(row["started_at"]),
            finished_at=datetime.fromisoformat(row["finished_at"]),
            device_count=row["device_count"],
        )
        for row in rows
    ]
