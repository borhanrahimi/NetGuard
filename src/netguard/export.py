"""Export saved history as JSON or CSV, for spreadsheets, scripts, or backups."""

import csv
import io
import json
import sqlite3

from netguard import storage

KINDS = ("scans", "devices", "alerts")
FORMATS = ("json", "csv")

# Spreadsheets run cells starting with these as formulas. Hostnames come from the
# network, so a device named "=HYPERLINK(...)" must not become a live formula.
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def scan_records(conn: sqlite3.Connection) -> list[dict]:
    """Every scan, oldest first, with the devices it saw and their open ports."""
    records = []
    for scan in reversed(storage.list_scans(conn, limit=-1)):
        records.append(
            {
                "id": scan.id,
                "network": scan.network,
                "started_at": scan.started_at.isoformat(),
                "finished_at": scan.finished_at.isoformat(),
                "checked_ports": scan.checked_ports,
                "alert_count": scan.alert_count,
                "devices": [
                    {
                        "ip": host.ip,
                        "mac": host.mac,
                        "hostname": host.hostname,
                        "vendor": host.vendor,
                        "open_ports": sorted(host.open_ports),
                    }
                    for host in storage.load_scan_hosts(conn, scan.id)
                ],
            }
        )
    return records


def device_records(conn: sqlite3.Connection) -> list[dict]:
    return [
        {
            "mac": d.mac,
            "ip": d.ip,
            "name": d.alias,
            "mdns_name": d.mdns_name,
            "hostname": d.hostname,
            "vendor": d.vendor,
            "device_type": d.device_type,
            "first_seen": d.first_seen.isoformat(),
            "last_seen": d.last_seen.isoformat(),
        }
        for d in storage.list_devices(conn)
    ]


def alert_records(conn: sqlite3.Connection) -> list[dict]:
    """Every alert, oldest scan first."""
    return [
        {
            "id": item.id,
            "scan_id": item.scan_id,
            "created_at": item.created_at.isoformat(),
            "severity": item.alert.severity.value,
            "kind": item.alert.kind.value,
            "ip": item.alert.ip,
            "mac": item.alert.mac,
            "port": item.alert.port,
            "message": item.alert.message,
        }
        for item in sorted(storage.list_alerts(conn, limit=-1), key=lambda a: a.id)
    ]


def flatten_scans(records: list[dict]) -> list[dict]:
    """CSV has no nesting: one row per device per scan (or one row for an empty scan)."""
    rows = []
    for scan in records:
        base = {
            "scan_id": scan["id"],
            "network": scan["network"],
            "started_at": scan["started_at"],
            "finished_at": scan["finished_at"],
        }
        empty = {"ip": None, "mac": None, "hostname": None, "vendor": None, "open_ports": None}
        for device in scan["devices"] or [empty]:
            ports = device["open_ports"]
            rows.append({**base, **device, "open_ports": " ".join(map(str, ports or []))})
    return rows


def safe_cell(value):
    if isinstance(value, str) and value.startswith(FORMULA_START):
        return "'" + value
    return value


def export(conn: sqlite3.Connection, kind: str, fmt: str) -> str:
    """Return the whole export as text."""
    if kind not in KINDS:
        raise ValueError(f"unknown export kind: {kind!r}")
    if fmt not in FORMATS:
        raise ValueError(f"unknown export format: {fmt!r}")

    records = {"scans": scan_records, "devices": device_records, "alerts": alert_records}[kind](
        conn
    )
    if fmt == "json":
        return json.dumps(records, indent=2) + "\n"

    rows = flatten_scans(records) if kind == "scans" else records
    if not rows:
        return ""
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows({key: safe_cell(value) for key, value in row.items()} for row in rows)
    return output.getvalue()
