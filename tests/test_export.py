import csv
import io
import json
from datetime import datetime, timezone

import pytest

from netguard.detector import Alert, AlertKind
from netguard.discovery import Device
from netguard.export import export, safe_cell
from netguard.port_scanner import PortResult, PortState
from netguard.risk import Severity
from netguard.storage import connect, save_alerts, save_scan

T1 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
ROUTER = Device("192.168.1.1", "dc:08:da:d2:14:11", "router.lan", "ASKEY COMPUTER CORP")
HOSTILE = Device("192.168.1.66", "3c:22:fb:00:00:66", '=HYPERLINK("http://evil")', None)


@pytest.fixture
def conn():
    connection = connect(":memory:")
    scan_id = save_scan(
        connection,
        "192.168.1.0/24",
        [ROUTER, HOSTILE],
        T1,
        T1,
        [22, 80],
        {ROUTER.ip: [PortResult(22, PortState.OPEN), PortResult(80, PortState.OPEN)]},
    )
    save_scan(connection, "192.168.1.0/24", [], T1, T1)  # an empty discovery scan
    save_alerts(
        connection,
        scan_id,
        [Alert(Severity.WARNING, AlertKind.NEW_DEVICE, "new device", HOSTILE.ip, HOSTILE.mac)],
        T1,
    )
    yield connection
    connection.close()


def read_csv(text: str) -> list[dict]:
    return list(csv.DictReader(io.StringIO(text)))


def test_scans_json(conn):
    scans = json.loads(export(conn, "scans", "json"))

    assert [s["id"] for s in scans] == [1, 2]  # oldest first
    first = scans[0]
    assert first["checked_ports"] == [22, 80]
    assert first["alert_count"] == 1
    assert first["finished_at"] == "2026-12-01T10:00:00+00:00"
    assert first["devices"][0] == {
        "ip": "192.168.1.1",
        "mac": "dc:08:da:d2:14:11",
        "hostname": "router.lan",
        "vendor": "ASKEY COMPUTER CORP",
        "open_ports": [22, 80],
    }
    assert scans[1]["checked_ports"] is None
    assert scans[1]["devices"] == []


def test_scans_csv_one_row_per_device(conn):
    rows = read_csv(export(conn, "scans", "csv"))

    assert [(r["scan_id"], r["ip"]) for r in rows] == [
        ("1", "192.168.1.1"),
        ("1", "192.168.1.66"),
        ("2", ""),  # an empty scan still gets a row
    ]
    assert rows[0]["open_ports"] == "22 80"


def test_csv_neutralizes_formulas(conn):
    rows = read_csv(export(conn, "scans", "csv"))
    assert rows[1]["hostname"] == '\'=HYPERLINK("http://evil")'

    # JSON is data, not a spreadsheet, so it is left exactly as found.
    scans = json.loads(export(conn, "scans", "json"))
    assert scans[0]["devices"][1]["hostname"] == HOSTILE.hostname


def test_devices(conn):
    devices = json.loads(export(conn, "devices", "json"))
    assert [d["mac"] for d in devices] == [ROUTER.mac, HOSTILE.mac]
    assert read_csv(export(conn, "devices", "csv"))[0]["first_seen"] == T1.isoformat()


def test_alerts(conn):
    [alert] = json.loads(export(conn, "alerts", "json"))
    assert alert["severity"] == "warning"
    assert alert["kind"] == "new_device"
    assert alert["scan_id"] == 1
    assert read_csv(export(conn, "alerts", "csv"))[0]["message"] == "new device"


def test_empty_database():
    empty = connect(":memory:")
    assert json.loads(export(empty, "alerts", "json")) == []
    assert export(empty, "alerts", "csv") == ""
    empty.close()


def test_unknown_kind_or_format(conn):
    with pytest.raises(ValueError):
        export(conn, "passwords", "json")
    with pytest.raises(ValueError):
        export(conn, "scans", "xml")


@pytest.mark.parametrize(
    "value, expected",
    [
        ("=1+1", "'=1+1"),
        ("+1", "'+1"),
        ("-1", "'-1"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("ok", "ok"),
        (5, 5),
    ],
)
def test_safe_cell(value, expected):
    assert safe_cell(value) == expected
