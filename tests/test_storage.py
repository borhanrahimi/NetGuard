import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from netguard import storage
from netguard.discovery import Device
from netguard.storage import connect, list_devices, list_scans, save_scan

T1 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
T2 = T1 + timedelta(days=1)

ROUTER = Device("192.168.1.1", "dc:08:da:d2:14:11", "router.lan", "ASKEY COMPUTER CORP")
PRINTER = Device("192.168.1.91", "b4:e2:5b:68:e1:7d", "printer.lan", "HP Inc.")
NO_MAC = Device("192.168.1.43")


@pytest.fixture
def conn():
    connection = connect(":memory:")
    yield connection
    connection.close()


def test_save_and_list(conn):
    scan_id = save_scan(conn, "192.168.1.0/24", [PRINTER, ROUTER], T1, T1)

    assert scan_id == 1
    devices = list_devices(conn)
    assert [d.mac for d in devices] == [ROUTER.mac, PRINTER.mac]  # sorted by IP
    assert devices[0].hostname == "router.lan"
    assert devices[0].vendor == "ASKEY COMPUTER CORP"
    assert devices[0].first_seen == devices[0].last_seen == T1


def test_second_scan_updates_device_but_keeps_first_seen(conn):
    save_scan(conn, "192.168.1.0/24", [PRINTER], T1, T1)
    moved = Device("192.168.1.92", PRINTER.mac, hostname=None, vendor="HP Inc.")
    save_scan(conn, "192.168.1.0/24", [moved], T2, T2)

    [device] = list_devices(conn)
    assert device.ip == "192.168.1.92"  # DHCP gave it a new IP
    assert device.hostname == "printer.lan"  # not erased by a scan that found no name
    assert device.first_seen == T1
    assert device.last_seen == T2


def test_device_without_mac_is_only_kept_in_the_scan(conn):
    save_scan(conn, "192.168.1.0/24", [ROUTER, NO_MAC], T1, T1)

    assert [d.mac for d in list_devices(conn)] == [ROUTER.mac]
    assert list_scans(conn)[0].device_count == 2


def test_list_scans_newest_first(conn):
    save_scan(conn, "192.168.1.0/24", [ROUTER, PRINTER], T1, T1 + timedelta(seconds=8))
    save_scan(conn, "10.0.0.0/24", [], T2, T2)

    scans = list_scans(conn)
    assert [(s.id, s.network, s.device_count) for s in scans] == [
        (2, "10.0.0.0/24", 0),
        (1, "192.168.1.0/24", 2),
    ]
    assert scans[1].finished_at - scans[1].started_at == timedelta(seconds=8)


def test_failed_save_writes_nothing(conn):
    duplicate_ip = [ROUTER, ROUTER]  # breaks the (scan_id, ip) primary key
    with pytest.raises(sqlite3.IntegrityError):
        save_scan(conn, "192.168.1.0/24", duplicate_ip, T1, T1)

    assert list_scans(conn) == []
    assert list_devices(conn) == []


def test_data_persists_in_a_file(tmp_path):
    path = tmp_path / "data" / "netguard.db"
    with connect(path) as conn:
        save_scan(conn, "192.168.1.0/24", [ROUTER], T1, T1)
    conn.close()

    reopened = connect(path)
    assert len(list_devices(reopened)) == 1
    reopened.close()


def test_refuses_database_from_newer_version(tmp_path):
    path = tmp_path / "netguard.db"
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA user_version = 99")
    raw.close()

    with pytest.raises(RuntimeError, match="newer version"):
        connect(path)


def test_default_db_path_uses_netguard_home(tmp_path, monkeypatch):
    monkeypatch.setenv("NETGUARD_HOME", str(tmp_path))
    assert storage.default_db_path() == tmp_path / "netguard.db"
