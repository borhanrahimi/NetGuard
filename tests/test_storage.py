import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from netguard import storage
from netguard.detector import Alert, AlertKind, Host
from netguard.discovery import Device
from netguard.port_scanner import PortResult, PortState
from netguard.risk import Severity
from netguard.storage import (
    connect,
    get_scan,
    list_alerts,
    list_devices,
    list_scans,
    load_baseline,
    load_scan_hosts,
    save_alerts,
    save_baseline,
    save_scan,
)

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


# --- Phase 3: ports, baseline, alerts, upgrades --------------------------------

CHECKED = [22, 80, 443]
PORT_RESULTS = {
    ROUTER.ip: [
        PortResult(22, PortState.CLOSED, "ssh"),
        PortResult(80, PortState.OPEN, "http"),
        PortResult(443, PortState.OPEN, "https"),
    ],
    PRINTER.ip: [PortResult(80, PortState.OPEN, "http")],
}


def save_check(conn, devices=(ROUTER, PRINTER, NO_MAC), at=T1):
    return save_scan(conn, "192.168.1.0/24", devices, at, at, CHECKED, PORT_RESULTS)


def test_scan_with_ports_round_trips(conn):
    scan_id = save_check(conn)

    hosts = load_scan_hosts(conn, scan_id)
    assert [h.ip for h in hosts] == [ROUTER.ip, NO_MAC.ip, PRINTER.ip]
    router = hosts[0]
    assert router.mac == ROUTER.mac
    assert router.vendor == "ASKEY COMPUTER CORP"
    assert router.open_ports == {80, 443}  # closed ports are not stored
    assert router.checked_ports == {22, 80, 443}
    assert get_scan(conn, scan_id).checked_ports == CHECKED


def test_discovery_scan_has_no_checked_ports(conn):
    scan_id = save_scan(conn, "192.168.1.0/24", [ROUTER], T1, T1)

    assert get_scan(conn, scan_id).checked_ports is None
    [host] = load_scan_hosts(conn, scan_id)
    assert host.checked_ports == set()


def test_get_missing_scan(conn):
    assert get_scan(conn, 42) is None
    with pytest.raises(ValueError):
        load_scan_hosts(conn, 42)


def test_no_baseline(conn):
    assert load_baseline(conn) is None
    assert storage.baseline_saved_at(conn) is None


def test_save_and_load_baseline(conn):
    scan_id = save_check(conn)

    count = save_baseline(conn, load_scan_hosts(conn, scan_id), T2, scan_id=scan_id)

    assert count == 2  # the device without a MAC is skipped
    baseline = load_baseline(conn)
    assert set(baseline) == {ROUTER.mac, PRINTER.mac}
    assert baseline[ROUTER.mac].open_ports == {80, 443}
    assert baseline[ROUTER.mac].checked_ports == {22, 80, 443}
    assert storage.baseline_saved_at(conn) == T2


def test_save_baseline_replaces_by_default(conn):
    save_baseline(conn, [Host(ROUTER.ip, ROUTER.mac, open_ports={80})], T1)
    save_baseline(conn, [Host(PRINTER.ip, PRINTER.mac, open_ports={443})], T2)

    assert set(load_baseline(conn)) == {PRINTER.mac}


def test_save_baseline_merge_keeps_other_devices(conn):
    save_baseline(conn, [Host(ROUTER.ip, ROUTER.mac, open_ports={80, 443})], T1)
    save_baseline(conn, [Host(PRINTER.ip, PRINTER.mac)], T2, merge=True)
    save_baseline(conn, [Host("192.168.1.2", ROUTER.mac, open_ports={22})], T2, merge=True)

    baseline = load_baseline(conn)
    assert set(baseline) == {ROUTER.mac, PRINTER.mac}
    assert baseline[ROUTER.mac].ip == "192.168.1.2"
    assert baseline[ROUTER.mac].open_ports == {22}  # replaced, not added to


def test_save_and_list_alerts(conn):
    scan_id = save_check(conn)
    alerts = [
        Alert(Severity.INFO, AlertKind.DEVICE_OFFLINE, "gone", "192.168.1.5", "aa:aa:aa:aa:aa:aa"),
        Alert(Severity.CRITICAL, AlertKind.RISKY_SERVICE, "telnet", "192.168.1.1", None, 23),
    ]
    save_alerts(conn, scan_id, alerts, T1)

    stored = list_alerts(conn)
    assert [s.alert for s in stored] == alerts  # in the order the detector raised them
    assert stored[0].scan_id == scan_id
    assert stored[0].created_at == T1
    assert [s.alert.message for s in list_alerts(conn, min_severity=Severity.WARNING)] == ["telnet"]
    assert len(list_alerts(conn, limit=1)) == 1


def test_upgrades_a_version_1_database(tmp_path):
    """A database from Phase 2 keeps its data and gains the new tables."""
    path = tmp_path / "netguard.db"
    old = sqlite3.connect(path)
    old.executescript(storage.MIGRATIONS[0])
    old.execute("PRAGMA user_version = 1")
    old.execute(
        "INSERT INTO devices VALUES (?, ?, NULL, NULL, ?, ?)",
        (ROUTER.mac, ROUTER.ip, T1.isoformat(), T1.isoformat()),
    )
    old.execute("INSERT INTO scans VALUES (1, '192.168.1.0/24', ?, ?)", (T1.isoformat(),) * 2)
    old.commit()
    old.close()

    conn = connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == storage.SCHEMA_VERSION
    assert [d.mac for d in list_devices(conn)] == [ROUTER.mac]
    assert get_scan(conn, 1).checked_ports is None
    assert save_check(conn) == 2
    conn.close()


def test_baseline_networks(conn):
    assert storage.baseline_networks(conn) == set()
    scan_id = save_check(conn)
    save_baseline(conn, load_scan_hosts(conn, scan_id), T2, scan_id=scan_id)
    assert storage.baseline_networks(conn) == {"192.168.1.0/24"}


def test_scan_alert_count(conn):
    scan_id = save_check(conn)
    save_alerts(conn, scan_id, [Alert(Severity.INFO, AlertKind.PORT_CLOSED, "x", "1.1.1.1")], T1)
    assert get_scan(conn, scan_id).alert_count == 1
    assert list_scans(conn, limit=-1)[0].alert_count == 1


def test_alerts_newest_scan_first(conn):
    old, new = save_check(conn), save_check(conn, at=T2)
    save_alerts(
        conn, old, [Alert(Severity.CRITICAL, AlertKind.RISKY_SERVICE, "old", "1.1.1.1")], T1
    )
    save_alerts(conn, new, [Alert(Severity.INFO, AlertKind.PORT_CLOSED, "new", "1.1.1.1")], T2)

    assert [a.alert.message for a in list_alerts(conn)] == ["new", "old"]
    assert [a.alert.message for a in list_alerts(conn, limit=1)] == ["new"]


def test_upgrades_a_version_2_database(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.executescript(storage.MIGRATIONS[0] + storage.MIGRATIONS[1])
    old.execute("PRAGMA user_version = 2")
    old.close()

    conn = connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == storage.SCHEMA_VERSION
    assert storage.list_accepted_risks(conn) == []


def test_accept_list_and_remove_risks(conn):
    save_check(conn)
    mysql = ("port", PRINTER.mac, 3306)
    shared = ("shared_mac", "02:00:00:00:00:01", None)

    first = storage.accept_risk(conn, mysql, T1, note="my dev database")
    second = storage.accept_risk(conn, shared, T2)
    assert storage.accept_risk(conn, mysql, T2) is None  # already accepted
    assert storage.accept_risk(conn, shared, T2) is None  # NULL ports count as equal

    risks = storage.list_accepted_risks(conn)
    assert [(r.id, r.key, r.note) for r in risks] == [
        (first, mysql, "my dev database"),
        (second, shared, None),
    ]
    # The device's latest address and name, for display; unknown MACs have none.
    assert (risks[0].ip, risks[0].name) == (PRINTER.ip, "printer.lan")
    assert (risks[1].ip, risks[1].name) == (None, None)

    assert storage.remove_accepted_risk(conn, first) is True
    assert storage.remove_accepted_risk(conn, first) is False
    assert [r.key for r in storage.list_accepted_risks(conn)] == [shared]


def test_get_alert(conn):
    scan_id = save_check(conn)
    alert = Alert(Severity.WARNING, AlertKind.RISKY_SERVICE, "MySQL", PRINTER.ip, PRINTER.mac, 3306)
    save_alerts(conn, scan_id, [alert], T1)

    [stored] = list_alerts(conn)
    assert storage.get_alert(conn, stored.id).alert == alert
    assert storage.get_alert(conn, stored.id + 1) is None


def test_presence_history(conn):
    save_check(conn, devices=(ROUTER, PRINTER, NO_MAC), at=T1)
    save_check(conn, devices=(ROUTER,), at=T2)
    save_scan(conn, "10.0.0.0/24", [PRINTER], T2, T2)  # another network
    save_scan(conn, "192.168.1.0/24", [], T2, T2)

    history = storage.presence_history(conn, "192.168.1.0/24", since=T1)
    assert [(p.finished_at, p.macs) for p in history] == [
        (T1, {ROUTER.mac, PRINTER.mac}),  # devices without a MAC are left out
        (T2, {ROUTER.mac}),
        (T2, set()),  # a scan that found nothing still counts as a check
    ]
    assert len(storage.presence_history(conn, "192.168.1.0/24", since=T2)) == 2
