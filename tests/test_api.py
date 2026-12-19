from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("fastapi")  # the web extras are optional

from fastapi.testclient import TestClient  # noqa: E402

from netguard.api import create_app  # noqa: E402
from netguard.detector import Alert, AlertKind  # noqa: E402
from netguard.discovery import Device  # noqa: E402
from netguard.port_scanner import PortResult, PortState  # noqa: E402
from netguard.risk import Severity  # noqa: E402
from netguard.storage import (  # noqa: E402
    connect,
    create_network,
    list_scans,
    load_scan_hosts,
    save_alerts,
    save_baseline,
    save_scan,
    set_alias,
    set_scan_network,
)

T1 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
T2 = T1 + timedelta(hours=1)

ROUTER = Device("192.168.1.1", "dc:08:da:d2:14:11", "router.lan", "ASKEY COMPUTER CORP")
CAMERA = Device("192.168.1.37", "fc:fd:71:48:25:31", "camera.lan", "AltoBeam Inc.")
PHONE = Device("192.168.1.68", "ce:73:6d:1e:05:a7", "iphone.lan", "(randomized MAC)")


def open_ports(*ports):
    return [PortResult(p, PortState.OPEN) for p in ports]


@pytest.fixture
def db(tmp_path):
    """Scan 1: router + camera, saved as the baseline. Scan 2: camera gone, phone new,
    telnet open on the router."""
    path = tmp_path / "netguard.db"
    conn = connect(path)
    first = save_scan(
        conn,
        "192.168.1.0/24",
        [ROUTER, CAMERA],
        T1,
        T1,
        [23, 80, 443, 554],
        {ROUTER.ip: open_ports(80, 443), CAMERA.ip: open_ports(554)},
    )
    home = create_network(conn, "Home", "192.168.1.0/24", ROUTER.mac, T1)
    set_scan_network(conn, first, home)
    save_baseline(conn, home, load_scan_hosts(conn, first), T1, scan_id=first)
    second = save_scan(
        conn,
        "192.168.1.0/24",
        [ROUTER, PHONE],
        T2,
        T2,
        [23, 80, 443, 554],
        {ROUTER.ip: open_ports(23, 80, 443)},
        gateway=ROUTER.ip,
        network_id=home,
    )
    save_alerts(
        conn,
        second,
        [
            Alert(Severity.CRITICAL, AlertKind.PORT_OPENED, "telnet", ROUTER.ip, ROUTER.mac, 23),
            Alert(Severity.WARNING, AlertKind.NEW_DEVICE, "phone", PHONE.ip, PHONE.mac),
            Alert(Severity.INFO, AlertKind.DEVICE_OFFLINE, "camera", CAMERA.ip, CAMERA.mac),
        ],
        T2,
    )
    conn.close()
    return path


@pytest.fixture
def client(db, tmp_path):
    return TestClient(create_app(db, dashboard_dir=tmp_path / "no-dashboard"))


def test_health(client):
    assert client.get("/api/health").json()["status"] == "ok"


def test_summary(client):
    summary = client.get("/api/summary").json()

    assert summary["latest_scan"]["id"] == 2
    assert summary["known_devices"] == 3
    assert summary["online_devices"] == 2
    assert summary["baseline_devices"] == 2
    assert summary["open_ports"] == 3  # router's 23, 80, 443; the phone has none
    assert summary["latest_alerts"] == {"info": 1, "warning": 1, "critical": 1}


def test_summary_empty_database(tmp_path):
    client = TestClient(create_app(tmp_path / "empty.db", dashboard_dir=tmp_path))
    summary = client.get("/api/summary").json()
    assert summary["latest_scan"] is None
    assert summary["known_devices"] == 0
    assert summary["baseline_saved_at"] is None


def test_devices(client):
    devices = {d["mac"]: d for d in client.get("/api/devices").json()}

    router = devices[ROUTER.mac]
    assert router["online"] is True
    assert router["in_baseline"] is True
    assert [p["port"] for p in router["open_ports"]] == [23, 80, 443]
    assert router["open_ports"][0] == {
        "port": 23,
        "service": "telnet",
        "risk": "critical",
        "risk_reason": "unencrypted login; top target of IoT botnets",
    }
    assert router["open_ports"][1]["risk"] is None

    camera = devices[CAMERA.mac]
    assert camera["online"] is False
    assert [p["port"] for p in camera["open_ports"]] == [554]  # from its last check

    phone = devices[PHONE.mac]
    assert phone["in_baseline"] is False
    assert phone["open_ports"] == []


def test_scans(client):
    scans = client.get("/api/scans").json()
    assert [s["id"] for s in scans] == [2, 1]
    assert scans[0]["alert_count"] == 3
    assert scans[0]["checked_ports"] == [23, 80, 443, 554]
    assert len(client.get("/api/scans?limit=1").json()) == 1


def test_scan_detail(client):
    scan = client.get("/api/scans/2").json()
    assert [h["ip"] for h in scan["hosts"]] == [ROUTER.ip, PHONE.ip]
    assert [a["severity"] for a in scan["alerts"]] == ["critical", "warning", "info"]


def test_scan_not_found(client):
    response = client.get("/api/scans/99")
    assert response.status_code == 404


def test_alerts(client):
    alerts = client.get("/api/alerts").json()
    assert [a["kind"] for a in alerts] == ["port_opened", "new_device", "device_offline"]
    assert alerts[0]["port"] == 23

    critical = client.get("/api/alerts?severity=critical").json()
    assert [a["message"] for a in critical] == ["telnet"]


@pytest.mark.parametrize("query", ["severity=urgent", "limit=0", "limit=abc"])
def test_bad_queries_are_rejected(client, query):
    assert client.get(f"/api/alerts?{query}").status_code == 422


def test_baseline(client):
    baseline = client.get("/api/baseline").json()
    assert [b["ip"] for b in baseline] == [ROUTER.ip, CAMERA.ip]
    assert [p["port"] for p in baseline[0]["open_ports"]] == [80, 443]


def test_api_is_read_only(client):
    assert client.post("/api/baseline").status_code == 405
    assert client.delete("/api/scans/1").status_code == 405


def test_page_when_dashboard_not_built(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "npm run build" in response.text


def test_serves_built_dashboard(db, tmp_path):
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("<div id='root'></div>")
    client = TestClient(create_app(db, dashboard_dir=dist))

    assert "id='root'" in client.get("/").text
    assert client.get("/api/health").status_code == 200  # the API still wins for /api


def test_openapi_docs(client):
    paths = client.get("/openapi.json").json()["paths"]
    assert {"/api/devices", "/api/alerts", "/api/scans", "/api/summary"} <= set(paths)


def test_connection_can_move_between_threads(db):
    """Regression: FastAPI opened the connection in one thread and used it in another."""
    import threading

    conn = connect(db, check_same_thread=False)
    result = []
    thread = threading.Thread(target=lambda: result.append(len(list_scans(conn))))
    thread.start()
    thread.join()
    conn.close()
    assert result == [2]


def test_summary_names_the_network(client):
    network = client.get("/api/summary").json()["network"]
    assert (network["name"], network["cidr"], network["gateway_mac"]) == (
        "Home",
        "192.168.1.0/24",
        ROUTER.mac,
    )


def test_networks(client):
    [network] = client.get("/api/networks").json()
    assert (network["id"], network["name"], network["baseline_devices"]) == (1, "Home", 2)


def test_baseline_of_a_given_network(client):
    assert len(client.get("/api/baseline?network_id=1").json()) == 2
    assert client.get("/api/baseline?network_id=99").json() == []


def test_device_names_and_types(db, tmp_path):
    conn = connect(db)
    save_scan(
        conn, "192.168.1.0/24", [Device(CAMERA.ip, CAMERA.mac, None, None, "Cam", "camera")], T2, T2
    )
    set_alias(conn, CAMERA.mac, "Front door camera")
    conn.close()
    client = TestClient(create_app(db, dashboard_dir=tmp_path / "no-dashboard"))

    camera = next(d for d in client.get("/api/devices").json() if d["mac"] == CAMERA.mac)
    assert (camera["name"], camera["mdns_name"], camera["device_type"]) == (
        "Front door camera",
        "Cam",
        "camera",
    )
    [host] = client.get("/api/scans/3").json()["hosts"]
    assert host["name"] == "Front door camera"


def test_summary_when_the_latest_network_has_no_baseline(db, tmp_path):
    conn = connect(db)
    save_scan(conn, "10.0.0.0/24", [Device("10.0.0.5", "3c:22:fb:00:00:05")], T2, T2)
    conn.close()
    client = TestClient(create_app(db, dashboard_dir=tmp_path / "no-dashboard"))

    summary = client.get("/api/summary").json()
    assert summary["network"] is None
    assert summary["baseline_devices"] == 0
    assert client.get("/api/baseline").json() == []
    assert not any(d["in_baseline"] for d in client.get("/api/devices").json())


def test_history_cursors(db, client):
    conn = connect(db)
    for _ in range(99):
        save_scan(conn, "192.168.1.0/24", [], T2, T2)
    save_alerts(
        conn,
        101,
        [Alert(Severity.WARNING, AlertKind.NEW_DEVICE, "new", PHONE.ip, PHONE.mac)] * 198,
        T2,
    )
    scans = client.get("/api/scans?limit=100").json()
    alerts = client.get("/api/alerts?limit=200").json()
    new = save_scan(conn, "192.168.1.0/24", [], T2, T2)
    save_alerts(
        conn, new, [Alert(Severity.WARNING, AlertKind.NEW_DEVICE, "later", PHONE.ip, PHONE.mac)], T2
    )
    conn.close()
    scans += client.get(f"/api/scans?before={scans[-1]['id']}").json()
    alerts += client.get(f"/api/alerts?after={alerts[-1]['id']}").json()
    assert [s["id"] for s in scans] == list(range(101, 0, -1))
    assert [a["id"] for a in alerts] == [*range(4, 202), 1, 2, 3]
    assert client.get("/api/alerts?after=1&severity=critical").json() == []


def test_dashboard_sessions_and_actions(db, monkeypatch):
    password = "a-long-test-password"
    monkeypatch.setenv("NETGUARD_PASSWORD", password)
    client = TestClient(create_app(db))
    rename = f"/api/devices/{PHONE.mac}/rename"
    trust = f"/api/devices/{PHONE.mac}/trust"
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/devices").status_code == 401
    assert client.post("/api/login", json={"password": "wrong"}).status_code == 401

    def login():
        token = client.post("/api/login", json={"password": password}).json()["token"]
        return {"Authorization": f"Bearer {token}"}

    headers = login()
    assert (
        client.post(
            rename, json={"name": "bad"}, headers={"Cookie": "session=" + headers["Authorization"]}
        ).status_code
        == 401
    )
    assert client.post(rename, json={"name": "  "}, headers=headers).status_code == 422
    assert client.post(rename, json={"name": " My phone "}, headers=headers).status_code == 200
    conn = connect(db)
    from netguard.storage import find_device, load_baseline

    assert find_device(conn, PHONE.mac).alias == "My phone"
    other = create_network(conn, "Office", "10.0.0.0/24", None, T2)
    preview = {
        "network_id": 1,
        "scan_id": 2,
        "ip": PHONE.ip,
        "ports": [],
        "checked": [23, 80, 443, 554],
    }
    for changed in [{"network_id": other}, {"scan_id": 1}, {"ports": [80]}]:
        assert client.post(trust, json=preview | changed, headers=headers).status_code == 409
    assert PHONE.mac not in load_baseline(conn, 1)
    assert client.post(trust, json=preview, headers=headers).status_code == 200
    assert client.post(trust, json=preview, headers=headers).status_code == 409
    assert set(load_baseline(conn, 1)) == {ROUTER.mac, CAMERA.mac, PHONE.mac}
    assert not load_baseline(conn, other)
    conn.close()
    assert client.post("/api/logout", headers=headers).status_code == 200
    assert client.get("/api/summary", headers=headers).status_code == 401
    headers = login()
    import time
    from types import SimpleNamespace

    monkeypatch.setattr(
        "netguard.api.time", SimpleNamespace(monotonic=lambda: time.monotonic() + 3601)
    )
    assert client.post(rename, json={"name": "expired"}, headers=headers).status_code == 401


def test_no_password_disables_writes(client):
    assert client.post(f"/api/devices/{PHONE.mac}/rename", json={"name": "test"}).status_code == 401
