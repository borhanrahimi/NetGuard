"""REST API over NetGuard's database, plus the built React dashboard.

Start it with `netguard serve`. Interactive API docs are at /docs.
Scanning still happens in `netguard check`/`watch`.
"""

import ipaddress
import os
import secrets
import sqlite3
import time
from collections.abc import Iterator
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from netguard import __version__, storage
from netguard.detector import Host
from netguard.port_scanner import lookup_service
from netguard.risk import Severity, assess_port

DASHBOARD_DIR = Path(__file__).parent / "web" / "dist"

NOT_BUILT_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>NetGuard</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 40rem; margin: 4rem auto">
<h1>NetGuard API is running</h1>
<p>The dashboard has not been built yet. From the project folder run:</p>
<pre>cd frontend
npm install
npm run build</pre>
<p>Then reload this page. The API itself works now: see <a href="/docs">/docs</a>.</p>
</body></html>
"""


# --- Response models (these also generate the OpenAPI docs) ---------------------


class Port(BaseModel):
    port: int
    service: str | None
    risk: Severity | None  # None: not a risky service
    risk_reason: str | None


class Device(BaseModel):
    mac: str
    ip: str
    name: str | None  # the name the user gave it
    mdns_name: str | None  # the name it announces over mDNS / Bonjour
    hostname: str | None
    vendor: str | None
    device_type: str | None  # e.g. "printer", "router"
    first_seen: datetime
    last_seen: datetime
    online: bool  # seen in the latest scan
    in_baseline: bool  # in the baseline of the latest scan's network
    open_ports: list[Port] | None  # None: never port-checked


class Scan(BaseModel):
    id: int
    network: str
    started_at: datetime
    finished_at: datetime
    device_count: int
    checked_ports: list[int] | None  # None: discovery-only scan
    alert_count: int
    network_id: int | None  # the saved network it was recognized as


class ScanHost(BaseModel):
    ip: str
    mac: str | None
    name: str | None  # the user's name for it, else the one it announces
    hostname: str | None
    vendor: str | None
    open_ports: list[Port]


class Alert(BaseModel):
    id: int
    scan_id: int
    created_at: datetime
    severity: Severity
    kind: str
    message: str
    ip: str
    mac: str | None
    port: int | None


class ScanDetail(Scan):
    hosts: list[ScanHost]
    alerts: list[Alert]


class BaselineDevice(BaseModel):
    mac: str
    ip: str
    name: str | None
    hostname: str | None
    vendor: str | None
    open_ports: list[Port]


class Network(BaseModel):
    id: int
    name: str
    cidr: str
    gateway_mac: str | None
    created_at: datetime
    baseline_devices: int


class Summary(BaseModel):
    version: str
    latest_scan: Scan | None
    network: Network | None  # the latest scan's network, if it has a baseline
    known_devices: int
    online_devices: int
    baseline_devices: int
    baseline_saved_at: datetime | None
    open_ports: int  # on online devices, from their latest port check
    latest_alerts: dict[Severity, int]  # from the latest scan


# --- Helpers ---------------------------------------------------------------------


def port_info(port: int) -> Port:
    rule = assess_port(port)
    return Port(
        port=port,
        service=lookup_service(port),
        risk=rule.severity if rule else None,
        risk_reason=rule.reason if rule else None,
    )


def scan_model(scan: storage.ScanRecord) -> Scan:
    return Scan(**vars(scan))


def alert_model(item: storage.StoredAlert) -> Alert:
    a = item.alert
    return Alert(
        id=item.id,
        scan_id=item.scan_id,
        created_at=item.created_at,
        severity=a.severity,
        kind=a.kind.value,
        message=a.message,
        ip=a.ip,
        mac=a.mac,
        port=a.port,
    )


def host_model(host: Host) -> ScanHost:
    return ScanHost(
        ip=host.ip,
        mac=host.mac,
        name=host.name,
        hostname=host.hostname,
        vendor=host.vendor,
        open_ports=[port_info(p) for p in sorted(host.open_ports)],
    )


def latest_scan(conn: sqlite3.Connection) -> storage.ScanRecord | None:
    scans = storage.list_scans(conn, limit=1)
    return scans[0] if scans else None


def current_baseline(
    conn: sqlite3.Connection, latest: storage.ScanRecord | None
) -> tuple[storage.NetworkProfile | None, dict[str, Host]]:
    """The network of the latest scan and its baseline (empty if it has none)."""
    if latest is None or latest.network_id is None:
        return None, {}
    profile = storage.get_network(conn, latest.network_id)
    return profile, storage.load_baseline(conn, latest.network_id) or {}


def online_macs(conn: sqlite3.Connection, latest: storage.ScanRecord | None) -> set[str]:
    """MAC addresses seen in the latest scan."""
    if latest is None:
        return set()
    return {h.mac for h in storage.load_scan_hosts(conn, latest.id) if h.mac}


# --- App ---------------------------------------------------------------------------


class Login(BaseModel):
    password: str


class Rename(BaseModel):
    name: str


class Trust(BaseModel):
    scan_id: int
    network_id: int
    ip: str
    ports: list[int]
    checked: list[int]


def create_app(db_path: Path | None = None, dashboard_dir: Path = DASHBOARD_DIR) -> FastAPI:
    app = FastAPI(
        title="NetGuard",
        version=__version__,
        description="Devices, scans, and alerts from NetGuard's database.",
    )

    password = os.getenv("NETGUARD_PASSWORD")
    if password is not None and len(password.strip()) < 16:
        raise ValueError("NETGUARD_PASSWORD requires at least 16 characters")
    sessions: dict[str, float] = {}
    lock = Lock()
    failures: list[float] = []

    def authorize(request: Request) -> str:
        if password is None and request.method == "GET":
            return ""
        # Only explicit bearer credentials are accepted. Browsers never attach
        # these automatically to a cross-site form submission.
        header = request.headers.get("authorization", "")
        if not header.startswith("Bearer "):
            raise HTTPException(401, "Login required")
        token = header[7:]
        with lock:
            if sessions.get(token, 0) <= time.monotonic():
                raise HTTPException(401, "Session expired")
        return token

    @app.post("/api/login")
    def login(body: Login, response: Response) -> dict[str, str]:
        with lock:
            now = time.monotonic()
            failures[:] = [at for at in failures if now - at < 60]
            if len(failures) >= 10:
                raise HTTPException(429, "Retry in one minute")
            if not password or not secrets.compare_digest(
                body.password.encode(), password.encode()
            ):
                failures.append(now)
                raise HTTPException(401, "Login failed")
            token = secrets.token_urlsafe(32)
            for key in list(sessions):
                if sessions[key] <= now:
                    del sessions[key]
            if len(sessions) >= 32:
                del sessions[next(iter(sessions))]
            sessions[token] = now + 3600
        response.headers["Cache-Control"] = "no-store"
        return {"token": token}

    @app.post("/api/logout")
    def logout(request: Request) -> dict:
        token = authorize(request)
        with lock:
            sessions.pop(token, None)
        return {}

    def get_conn(request: Request, response: Response) -> Iterator[sqlite3.Connection]:
        # One connection per request, never shared between requests. FastAPI may open
        # it in one worker thread and run the endpoint in another, which SQLite
        # forbids unless check_same_thread is off.
        authorize(request)
        response.headers["Cache-Control"] = "no-store"
        path = db_path or storage.default_db_path()
        with closing(storage.connect(path, check_same_thread=False)) as conn:
            yield conn

    Conn = Annotated[sqlite3.Connection, Depends(get_conn)]

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/summary")
    def summary(conn: Conn) -> Summary:
        latest = latest_scan(conn)
        online = online_macs(conn, latest)
        ports = storage.latest_open_ports(conn)
        profile, baseline = current_baseline(conn, latest)
        counts = {severity: 0 for severity in Severity}
        if latest:
            for item in storage.list_alerts(conn, limit=-1, scan_id=latest.id):
                counts[item.alert.severity] += 1
        return Summary(
            version=__version__,
            latest_scan=scan_model(latest) if latest else None,
            network=Network(**vars(profile)) if profile else None,
            known_devices=len(storage.list_devices(conn)),
            online_devices=len(online),
            baseline_devices=len(baseline),
            baseline_saved_at=storage.baseline_saved_at(conn, profile.id) if profile else None,
            open_ports=sum(len(ports.get(mac, [])) for mac in online),
            latest_alerts=counts,
        )

    @app.get("/api/devices")
    def devices(conn: Conn) -> list[Device]:
        latest = latest_scan(conn)
        online = online_macs(conn, latest)
        _, baseline = current_baseline(conn, latest)
        ports = storage.latest_open_ports(conn)
        return [
            Device(
                mac=d.mac,
                ip=d.ip,
                name=d.alias,
                mdns_name=d.mdns_name,
                hostname=d.hostname,
                vendor=d.vendor,
                device_type=d.device_type,
                first_seen=d.first_seen,
                last_seen=d.last_seen,
                online=d.mac in online,
                in_baseline=d.mac in baseline,
                open_ports=[port_info(p) for p in ports[d.mac]] if d.mac in ports else None,
            )
            for d in storage.list_devices(conn)
        ]

    @app.post("/api/devices/{mac}/rename")
    def rename(mac: str, body: Rename, conn: Conn) -> dict:
        name = body.name.strip()
        if not name or len(name) > 80 or not name.isprintable():
            raise HTTPException(422, "Enter a printable name of 1 to 80 characters")
        conn.execute("BEGIN IMMEDIATE")
        device = storage.find_device(conn, mac)
        if not device or device.mac != mac:
            raise HTTPException(404, "Unknown device")
        storage.set_alias(conn, mac, name)
        return {}

    @app.post("/api/devices/{mac}/trust")
    def trust(mac: str, body: Trust, conn: Conn) -> dict:
        conn.execute("BEGIN IMMEDIATE")
        scan = latest_scan(conn)
        profile, baseline = current_baseline(conn, scan)
        if not scan or not profile or scan.id != body.scan_id or profile.id != body.network_id:
            raise HTTPException(409, "Network or scan changed")
        hosts = [h for h in storage.load_scan_hosts(conn, scan.id) if h.mac == mac]
        if len(hosts) != 1 or mac in baseline:
            raise HTTPException(409, "Device unavailable or already trusted")
        host = hosts[0]
        if (
            host.ip != body.ip
            or sorted(host.open_ports) != sorted(body.ports)
            or sorted(host.checked_ports) != sorted(body.checked)
        ):
            raise HTTPException(409, "Device details changed")
        storage.save_baseline(
            conn, profile.id, hosts, datetime.now(timezone.utc), scan.id, merge=True
        )
        return {}

    @app.get("/api/scans")
    def scans(
        conn: Conn,
        limit: Annotated[int, Query(ge=1, le=1000)] = 50,
        before: Annotated[int, Query(gt=0, le=2**63 - 1)] | None = None,
    ) -> list[Scan]:
        return [scan_model(s) for s in storage.list_scans(conn, limit=limit, before=before)]

    @app.get("/api/scans/{scan_id}")
    def scan_detail(conn: Conn, scan_id: int) -> ScanDetail:
        scan = storage.get_scan(conn, scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail=f"no scan with id {scan_id}")
        alerts = storage.list_alerts(conn, limit=-1, scan_id=scan_id)
        return ScanDetail(
            **vars(scan),
            hosts=[host_model(h) for h in storage.load_scan_hosts(conn, scan_id)],
            alerts=[alert_model(a) for a in alerts],
        )

    @app.get("/api/alerts")
    def alerts(
        conn: Conn,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
        severity: Severity = Severity.INFO,
        after: Annotated[int, Query(gt=0, le=2**63 - 1)] | None = None,
    ) -> list[Alert]:
        cursor = storage.get_alert(conn, after) if after else None
        if after and not cursor:
            raise HTTPException(422, "Unknown alert cursor")
        stored = storage.list_alerts(
            conn,
            limit=limit,
            min_severity=severity,
            after=(cursor.scan_id, cursor.id) if cursor else None,
        )
        return [alert_model(a) for a in stored]

    @app.get("/api/networks")
    def networks(conn: Conn) -> list[Network]:
        return [Network(**vars(p)) for p in storage.list_networks(conn)]

    @app.get("/api/baseline")
    def baseline(conn: Conn, network_id: int | None = None) -> list[BaselineDevice]:
        """The baseline of a network; by default, of the latest scan's network."""
        if network_id is None:
            _, current = current_baseline(conn, latest_scan(conn))
            hosts = current.values()
        else:
            hosts = (storage.load_baseline(conn, network_id) or {}).values()
        return [
            BaselineDevice(
                mac=h.mac,
                ip=h.ip,
                name=h.name,
                hostname=h.hostname,
                vendor=h.vendor,
                open_ports=[port_info(p) for p in sorted(h.open_ports)],
            )
            for h in sorted(hosts, key=lambda h: ipaddress.ip_address(h.ip))
        ]

    # The dashboard is plain static files; anything that isn't /api/... is the app.
    if (dashboard_dir / "index.html").exists():
        app.mount("/", StaticFiles(directory=dashboard_dir, html=True), name="dashboard")
    else:

        @app.get("/", include_in_schema=False)
        def not_built() -> HTMLResponse:
            return HTMLResponse(NOT_BUILT_PAGE)

    return app
