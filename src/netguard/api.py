"""Read-only REST API over NetGuard's database, plus the built React dashboard.

Start it with `netguard serve`. Interactive API docs are at /docs.
The API only reads the database: scanning still happens in `netguard check`/`watch`.
"""

import ipaddress
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query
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
    hostname: str | None
    vendor: str | None
    first_seen: datetime
    last_seen: datetime
    online: bool  # seen in the latest scan
    in_baseline: bool
    open_ports: list[Port] | None  # None: never port-checked


class Scan(BaseModel):
    id: int
    network: str
    started_at: datetime
    finished_at: datetime
    device_count: int
    checked_ports: list[int] | None  # None: discovery-only scan
    alert_count: int


class ScanHost(BaseModel):
    ip: str
    mac: str | None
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
    hostname: str | None
    vendor: str | None
    open_ports: list[Port]


class Summary(BaseModel):
    version: str
    latest_scan: Scan | None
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
        hostname=host.hostname,
        vendor=host.vendor,
        open_ports=[port_info(p) for p in sorted(host.open_ports)],
    )


def latest_scan(conn: sqlite3.Connection) -> storage.ScanRecord | None:
    scans = storage.list_scans(conn, limit=1)
    return scans[0] if scans else None


def online_macs(conn: sqlite3.Connection, latest: storage.ScanRecord | None) -> set[str]:
    """MAC addresses seen in the latest scan."""
    if latest is None:
        return set()
    return {h.mac for h in storage.load_scan_hosts(conn, latest.id) if h.mac}


# --- App ---------------------------------------------------------------------------


def create_app(db_path: Path | None = None, dashboard_dir: Path = DASHBOARD_DIR) -> FastAPI:
    app = FastAPI(
        title="NetGuard",
        version=__version__,
        description="Devices, scans, and alerts from NetGuard's database (read-only).",
    )

    def get_conn() -> Iterator[sqlite3.Connection]:
        # One connection per request, never shared between requests. FastAPI may open
        # it in one worker thread and run the endpoint in another, which SQLite
        # forbids unless check_same_thread is off.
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
        baseline = storage.load_baseline(conn) or {}
        counts = {severity: 0 for severity in Severity}
        if latest:
            for item in storage.list_alerts(conn, limit=-1, scan_id=latest.id):
                counts[item.alert.severity] += 1
        return Summary(
            version=__version__,
            latest_scan=scan_model(latest) if latest else None,
            known_devices=len(storage.list_devices(conn)),
            online_devices=len(online),
            baseline_devices=len(baseline),
            baseline_saved_at=storage.baseline_saved_at(conn),
            open_ports=sum(len(ports.get(mac, [])) for mac in online),
            latest_alerts=counts,
        )

    @app.get("/api/devices")
    def devices(conn: Conn) -> list[Device]:
        online = online_macs(conn, latest_scan(conn))
        baseline = storage.load_baseline(conn) or {}
        ports = storage.latest_open_ports(conn)
        return [
            Device(
                mac=d.mac,
                ip=d.ip,
                hostname=d.hostname,
                vendor=d.vendor,
                first_seen=d.first_seen,
                last_seen=d.last_seen,
                online=d.mac in online,
                in_baseline=d.mac in baseline,
                open_ports=[port_info(p) for p in ports[d.mac]] if d.mac in ports else None,
            )
            for d in storage.list_devices(conn)
        ]

    @app.get("/api/scans")
    def scans(conn: Conn, limit: Annotated[int, Query(ge=1, le=1000)] = 50) -> list[Scan]:
        return [scan_model(s) for s in storage.list_scans(conn, limit=limit)]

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
    ) -> list[Alert]:
        stored = storage.list_alerts(conn, limit=limit, min_severity=severity)
        return [alert_model(a) for a in stored]

    @app.get("/api/baseline")
    def baseline(conn: Conn) -> list[BaselineDevice]:
        hosts = (storage.load_baseline(conn) or {}).values()
        return [
            BaselineDevice(
                mac=h.mac,
                ip=h.ip,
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
