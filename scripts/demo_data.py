"""Fill a database with a made-up home network, for screenshots and trying the dashboard.

    python scripts/demo_data.py                 # writes demo.db
    netguard serve --db demo.db                 # then open http://127.0.0.1:8000

Every device, address, and hostname here is invented. The history goes through the
real storage and detector code, so it looks exactly like what `netguard check` saves:
a baseline from yesterday, then a day of checks in which a new device joins, a camera
opens Telnet, a laptop starts exposing MySQL, and the printer goes to sleep.
"""

import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from netguard import detector, storage
from netguard.detector import Host
from netguard.discovery import Device
from netguard.port_scanner import PortResult, PortState
from netguard.risk import DEFAULT_CHECK_PORTS
from netguard.vendors import RANDOMIZED

NETWORK = "192.168.1.0/24"

# ip, mac, hostname, vendor, open ports (as in the baseline)
HOME = [
    ("192.168.1.1", "dc:08:da:12:34:01", "router.lan", "ASKEY COMPUTER CORP", {53, 80, 443}),
    ("192.168.1.10", "b4:e2:5b:12:34:10", "printer.lan", "HP Inc.", {80, 443}),
    ("192.168.1.12", "00:11:32:12:34:12", "nas.lan", "Synology Incorporated", {80, 139, 443, 445}),
    ("192.168.1.20", "f0:18:98:12:34:20", "macbook.lan", "Apple, Inc.", {22}),
    ("192.168.1.21", "3c:22:fb:12:34:21", "imac.lan", "Apple, Inc.", set()),
    ("192.168.1.30", "a4:77:33:12:34:30", "living-room-tv.lan", "Google, Inc.", {8080, 8443}),
    ("192.168.1.31", "48:a6:b8:12:34:31", None, "Sonos, Inc.", {80}),
    ("192.168.1.37", "a0:9f:10:12:34:37", "camera.lan", "AltoBeam Inc.", {554}),
    ("192.168.1.40", "b8:27:eb:12:34:40", "raspberrypi.lan", "Raspberry Pi Foundation", {22, 1883}),
    ("192.168.1.68", "ce:73:6d:12:34:68", "iphone.lan", RANDOMIZED, set()),
    ("192.168.1.69", "5a:1c:42:12:34:69", None, RANDOMIZED, set()),
    ("192.168.1.75", "2c:f0:5d:12:34:75", "desktop.lan", "Micro-Star INTL CO., LTD.", {3389}),
]

GUEST_PHONE = ("192.168.1.88", "9e:41:07:12:34:88", None, RANDOMIZED, set())

# What devices announce over mDNS / Bonjour: ip -> (name, device type).
ANNOUNCED = {
    "192.168.1.1": (None, "router"),
    "192.168.1.10": ("HP LaserJet Pro M404", "printer"),
    "192.168.1.12": ("DiskStation", "computer"),
    "192.168.1.20": ("Sam's MacBook Pro", "Apple device"),
    "192.168.1.21": ("Family iMac", "Apple device"),
    "192.168.1.30": ("Living Room TV", "media player"),
    "192.168.1.31": ("Kitchen", "speaker"),
    "192.168.1.68": (None, "Apple device"),
}
# Names the user gave devices with `netguard name`.
ALIASES = {"a0:9f:10:12:34:37": "Front door camera", "2c:f0:5d:12:34:75": "Gaming PC"}


def make_hosts(rows) -> list[Host]:
    return [
        Host(ip, mac, hostname, vendor, set(ports), set(DEFAULT_CHECK_PORTS))
        for ip, mac, hostname, vendor, ports in rows
    ]


def record_check(conn, network_id: int, hosts: list[Host], finished_at: datetime) -> int:
    """Save one check the way `netguard check` does, and return its scan id."""
    for host in hosts:
        host.name = ALIASES.get(host.mac) or ANNOUNCED.get(host.ip, (None, None))[0]
    alerts = detector.compare(storage.load_baseline(conn, network_id), hosts, "192.168.1.1")
    devices = [Device(h.ip, h.mac, h.hostname, h.vendor, *ANNOUNCED.get(h.ip, ())) for h in hosts]
    results = {
        h.ip: [
            PortResult(p, PortState.OPEN if p in h.open_ports else PortState.CLOSED, None)
            for p in DEFAULT_CHECK_PORTS
        ]
        for h in hosts
    }
    started_at = finished_at - timedelta(seconds=11)
    scan_id = storage.save_scan(
        conn,
        NETWORK,
        devices,
        started_at,
        finished_at,
        DEFAULT_CHECK_PORTS,
        results,
        gateway="192.168.1.1",
        network_id=network_id,
    )
    storage.save_alerts(conn, scan_id, alerts, finished_at)
    return scan_id


def build(db: Path) -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    with closing(storage.connect(db)) as conn:
        # Yesterday: the first check, accepted as normal.
        first = now - timedelta(hours=26)
        home = storage.create_network(conn, "Home", NETWORK, HOME[0][1], first)
        scan_id = record_check(conn, home, make_hosts(HOME), first)
        storage.save_baseline(conn, home, make_hosts(HOME), first, scan_id=scan_id)
        for mac, alias in ALIASES.items():
            storage.set_alias(conn, mac, alias)

        # Today: a quiet morning, then things change.
        record_check(conn, home, make_hosts(HOME), now - timedelta(hours=9))

        with_guest = make_hosts([*HOME, GUEST_PHONE])
        record_check(conn, home, with_guest, now - timedelta(hours=6))

        for host in with_guest:
            if host.ip == "192.168.1.37":
                host.open_ports.add(23)  # the camera turns on Telnet
            if host.ip == "192.168.1.20":
                host.open_ports.add(3306)  # MySQL started on the laptop
        record_check(conn, home, with_guest, now - timedelta(hours=2, minutes=30))

        # The printer went to sleep.
        latest = [h for h in with_guest if h.ip != "192.168.1.10"]
        record_check(conn, home, latest, now - timedelta(minutes=4))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", type=Path, default=Path("demo.db"), help="default: demo.db")
    args = parser.parse_args()
    if args.db.exists():
        parser.error(f"{args.db} already exists; delete it or choose another --db")
    build(args.db)
    print(f"Wrote a demo network to {args.db}. Try: netguard serve --db {args.db}")


if __name__ == "__main__":
    main()
