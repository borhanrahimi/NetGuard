"""One-off look-arounds: info, scan, discover, devices, update-vendors."""

import argparse
import socket
import sys
import time
import urllib.error
from contextlib import closing
from datetime import datetime, timezone

from netguard import discovery, host_info, port_scanner, storage, vendors
from netguard.cli.common import (
    add_db_option,
    add_mdns_option,
    db_path,
    format_time,
    network_arg,
    port_list,
    positive_float,
    positive_int,
    shorten,
)
from netguard.discovery import Device
from netguard.port_scanner import PortResult, PortState


def register(subparsers: argparse._SubParsersAction) -> None:
    info = subparsers.add_parser("info", help="show this computer's hostname and local IP")
    info.set_defaults(func=cmd_info)

    scan = subparsers.add_parser("scan", help="scan TCP ports on a host")
    scan.add_argument(
        "--host", default="127.0.0.1", help="host name or IP to scan (default: %(default)s)"
    )
    scan.add_argument(
        "-p",
        "--ports",
        type=port_list,
        default=port_scanner.DEFAULT_PORTS,
        help='ports to scan, e.g. "22,80,443" or "1-1024" (default: a few common ports)',
    )
    scan.add_argument(
        "--timeout",
        type=positive_float,
        default=port_scanner.DEFAULT_TIMEOUT,
        help="seconds to wait per port (default: %(default)s)",
    )
    scan.add_argument(
        "--workers",
        type=positive_int,
        default=port_scanner.DEFAULT_WORKERS,
        help="number of ports to check at the same time (default: %(default)s)",
    )
    scan.add_argument(
        "-a", "--all", action="store_true", help="also list closed and filtered ports"
    )
    scan.set_defaults(func=cmd_scan)

    discover = subparsers.add_parser("discover", help="find devices on the local network")
    discover.add_argument(
        "-n",
        "--network",
        type=network_arg,
        help="network to sweep, e.g. 192.168.1.0/24 (default: the /24 around this computer)",
    )
    discover.add_argument(
        "--timeout",
        type=positive_float,
        default=discovery.DEFAULT_TIMEOUT,
        help="seconds to wait for each ping reply (default: %(default)s)",
    )
    discover.add_argument(
        "--workers",
        type=positive_int,
        default=discovery.DEFAULT_WORKERS,
        help="number of hosts to ping at the same time (default: %(default)s)",
    )
    add_mdns_option(discover)
    add_db_option(discover)
    discover.add_argument(
        "--no-save", action="store_true", help="print the results without saving them"
    )
    discover.set_defaults(func=cmd_discover)

    devices = subparsers.add_parser("devices", help="list devices saved by earlier discoveries")
    add_db_option(devices)
    devices.set_defaults(func=cmd_devices)

    update_vendors = subparsers.add_parser(
        "update-vendors", help="download the MAC address vendor list from the IEEE"
    )
    update_vendors.set_defaults(func=cmd_update_vendors)


# --- Commands --------------------------------------------------------------------


def cmd_info(args: argparse.Namespace) -> int:
    info = host_info.get_host_info()
    print("=== NETWORK INFORMATION ===")
    print(f"Computer name: {info.hostname}")
    if info.local_ip:
        print(f"Local IP address: {info.local_ip}")
    else:
        print("Unable to detect local IP address.")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        # Resolve once up front instead of once per port.
        ip = socket.gethostbyname(args.host)
    except socket.gaierror:
        print(f"Error: could not resolve host {args.host!r}", file=sys.stderr)
        return 2

    target = args.host if ip == args.host else f"{args.host} ({ip})"
    print(f"Scanning {target}: {len(args.ports)} ports\n")

    start = time.perf_counter()
    results = port_scanner.scan_ports(ip, args.ports, timeout=args.timeout, workers=args.workers)
    elapsed = time.perf_counter() - start

    print_port_results(results, show_all=args.all)
    print_scan_summary(results, elapsed)
    return 0


def cmd_discover(args: argparse.Namespace) -> int:
    try:
        network = args.network or discovery.default_network()
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"Discovering devices on {network} ({network.num_addresses - 2} addresses)\n")
    vendor_table = vendors.load_vendors()

    started_at = datetime.now(timezone.utc)
    devices = discovery.discover_devices(
        network,
        timeout=args.timeout,
        workers=args.workers,
        vendors=vendor_table,
        use_mdns=args.mdns,
    )
    finished_at = datetime.now(timezone.utc)

    if devices:
        print_devices(devices)
    else:
        print("No devices found.")
    elapsed = (finished_at - started_at).total_seconds()
    print(f"\nFound {len(devices)} devices in {elapsed:.2f}s")
    if not vendor_table:
        print("Tip: run 'netguard update-vendors' to show device manufacturers.")

    if not args.no_save:
        path = db_path(args)
        with closing(storage.connect(path)) as conn:
            scan_id = storage.save_scan(conn, str(network), devices, started_at, finished_at)
        print(f"Saved as scan #{scan_id} in {path}")
    return 0


def cmd_devices(args: argparse.Namespace) -> int:
    path = db_path(args)
    if not path.exists():
        print("No devices saved yet. Run 'netguard discover' first.")
        return 0

    with closing(storage.connect(path)) as conn:
        devices = storage.list_devices(conn)
        scans = storage.list_scans(conn, limit=1)

    if not devices:
        print("No devices saved yet. Run 'netguard discover' first.")
        return 0
    print_stored_devices(devices)
    print(f"\n{len(devices)} known devices", end="")
    if scans:
        print(f", last scan #{scans[0].id} at {format_time(scans[0].finished_at)}", end="")
    print()
    return 0


def cmd_update_vendors(args: argparse.Namespace) -> int:
    path = vendors.default_vendor_file()
    print(f"Downloading the IEEE vendor list from {vendors.OUI_URL} ...")
    try:
        count = vendors.download_vendors(path)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"Error: could not update the vendor list: {exc}", file=sys.stderr)
        return 1
    print(f"Saved {count} vendors to {path}")
    return 0


# --- Output ----------------------------------------------------------------------


def print_port_results(results: list[PortResult], show_all: bool) -> None:
    shown = results if show_all else [r for r in results if r.state == PortState.OPEN]
    if not shown:
        print("No open ports found.")
        return

    print(f"{'PORT':<8}{'STATE':<10}SERVICE")
    for result in shown:
        print(f"{result.port:<8}{result.state.value:<10}{result.service or 'unknown'}")


def print_scan_summary(results: list[PortResult], elapsed: float) -> None:
    counts = {state: 0 for state in PortState}
    for result in results:
        counts[result.state] += 1
    summary = ", ".join(f"{counts[state]} {state.value}" for state in PortState)
    print(f"\nScanned {len(results)} ports in {elapsed:.2f}s: {summary}")


def print_devices(devices: list[Device]) -> None:
    print(f"{'IP':<16}{'MAC':<19}{'VENDOR':<26}{'TYPE':<14}NAME")
    for device in devices:
        vendor = shorten(device.vendor or "unknown", 24)
        kind = shorten(device.device_type or "", 12)
        name = device.mdns_name or device.hostname or ""
        print(f"{device.ip:<16}{device.mac or 'unknown':<19}{vendor:<26}{kind:<14}{name}")


def print_stored_devices(devices: list[storage.StoredDevice]) -> None:
    print(f"{'IP':<16}{'MAC':<19}{'VENDOR':<26}{'TYPE':<14}{'NAME':<28}LAST SEEN")
    for device in devices:
        vendor = shorten(device.vendor or "unknown", 24)
        kind = shorten(device.device_type or "", 12)
        name = shorten(device.name or device.hostname or "", 26)
        print(
            f"{device.ip:<16}{device.mac:<19}{vendor:<26}{kind:<14}{name:<28}"
            f"{format_time(device.last_seen)}"
        )
