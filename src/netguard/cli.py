import argparse
import ipaddress
import socket
import sys
import time
import urllib.error
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from netguard import __version__, discovery, storage, vendors
from netguard.discovery import Device
from netguard.host_info import HostInfo, get_host_info
from netguard.port_scanner import (
    DEFAULT_PORTS,
    DEFAULT_TIMEOUT,
    DEFAULT_WORKERS,
    PortResult,
    PortState,
    parse_ports,
    scan_ports,
)


def print_host_info(info: HostInfo) -> None:
    print("=== NETWORK INFORMATION ===")
    print(f"Computer name: {info.hostname}")
    if info.local_ip:
        print(f"Local IP address: {info.local_ip}")
    else:
        print("Unable to detect local IP address.")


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
    print(f"{'IP':<16}{'MAC':<19}{'VENDOR':<28}HOSTNAME")
    for device in devices:
        vendor = shorten(device.vendor or "unknown", 26)
        print(f"{device.ip:<16}{device.mac or 'unknown':<19}{vendor:<28}{device.hostname or ''}")


def print_stored_devices(devices: list[storage.StoredDevice]) -> None:
    print(f"{'IP':<16}{'MAC':<19}{'VENDOR':<28}{'HOSTNAME':<26}LAST SEEN")
    for device in devices:
        vendor = shorten(device.vendor or "unknown", 26)
        hostname = shorten(device.hostname or "", 24)
        print(
            f"{device.ip:<16}{device.mac:<19}{vendor:<28}{hostname:<26}"
            f"{format_time(device.last_seen)}"
        )


def shorten(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def format_time(moment: datetime) -> str:
    """Show a stored (UTC) timestamp in the user's local time zone."""
    return moment.astimezone().strftime("%Y-%m-%d %H:%M")


def port_list(value: str) -> list[int]:
    """argparse type for --ports, so bad input becomes a clean usage error."""
    try:
        return parse_ports(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def network_arg(value: str) -> ipaddress.IPv4Network:
    """argparse type for --network."""
    try:
        return discovery.parse_network(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


def cmd_info(args: argparse.Namespace) -> int:
    print_host_info(get_host_info())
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
    results = scan_ports(ip, args.ports, timeout=args.timeout, workers=args.workers)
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
        network, timeout=args.timeout, workers=args.workers, vendors=vendor_table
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
        db_path = args.db or storage.default_db_path()
        with closing(storage.connect(db_path)) as conn:
            scan_id = storage.save_scan(conn, str(network), devices, started_at, finished_at)
        print(f"Saved as scan #{scan_id} in {db_path}")
    return 0


def cmd_devices(args: argparse.Namespace) -> int:
    db_path = args.db or storage.default_db_path()
    if not Path(db_path).exists():
        print("No devices saved yet. Run 'netguard discover' first.")
        return 0

    with closing(storage.connect(db_path)) as conn:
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netguard",
        description="Lightweight network monitoring and security tool.",
        epilog="Only scan networks you own or have permission to test.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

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
        default=DEFAULT_PORTS,
        help='ports to scan, e.g. "22,80,443" or "1-1024" (default: a few common ports)',
    )
    scan.add_argument(
        "--timeout",
        type=positive_float,
        default=DEFAULT_TIMEOUT,
        help="seconds to wait per port (default: %(default)s)",
    )
    scan.add_argument(
        "--workers",
        type=positive_int,
        default=DEFAULT_WORKERS,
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
    discover.add_argument(
        "--db", type=Path, help="database file (default: ~/.netguard/netguard.db)"
    )
    discover.add_argument(
        "--no-save", action="store_true", help="print the results without saving them"
    )
    discover.set_defaults(func=cmd_discover)

    devices = subparsers.add_parser("devices", help="list devices saved by earlier discoveries")
    devices.add_argument("--db", type=Path, help="database file (default: ~/.netguard/netguard.db)")
    devices.set_defaults(func=cmd_devices)

    update_vendors = subparsers.add_parser(
        "update-vendors", help="download the MAC address vendor list from the IEEE"
    )
    update_vendors.set_defaults(func=cmd_update_vendors)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 1
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
