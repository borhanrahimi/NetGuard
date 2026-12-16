import argparse
import ipaddress
import re
import socket
import sqlite3
import sys
import time
import urllib.error
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from netguard import __version__, detector, discovery, export, notify, storage, vendors
from netguard.detector import Alert, Host
from netguard.discovery import Device
from netguard.host_info import HostInfo, get_host_info
from netguard.port_scanner import (
    DEFAULT_PORTS,
    DEFAULT_TIMEOUT,
    DEFAULT_WORKERS,
    PortResult,
    PortState,
    parse_ports,
    scan_hosts,
    scan_ports,
)
from netguard.risk import DEFAULT_CHECK_PORTS, Severity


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


def host_name(host: Host) -> str:
    return host.hostname or host.vendor or ""


def print_open_ports(hosts: list[Host]) -> None:
    with_ports = [h for h in hosts if h.open_ports]
    if not with_ports:
        print("No open ports found on any device.")
        return
    print(f"{'IP':<16}{'DEVICE':<30}OPEN PORTS")
    for host in with_ports:
        ports = ", ".join(detector.port_label(p) for p in sorted(host.open_ports))
        print(f"{host.ip:<16}{shorten(host_name(host), 28):<30}{ports}")


def print_alerts(alerts: list[Alert]) -> None:
    for alert in alerts:
        print(f"{alert.severity.value.upper():<10}{alert.message}")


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


def interval(value: str) -> int:
    """argparse type for --interval: "90", "30s", "15m", "2h" -> seconds."""
    match = re.fullmatch(r"(\d+)([smh]?)", value.strip().lower())
    if not match:
        raise argparse.ArgumentTypeError(f"invalid interval {value!r}; use e.g. 30s, 15m, 1h")
    seconds = int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[match[2]]
    if seconds < 10:
        raise argparse.ArgumentTypeError("interval must be at least 10 seconds")
    return seconds


def format_interval(seconds: int) -> str:
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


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
        path = db_path(args)
        with closing(storage.connect(path)) as conn:
            scan_id = storage.save_scan(conn, str(network), devices, started_at, finished_at)
        print(f"Saved as scan #{scan_id} in {path}")
    return 0


@dataclass
class CheckResult:
    network: str
    scan_id: int
    alerts: list[Alert]


def run_check(args: argparse.Namespace, verbose: bool = True) -> CheckResult:
    """Discover, scan ports, compare with the baseline, save, and print the alerts.

    Raises ValueError if the network can't be determined.
    """
    network = args.network or discovery.default_network()
    if verbose:
        print(
            f"Checking {network}: finding devices, then scanning {len(args.ports)} ports on each\n"
        )
    started_at = datetime.now(timezone.utc)
    devices = discovery.discover_devices(network, vendors=vendors.load_vendors())
    port_results = scan_hosts(
        [d.ip for d in devices], args.ports, timeout=args.timeout, workers=args.workers
    )
    finished_at = datetime.now(timezone.utc)

    hosts = [
        Host(
            ip=d.ip,
            mac=d.mac,
            hostname=d.hostname,
            vendor=d.vendor,
            open_ports={r.port for r in port_results[d.ip] if r.state == PortState.OPEN},
            checked_ports=set(args.ports),
        )
        for d in devices
    ]
    if verbose:
        print_open_ports(hosts)
        print()
    open_count = sum(len(h.open_ports) for h in hosts)
    elapsed = (finished_at - started_at).total_seconds()
    print(f"Found {len(devices)} devices with {open_count} open ports in {elapsed:.1f}s")

    with closing(storage.connect(db_path(args))) as conn:
        baseline = storage.load_baseline(conn)
        baseline_networks = storage.baseline_networks(conn)
        # A laptop on another Wi-Fi would otherwise report every home device as
        # gone and every device here as new.
        other_network = bool(baseline_networks) and str(network) not in baseline_networks
        alerts = detector.compare(None if other_network else baseline, hosts)
        scan_id = storage.save_scan(
            conn, str(network), devices, started_at, finished_at, args.ports, port_results
        )
        storage.save_alerts(conn, scan_id, alerts, finished_at)
        baseline_time = storage.baseline_saved_at(conn)

    if other_network:
        known = ", ".join(sorted(baseline_networks))
        print(
            f"The baseline is for {known}, not this network, so only risky services were checked."
        )
    elif baseline is None:
        print("No baseline yet, so only risky services were checked.")
    elif verbose:
        print(f"Compared with the baseline from {format_time(baseline_time)}.")
    print()
    if alerts:
        print_alerts(alerts)
        print(f"\n{detector.summarize(alerts)}")
    elif baseline is not None and not other_network:
        print("All clear: everything matches the baseline.")
    else:
        print("No risky services found.")

    if baseline is None and verbose:
        print(
            "If every device above is yours, run 'netguard baseline save' to mark this as normal."
        )
    print(f"Saved as scan #{scan_id}")
    return CheckResult(str(network), scan_id, alerts)


def build_notifiers(args: argparse.Namespace) -> list:
    """Raises ValueError for bad settings, so they fail before the first scan."""
    notifiers = []
    if args.desktop:
        notifiers.append(notify.DesktopNotifier())
    if args.webhook:
        notifiers.append(notify.WebhookNotifier(args.webhook))
    if args.email:
        notifiers.append(notify.EmailNotifier(args.email))
    return notifiers


def send_notifications(
    notifiers: list, result: CheckResult, args: argparse.Namespace, already_sent: set
) -> None:
    sent, errors = notify.notify(
        notifiers,
        result.alerts,
        result.network,
        min_severity=Severity(args.notify_level),
        already_sent=already_sent,
    )
    for error in errors:
        print(f"Warning: {error}", file=sys.stderr)
    if sent and len(errors) < len(notifiers):
        names = ", ".join(n.name for n in notifiers)
        print(f"Notified ({names}) about {len(sent)} alert(s).")


def cmd_check(args: argparse.Namespace) -> int:
    try:
        notifiers = build_notifiers(args)
        result = run_check(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    send_notifications(notifiers, result, args, already_sent=set())

    if args.fail_on:
        threshold = Severity(args.fail_on)
        if any(a.severity.rank >= threshold.rank for a in result.alerts):
            return 1  # lets cron jobs and scripts react to problems
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    try:
        notifiers = build_notifiers(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"Watching: one check every {format_interval(args.interval)}. Press Ctrl+C to stop.")
    already_sent: set = set()
    runs = 0
    try:
        while True:
            runs += 1
            print(f"\n=== Check {runs} at {format_time(datetime.now(timezone.utc))} ===")
            try:
                result = run_check(args, verbose=False)
            except (ValueError, OSError, sqlite3.Error) as exc:
                # e.g. Wi-Fi off for a moment: report it and try again next time.
                print(f"Error: {exc}", file=sys.stderr)
            else:
                send_notifications(notifiers, result, args, already_sent)
                # Only alerts that are new since the last check are sent, so an
                # alert that stays open doesn't notify every few minutes.
                already_sent = {notify.alert_key(a) for a in result.alerts}

            if args.count and runs >= args.count:
                break
            next_time = datetime.now(timezone.utc) + timedelta(seconds=args.interval)
            print(f"Next check at {format_time(next_time)}.")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped watching.")
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    with closing(storage.connect(db_path(args))) as conn:
        scans = storage.list_scans(conn, limit=args.limit)
    if not scans:
        print("No scans yet. Run 'netguard check' or 'netguard discover'.")
        return 0

    print(f"{'SCAN':<7}{'TIME':<18}{'NETWORK':<20}{'DEVICES':<9}{'PORTS':<7}ALERTS")
    for scan in scans:
        ports = "-" if scan.checked_ports is None else str(len(scan.checked_ports))
        print(
            f"{'#' + str(scan.id):<7}{format_time(scan.finished_at):<18}{scan.network:<20}"
            f"{scan.device_count:<9}{ports:<7}{scan.alert_count}"
        )
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    with closing(storage.connect(db_path(args))) as conn:
        text = export.export(conn, args.kind, args.format)
    if args.output:
        args.output.write_text(text)
        print(f"Exported {args.kind} as {args.format.upper()} to {args.output}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_baseline(args: argparse.Namespace) -> int:
    if args.action == "save":
        return baseline_save(args)

    with closing(storage.connect(db_path(args))) as conn:
        baseline = storage.load_baseline(conn)
        saved_at = storage.baseline_saved_at(conn)
    if baseline is None:
        print("No baseline saved yet. Run 'netguard check', then 'netguard baseline save'.")
        return 0

    print(f"{'IP':<16}{'MAC':<19}{'DEVICE':<30}OPEN PORTS")
    for host in sorted(baseline.values(), key=lambda h: ipaddress.ip_address(h.ip)):
        ports = ", ".join(str(p) for p in sorted(host.open_ports)) or "-"
        print(f"{host.ip:<16}{host.mac:<19}{shorten(host_name(host), 28):<30}{ports}")
    print(f"\n{len(baseline)} known devices, baseline last changed {format_time(saved_at)}")
    return 0


def baseline_save(args: argparse.Namespace) -> int:
    with closing(storage.connect(db_path(args))) as conn:
        if args.scan is not None:
            scan = storage.get_scan(conn, args.scan)
        else:
            latest = storage.list_scans(conn, limit=1)
            scan = latest[0] if latest else None
        if scan is None:
            which = f"scan #{args.scan}" if args.scan is not None else "any scan"
            print(f"Error: could not find {which}. Run 'netguard check' first.", file=sys.stderr)
            return 1

        hosts = storage.load_scan_hosts(conn, scan.id)
        count = storage.save_baseline(
            conn, hosts, datetime.now(timezone.utc), scan_id=scan.id, merge=args.merge
        )

    action = "Added" if args.merge else "Saved"
    print(
        f"{action} {count} devices to the baseline "
        f"from scan #{scan.id} ({format_time(scan.finished_at)})."
    )
    if len(hosts) > count:
        print(f"Skipped {len(hosts) - count} device(s) without a MAC address.")
    if scan.checked_ports is None:
        print(
            "Note: that scan came from 'netguard discover' and did not check ports, so port "
            "changes on these devices won't be detected. Use 'netguard check' and save again."
        )
    return 0


def cmd_alerts(args: argparse.Namespace) -> int:
    with closing(storage.connect(db_path(args))) as conn:
        stored = storage.list_alerts(conn, limit=args.limit, min_severity=Severity(args.severity))
    if not stored:
        print("No alerts yet.")
        return 0

    print(f"{'TIME':<18}{'SCAN':<7}{'SEVERITY':<10}MESSAGE")
    for item in stored:
        print(
            f"{format_time(item.created_at):<18}{'#' + str(item.scan_id):<7}"
            f"{item.alert.severity.value.upper():<10}{item.alert.message}"
        )
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn

        from netguard.api import create_app
    except ImportError:
        print(
            "Error: the dashboard needs the web extras. Install them with:\n"
            '  pip install -e ".[web]"',
            file=sys.stderr,
        )
        return 2

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"Warning: listening on {args.host}. The dashboard has no login, so anyone who can "
            "reach this address can see your devices and alerts.",
            file=sys.stderr,
        )
    print(f"NetGuard dashboard: http://{args.host}:{args.port}  (API docs: /docs, Ctrl+C to stop)")
    uvicorn.run(create_app(db_path(args)), host=args.host, port=args.port, log_level="warning")
    return 0


def db_path(args: argparse.Namespace) -> Path:
    return args.db or storage.default_db_path()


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


def add_check_options(parser: argparse.ArgumentParser, db_help: str) -> None:
    """Options shared by 'check' and 'watch'."""
    parser.add_argument(
        "-n",
        "--network",
        type=network_arg,
        help="network to check, e.g. 192.168.1.0/24 (default: the /24 around this computer)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        type=port_list,
        default=DEFAULT_CHECK_PORTS,
        help=f"ports to scan on each device (default: {len(DEFAULT_CHECK_PORTS)} common and "
        "risky ports)",
    )
    parser.add_argument(
        "--timeout",
        type=positive_float,
        default=DEFAULT_TIMEOUT,
        help="seconds to wait per port (default: %(default)s)",
    )
    parser.add_argument(
        "--workers",
        type=positive_int,
        default=DEFAULT_WORKERS,
        help="number of ports to check at the same time (default: %(default)s)",
    )
    parser.add_argument("--db", type=Path, help=db_help)

    alerts = parser.add_argument_group("notifications")
    alerts.add_argument("--desktop", action="store_true", help="show a desktop notification")
    alerts.add_argument(
        "--webhook", metavar="URL", help="POST alerts as JSON (Slack, Discord, ...)"
    )
    alerts.add_argument(
        "--email",
        metavar="ADDRESS",
        help="email alerts; needs NETGUARD_SMTP_HOST and related environment variables",
    )
    alerts.add_argument(
        "--notify-level",
        choices=[s.value for s in Severity],
        default=Severity.WARNING.value,
        help="only notify about alerts at or above this level (default: %(default)s)",
    )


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

    db_help = "database file (default: ~/.netguard/netguard.db)"

    check = subparsers.add_parser(
        "check", help="find devices, scan their ports, and compare with the baseline"
    )
    add_check_options(check, db_help)
    check.add_argument(
        "--fail-on",
        choices=[Severity.WARNING.value, Severity.CRITICAL.value],
        help="exit with code 1 if there is an alert at this level or above (for scripts and cron)",
    )
    check.set_defaults(func=cmd_check)

    watch = subparsers.add_parser("watch", help="run 'check' again and again on a schedule")
    watch.add_argument(
        "-i",
        "--interval",
        type=interval,
        default=15 * 60,
        help="time between checks, e.g. 30s, 15m, 1h (default: 15m)",
    )
    watch.add_argument(
        "--count", type=positive_int, help="stop after this many checks (default: run until Ctrl+C)"
    )
    add_check_options(watch, db_help)
    watch.set_defaults(func=cmd_watch)

    history = subparsers.add_parser("history", help="list past scans")
    history.add_argument(
        "--limit", type=positive_int, default=20, help="how many to show (default: %(default)s)"
    )
    history.add_argument("--db", type=Path, help=db_help)
    history.set_defaults(func=cmd_history)

    export_parser = subparsers.add_parser("export", help="export history as JSON or CSV")
    export_parser.add_argument("kind", choices=export.KINDS, help="what to export")
    export_parser.add_argument(
        "-f", "--format", choices=export.FORMATS, default="json", help="default: %(default)s"
    )
    export_parser.add_argument(
        "-o", "--output", type=Path, help="file to write (default: print to the terminal)"
    )
    export_parser.add_argument("--db", type=Path, help=db_help)
    export_parser.set_defaults(func=cmd_export)

    baseline = subparsers.add_parser(
        "baseline", help="show the baseline (the known-good network), or save it with 'save'"
    )
    baseline.add_argument("--db", type=Path, help=db_help)
    baseline.set_defaults(func=cmd_baseline)
    baseline_actions = baseline.add_subparsers(dest="action", metavar="ACTION")
    baseline_save_parser = baseline_actions.add_parser(
        "save", help="mark the devices and open ports of a scan as normal"
    )
    baseline_save_parser.add_argument(
        "--scan", type=positive_int, help="scan id to use (default: the latest scan)"
    )
    baseline_save_parser.add_argument(
        "--merge",
        action="store_true",
        help="add to the existing baseline instead of replacing it (keeps devices that are off)",
    )
    # SUPPRESS: don't overwrite a --db given before "save" with this option's default.
    baseline_save_parser.add_argument("--db", type=Path, default=argparse.SUPPRESS, help=db_help)

    alerts = subparsers.add_parser("alerts", help="list recent alerts")
    alerts.add_argument(
        "--limit", type=positive_int, default=20, help="how many to show (default: %(default)s)"
    )
    alerts.add_argument(
        "--severity",
        choices=[s.value for s in Severity],
        default=Severity.INFO.value,
        help="only show alerts at or above this level (default: %(default)s)",
    )
    alerts.add_argument("--db", type=Path, help=db_help)
    alerts.set_defaults(func=cmd_alerts)

    serve = subparsers.add_parser("serve", help="start the web dashboard and REST API")
    serve.add_argument(
        "--host",
        default="127.0.0.1",
        help="address to listen on (default: %(default)s, only this computer)",
    )
    serve.add_argument(
        "--port", type=positive_int, default=8000, help="port to listen on (default: %(default)s)"
    )
    serve.add_argument("--db", type=Path, help=db_help)
    serve.set_defaults(func=cmd_serve)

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
