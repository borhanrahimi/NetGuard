"""Watching the network over time: check, watch, alerts, history, export."""

import argparse
import ipaddress
import sqlite3
import sys
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from netguard import (
    activity,
    detector,
    discovery,
    export,
    host_info,
    networks,
    notify,
    port_scanner,
    storage,
    vendors,
)
from netguard.cli.common import (
    add_db_option,
    add_mdns_option,
    db_path,
    format_interval,
    format_time,
    host_name,
    interval,
    network_arg,
    network_label,
    port_list,
    positive_float,
    positive_int,
    shorten,
)
from netguard.detector import Alert, Host
from netguard.port_scanner import PortState
from netguard.risk import DEFAULT_CHECK_PORTS, Severity


def register(subparsers: argparse._SubParsersAction) -> None:
    check = subparsers.add_parser(
        "check", help="find devices, scan their ports, and compare with the baseline"
    )
    add_check_options(check)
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
    add_check_options(watch)
    watch.set_defaults(func=cmd_watch)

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
    add_db_option(alerts)
    alerts.set_defaults(func=cmd_alerts)

    history = subparsers.add_parser("history", help="list past scans")
    history.add_argument(
        "--limit", type=positive_int, default=20, help="how many to show (default: %(default)s)"
    )
    add_db_option(history)
    history.set_defaults(func=cmd_history)

    export_parser = subparsers.add_parser("export", help="export history as JSON or CSV")
    export_parser.add_argument("kind", choices=export.KINDS, help="what to export")
    export_parser.add_argument(
        "-f", "--format", choices=export.FORMATS, default="json", help="default: %(default)s"
    )
    export_parser.add_argument(
        "-o", "--output", type=Path, help="file to write (default: print to the terminal)"
    )
    add_db_option(export_parser)
    export_parser.set_defaults(func=cmd_export)


def add_check_options(parser: argparse.ArgumentParser) -> None:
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
        default=port_scanner.DEFAULT_TIMEOUT,
        help="seconds to wait per port (default: %(default)s)",
    )
    parser.add_argument(
        "--workers",
        type=positive_int,
        default=port_scanner.DEFAULT_WORKERS,
        help="number of ports to check at the same time (default: %(default)s)",
    )
    add_mdns_option(parser)
    add_db_option(parser)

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


# --- check and watch -------------------------------------------------------------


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
    gateway = host_info.get_default_gateway()
    if gateway and ipaddress.ip_address(gateway) not in network:
        gateway = None  # the router of some other network; it can't be checked here
    devices = discovery.discover_devices(
        network, vendors=vendors.load_vendors(), use_mdns=args.mdns
    )
    for device in devices:
        if device.ip == gateway:
            device.device_type = "router"  # routers often look like computers over mDNS
    port_results = port_scanner.scan_hosts(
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
            name=d.mdns_name,
        )
        for d in devices
    ]
    gateway_mac = next((d.mac for d in devices if d.ip == gateway and d.mac), None)

    with closing(storage.connect(db_path(args))) as conn:
        # Names the user gave their devices win over announced ones.
        aliases = {d.mac: d.alias for d in storage.list_devices(conn) if d.alias}
        for host in hosts:
            host.name = aliases.get(host.mac) or host.name
        profiles = storage.list_networks(conn)
        profile = networks.recognize(
            profiles,
            str(network),
            gateway_mac,
            {d.mac for d in devices if d.mac},
            storage.baseline_macs(conn),
        )
        baseline = storage.load_baseline(conn, profile.id) if profile else None
        baseline_time = storage.baseline_saved_at(conn, profile.id) if profile else None
        rotated = detector.match_rotated_macs(baseline, hosts) if baseline else {}

        history = storage.presence_history(conn, str(network), finished_at - activity.LOOKBACK)
        accepted = {risk.key for risk in storage.list_accepted_risks(conn)}
        alerts = detector.compare(baseline, hosts, gateway)
        alerts += activity.unusual_time_alerts(history, hosts, finished_at)
        alerts, hidden = detector.remove_accepted(detector.sort_alerts(alerts), accepted)

        scan_id = storage.save_scan(
            conn,
            str(network),
            devices,
            started_at,
            finished_at,
            args.ports,
            port_results,
            gateway=gateway,
            network_id=profile.id if profile else None,
        )
        storage.save_alerts(conn, scan_id, alerts, finished_at)
        for new_mac, old_mac in rotated.items():
            storage.move_device_identity(conn, profile.id, old_mac, new_mac)

    if verbose:
        print_open_ports(hosts)
        print()
    open_count = sum(len(h.open_ports) for h in hosts)
    elapsed = (finished_at - started_at).total_seconds()
    print(f"Found {len(devices)} devices with {open_count} open ports in {elapsed:.1f}s")

    # A laptop on another Wi-Fi would otherwise report every home device as gone
    # and every device there as new, so each network has its own baseline.
    if profile is not None and baseline is not None:
        if verbose:
            print(
                f"Compared with the baseline of {network_label(profile)} "
                f"from {format_time(baseline_time)}."
            )
    elif any(p.baseline_devices for p in profiles):
        known = ", ".join(network_label(p) for p in profiles if p.baseline_devices)
        print(
            "This network has no baseline yet, so only risky services were checked. "
            f"Known networks: {known}."
        )
    else:
        print("No baseline yet, so only risky services were checked.")
    print()
    if alerts:
        print_alerts(alerts)
        print(f"\n{detector.summarize(alerts)}")
    elif baseline is not None:
        print("All clear: everything matches the baseline.")
    else:
        print("No risky services found.")
    if hidden:
        noun = "alert" if hidden == 1 else "alerts"
        print(f"{hidden} accepted {noun} not shown (see 'netguard accepted').")

    if baseline is None and verbose:
        print(
            "If every device above is yours, run 'netguard baseline save --name NAME' "
            "to mark this network as normal (e.g. --name Home)."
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


# --- alerts, history, export -----------------------------------------------------


def cmd_alerts(args: argparse.Namespace) -> int:
    with closing(storage.connect(db_path(args))) as conn:
        stored = storage.list_alerts(conn, limit=args.limit, min_severity=Severity(args.severity))
    if not stored:
        print("No alerts yet.")
        return 0

    print(f"{'ID':<7}{'TIME':<18}{'SCAN':<7}{'SEVERITY':<10}MESSAGE")
    for item in stored:
        print(
            f"{item.id:<7}{format_time(item.created_at):<18}{'#' + str(item.scan_id):<7}"
            f"{item.alert.severity.value.upper():<10}{item.alert.message}"
        )
    print("\nTo stop an alert about something you intended: netguard accept ID")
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


# --- Output ----------------------------------------------------------------------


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
