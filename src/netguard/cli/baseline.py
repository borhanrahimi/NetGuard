"""The known-good network: 'baseline' shows it, 'baseline save' sets it."""

import argparse
import ipaddress
import sys
from contextlib import closing
from datetime import datetime, timezone

from netguard import storage
from netguard.cli.common import (
    add_db_option,
    db_path,
    format_time,
    host_name,
    positive_int,
    shorten,
)


def register(subparsers: argparse._SubParsersAction) -> None:
    baseline = subparsers.add_parser(
        "baseline", help="show the baseline (the known-good network), or save it with 'save'"
    )
    add_db_option(baseline)
    baseline.set_defaults(func=cmd_baseline)

    actions = baseline.add_subparsers(dest="action", metavar="ACTION")
    save = actions.add_parser("save", help="mark the devices and open ports of a scan as normal")
    save.add_argument("--scan", type=positive_int, help="scan id to use (default: the latest scan)")
    save.add_argument(
        "--merge",
        action="store_true",
        help="add to the existing baseline instead of replacing it (keeps devices that are off)",
    )
    add_db_option(save, keep_parent_value=True)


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
