"""The known-good network: 'baseline' shows it, 'baseline save' sets it.

Each network (home, office, ...) has its own baseline; see netguard.networks.
"""

import argparse
import ipaddress
import sys
from contextlib import closing
from datetime import datetime, timezone

from netguard import networks, storage
from netguard.cli.common import (
    add_db_option,
    db_path,
    format_time,
    host_name,
    network_label,
    positive_int,
    shorten,
)


def register(subparsers: argparse._SubParsersAction) -> None:
    baseline = subparsers.add_parser(
        "baseline", help="show the baselines (the known-good networks), or save one with 'save'"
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
    save.add_argument("--name", help="a name for this network, e.g. Home or Office")
    add_db_option(save, keep_parent_value=True)


def cmd_baseline(args: argparse.Namespace) -> int:
    if args.action == "save":
        return baseline_save(args)

    with closing(storage.connect(db_path(args))) as conn:
        profiles = [p for p in storage.list_networks(conn) if p.baseline_devices]
        if not profiles:
            print("No baseline saved yet. Run 'netguard check', then 'netguard baseline save'.")
            return 0
        for number, profile in enumerate(profiles):
            baseline = storage.load_baseline(conn, profile.id) or {}
            saved_at = storage.baseline_saved_at(conn, profile.id)
            if number:
                print()
            router = f", router {profile.gateway_mac}" if profile.gateway_mac else ""
            print(f"=== {network_label(profile)}{router} ===")
            print(f"{'IP':<16}{'MAC':<19}{'DEVICE':<30}OPEN PORTS")
            for host in sorted(baseline.values(), key=lambda h: ipaddress.ip_address(h.ip)):
                ports = ", ".join(str(p) for p in sorted(host.open_ports)) or "-"
                print(f"{host.ip:<16}{host.mac:<19}{shorten(host_name(host), 28):<30}{ports}")
            print(f"{len(baseline)} known devices, baseline last changed {format_time(saved_at)}")
    return 0


def baseline_save(args: argparse.Namespace) -> int:
    now = datetime.now(timezone.utc)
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
        gateway_mac = next((h.mac for h in hosts if h.ip == scan.gateway and h.mac), None)
        network_id = scan.network_id
        if network_id is None:
            # Not recognized when it was checked: maybe now, otherwise it's a new network.
            profile = networks.recognize(
                storage.list_networks(conn),
                scan.network,
                gateway_mac,
                {h.mac for h in hosts if h.mac},
                storage.baseline_macs(conn),
            )
            if profile is not None:
                network_id = profile.id
            else:
                name = args.name or scan.network
                network_id = storage.create_network(conn, name, scan.network, gateway_mac, now)
            storage.set_scan_network(conn, scan.id, network_id)
        # Saving is the user saying "this is normal", including the router it saw.
        storage.update_network(conn, network_id, name=args.name, gateway_mac=gateway_mac)
        count = storage.save_baseline(
            conn, network_id, hosts, now, scan_id=scan.id, merge=args.merge
        )
        profile = storage.get_network(conn, network_id)

    action = "Added" if args.merge else "Saved"
    print(
        f"{action} {count} devices to the baseline of {network_label(profile)} "
        f"from scan #{scan.id} ({format_time(scan.finished_at)})."
    )
    if profile.name == profile.cidr and not args.name:
        print(
            "Tip: name this network with 'netguard networks rename "
            f"{profile.id} Home' (or Office, ...)."
        )
    if len(hosts) > count:
        print(f"Skipped {len(hosts) - count} device(s) without a MAC address.")
    if scan.checked_ports is None:
        print(
            "Note: that scan came from 'netguard discover' and did not check ports, so port "
            "changes on these devices won't be detected. Use 'netguard check' and save again."
        )
    return 0
