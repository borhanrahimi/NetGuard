"""Who is who: 'name' a device, list and manage saved 'networks'."""

import argparse
import sys
from contextlib import closing

from netguard import storage
from netguard.cli.common import add_db_option, db_path, format_time, positive_int, shorten


def register(subparsers: argparse._SubParsersAction) -> None:
    name = subparsers.add_parser("name", help='give a device your own name, e.g. "Office printer"')
    name.add_argument("device", help="the device's IP or MAC address")
    name.add_argument("name", nargs="?", help="the new name (leave out with --clear)")
    name.add_argument("--clear", action="store_true", help="remove the name you gave it")
    add_db_option(name)
    name.set_defaults(func=cmd_name)

    nets = subparsers.add_parser("networks", help="list saved networks, or rename / remove one")
    add_db_option(nets)
    nets.set_defaults(func=cmd_networks, action=None)
    actions = nets.add_subparsers(dest="action", metavar="ACTION")
    rename = actions.add_parser("rename", help="give a network a new name")
    rename.add_argument("network_id", type=positive_int, help="ID from 'netguard networks'")
    rename.add_argument("name", help="e.g. Home or Office")
    add_db_option(rename, keep_parent_value=True)
    remove = actions.add_parser("remove", help="forget a network and its baseline")
    remove.add_argument("network_id", type=positive_int, help="ID from 'netguard networks'")
    add_db_option(remove, keep_parent_value=True)


def cmd_name(args: argparse.Namespace) -> int:
    if args.clear == bool(args.name):
        print("Error: give a name, or --clear to remove one.", file=sys.stderr)
        return 2
    new_name = args.name.strip() if args.name else None
    with closing(storage.connect(db_path(args))) as conn:
        device = storage.find_device(conn, args.device)
        if device is None:
            print(
                f"Error: no known device at {args.device}. See 'netguard devices'.",
                file=sys.stderr,
            )
            return 1
        storage.set_alias(conn, device.mac, new_name)

    if new_name:
        print(f'Named {device.ip} ({device.mac}) "{new_name}".')
    else:
        shown = device.mdns_name or device.hostname or device.vendor or "no name"
        print(f"Removed the name of {device.ip} ({device.mac}); it shows as {shown} again.")
    return 0


def cmd_networks(args: argparse.Namespace) -> int:
    with closing(storage.connect(db_path(args))) as conn:
        if args.action == "rename":
            if storage.get_network(conn, args.network_id) is None:
                return no_such_network(args.network_id)
            storage.update_network(conn, args.network_id, name=args.name)
            print(f"Renamed network {args.network_id} to {args.name}.")
            return 0
        if args.action == "remove":
            if not storage.remove_network(conn, args.network_id):
                return no_such_network(args.network_id)
            print(f"Removed network {args.network_id} and its baseline (scans are kept).")
            return 0

        profiles = storage.list_networks(conn)
    if not profiles:
        print("No networks saved yet. Run 'netguard check', then 'netguard baseline save'.")
        return 0
    print(f"{'ID':<5}{'NAME':<22}{'NETWORK':<20}{'ROUTER MAC':<19}{'BASELINE':<10}CREATED")
    for p in profiles:
        print(
            f"{p.id:<5}{shorten(p.name, 20):<22}{p.cidr:<20}{p.gateway_mac or '-':<19}"
            f"{p.baseline_devices:<10}{format_time(p.created_at)}"
        )
    return 0


def no_such_network(network_id: int) -> int:
    print(f"Error: no network with ID {network_id}. See 'netguard networks'.", file=sys.stderr)
    return 1
