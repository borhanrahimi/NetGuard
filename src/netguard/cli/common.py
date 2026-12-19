"""Helpers shared by the command modules: argument types and output formatting."""

import argparse
import ipaddress
import re
from datetime import datetime
from pathlib import Path

from netguard import discovery, storage
from netguard.detector import Host
from netguard.networks import NetworkProfile
from netguard.port_scanner import parse_ports

DB_HELP = "database file (default: ~/.netguard/netguard.db)"


# --- argparse types: bad input becomes a clean usage error, not a traceback ------


def port_list(value: str) -> list[int]:
    """--ports "22,80,8000-8010" -> a sorted list of ports."""
    try:
        return parse_ports(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def network_arg(value: str) -> ipaddress.IPv4Network:
    """--network "192.168.1.0/24"."""
    try:
        return discovery.parse_network(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def interval(value: str) -> int:
    """--interval "90", "30s", "15m", "2h" -> seconds."""
    match = re.fullmatch(r"(\d+)([smh]?)", value.strip().lower())
    if not match:
        raise argparse.ArgumentTypeError(f"invalid interval {value!r}; use e.g. 30s, 15m, 1h")
    seconds = int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[match[2]]
    if seconds < 10:
        raise argparse.ArgumentTypeError("interval must be at least 10 seconds")
    return seconds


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


def add_db_option(parser: argparse.ArgumentParser, keep_parent_value: bool = False) -> None:
    """Add --db. keep_parent_value is for nested subcommands like 'baseline save':
    argparse would otherwise overwrite a --db given before 'save' with None."""
    default = argparse.SUPPRESS if keep_parent_value else None
    parser.add_argument("--db", type=Path, default=default, help=DB_HELP)


def db_path(args: argparse.Namespace) -> Path:
    return args.db or storage.default_db_path()


# --- Output formatting -----------------------------------------------------------


def shorten(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def format_time(moment: datetime) -> str:
    """Show a stored (UTC) timestamp in the user's local time zone."""
    return moment.astimezone().strftime("%Y-%m-%d %H:%M")


def format_interval(seconds: int) -> str:
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def network_label(profile: NetworkProfile) -> str:
    """ "Home (192.168.1.0/24)", or just the range while the network has no name."""
    return profile.cidr if profile.name == profile.cidr else f"{profile.name} ({profile.cidr})"


def host_name(host: Host) -> str:
    return host.name or host.hostname or host.vendor or ""


def add_mdns_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--no-mdns",
        dest="mdns",
        action="store_false",
        help="don't ask devices for their names over mDNS / Bonjour",
    )
