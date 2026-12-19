"""The `netguard` command.

Each module registers its own subcommands:

- scanning:   info, scan, discover, devices, update-vendors
- monitoring: check, watch, alerts, history, export
- baseline:   baseline, baseline save
- risks:      accept, accepted, unaccept
- identity:   name, networks
- web:        serve
"""

import argparse

from netguard import __version__
from netguard.cli import baseline, identity, monitoring, risks, scanning, web


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netguard",
        description="Lightweight network monitoring and security tool.",
        epilog="Only scan networks you own or have permission to test.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")
    for module in (scanning, monitoring, baseline, risks, identity, web):
        module.register(subparsers)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 1
    return args.func(args)
