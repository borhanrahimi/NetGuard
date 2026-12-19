"""Accepted risks: 'accept' an intended alert, list with 'accepted', undo with 'unaccept'."""

import argparse
import sys
from contextlib import closing
from datetime import datetime, timezone

from netguard import detector, storage
from netguard.cli.common import add_db_option, db_path, format_time, positive_int, shorten
from netguard.detector import AlertKind
from netguard.storage import AcceptedRisk

# Why an alert can't be accepted, and what to do instead.
NOT_ACCEPTABLE = {
    AlertKind.NEW_DEVICE: "if the device is yours, add it with 'netguard baseline save --merge'",
    AlertKind.DEVICE_OFFLINE: "if the device is gone for good, run 'netguard baseline save'",
    AlertKind.PORT_CLOSED: "save the baseline again to record the closed port",
    AlertKind.MAC_CHANGED: "nothing to accept: the baseline already follows the new MAC",
    AlertKind.GATEWAY_CHANGED: (
        "a changed router MAC is never accepted; if you replaced the router, "
        "run 'netguard baseline save'"
    ),
}


def register(subparsers: argparse._SubParsersAction) -> None:
    accept = subparsers.add_parser(
        "accept", help="stop warning about an alert you intended (e.g. a port you opened)"
    )
    accept.add_argument("alert_id", type=positive_int, help="alert ID, from 'netguard alerts'")
    accept.add_argument("--note", help="why it is fine, e.g. 'my dev database'")
    add_db_option(accept)
    accept.set_defaults(func=cmd_accept)

    accepted = subparsers.add_parser("accepted", help="list accepted risks")
    add_db_option(accepted)
    accepted.set_defaults(func=cmd_accepted)

    unaccept = subparsers.add_parser("unaccept", help="warn about an accepted risk again")
    unaccept.add_argument("risk_id", type=positive_int, help="ID from 'netguard accepted'")
    add_db_option(unaccept)
    unaccept.set_defaults(func=cmd_unaccept)


def describe_risk(risk: AcceptedRisk) -> str:
    """e.g. "port 3306 (mysql)", "MAC shared by several addresses"."""
    if risk.scope == "port" and risk.port is not None:
        return f"port {detector.port_label(risk.port)}"
    if risk.scope == "shared_mac":
        return "MAC shared by several addresses"
    return "online at unusual times"


def cmd_accept(args: argparse.Namespace) -> int:
    with closing(storage.connect(db_path(args))) as conn:
        stored = storage.get_alert(conn, args.alert_id)
        if stored is None:
            print(
                f"Error: no alert with ID {args.alert_id}. See 'netguard alerts'.", file=sys.stderr
            )
            return 1
        alert = stored.alert
        key = detector.acceptance_key(alert)
        if key is None:
            reason = NOT_ACCEPTABLE.get(alert.kind, "the device's MAC address is unknown")
            print(f"Error: this alert can't be accepted: {reason}.", file=sys.stderr)
            return 1
        risk_id = storage.accept_risk(conn, key, datetime.now(timezone.utc), args.note)

    if risk_id is None:
        print("Already accepted. See 'netguard accepted'.")
        return 0
    print(f"Accepted (ID {risk_id}): {alert.message}")
    print(f"Checks will no longer alert about this. Undo with 'netguard unaccept {risk_id}'.")
    return 0


def cmd_accepted(args: argparse.Namespace) -> int:
    with closing(storage.connect(db_path(args))) as conn:
        risks = storage.list_accepted_risks(conn)
    if not risks:
        print("No accepted risks. Accept an alert with 'netguard accept ID'.")
        return 0

    print(f"{'ID':<5}{'DEVICE':<36}{'WHAT':<34}{'ACCEPTED':<18}NOTE")
    for risk in risks:
        device = f"{risk.ip or '?'} ({risk.name})" if risk.name else (risk.ip or risk.mac)
        print(
            f"{risk.id:<5}{shorten(device, 34):<36}{shorten(describe_risk(risk), 32):<34}"
            f"{format_time(risk.accepted_at):<18}{risk.note or ''}"
        )
    return 0


def cmd_unaccept(args: argparse.Namespace) -> int:
    with closing(storage.connect(db_path(args))) as conn:
        removed = storage.remove_accepted_risk(conn, args.risk_id)
    if not removed:
        print(f"Error: no accepted risk with ID {args.risk_id}.", file=sys.stderr)
        return 1
    print(f"Removed accepted risk {args.risk_id}; checks will alert about it again.")
    return 0
