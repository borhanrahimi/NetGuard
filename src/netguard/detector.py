"""Compare the network as it is now against its baseline and report what changed.

The baseline is the user's statement of "this is normal": the known devices
and the ports each one had open. Every difference becomes an Alert with a
severity, and risky services are flagged even when nothing changed.
"""

import ipaddress
from dataclasses import dataclass, field
from enum import Enum

from netguard.port_scanner import lookup_service
from netguard.risk import Severity, assess_port
from netguard.vendors import RANDOMIZED


class AlertKind(str, Enum):
    NEW_DEVICE = "new_device"
    DEVICE_OFFLINE = "device_offline"
    PORT_OPENED = "port_opened"
    PORT_CLOSED = "port_closed"
    RISKY_SERVICE = "risky_service"


@dataclass
class Host:
    """One device and its open ports, as seen in a scan or saved in the baseline."""

    ip: str
    mac: str | None = None
    hostname: str | None = None
    vendor: str | None = None
    open_ports: set[int] = field(default_factory=set)
    # The ports that were actually checked. A port can only be "newly opened" or
    # "closed" if it was checked both in the baseline and now.
    checked_ports: set[int] = field(default_factory=set)


@dataclass
class Alert:
    severity: Severity
    kind: AlertKind
    message: str
    ip: str
    mac: str | None = None
    port: int | None = None


def describe(host: Host) -> str:
    """A short human label, e.g. "192.168.1.91 (printer.lan, HP Inc.)"."""
    vendor = None if host.vendor == RANDOMIZED else host.vendor  # the MAC says more
    details = [part for part in (host.hostname, vendor, host.mac) if part]
    return f"{host.ip} ({', '.join(details[:2])})" if details else host.ip


def port_label(port: int) -> str:
    """Return "23 (telnet)", or just "8123" when the service is unknown."""
    service = lookup_service(port)
    return f"{port} ({service})" if service else str(port)


def compare(baseline: dict[str, Host] | None, current: list[Host]) -> list[Alert]:
    """Return alerts for the current scan, most severe first.

    baseline maps MAC -> Host. With no baseline, only risky services are reported.
    """
    alerts: list[Alert] = []
    already_reported: set[tuple[str, int]] = set()  # (ip, port) pairs

    if baseline is not None:
        current_macs = {host.mac for host in current if host.mac}

        for host in current:
            if not host.mac:
                continue  # without a MAC we can't tell which known device this is
            known = baseline.get(host.mac)
            if known is None:
                alerts.append(new_device_alert(host))
                continue

            comparable = host.checked_ports & known.checked_ports
            for port in sorted((host.open_ports - known.open_ports) & comparable):
                alerts.append(port_opened_alert(host, port))
                already_reported.add((host.ip, port))
            for port in sorted((known.open_ports - host.open_ports) & comparable):
                alerts.append(
                    Alert(
                        Severity.INFO,
                        AlertKind.PORT_CLOSED,
                        f"Port {port_label(port)} closed on {describe(host)}",
                        host.ip,
                        host.mac,
                        port,
                    )
                )

        for mac, known in baseline.items():
            if mac not in current_macs:
                alerts.append(
                    Alert(
                        Severity.INFO,
                        AlertKind.DEVICE_OFFLINE,
                        f"Known device not seen: {describe(known)}",
                        known.ip,
                        mac,
                    )
                )

    for host in current:
        for port in sorted(host.open_ports):
            rule = assess_port(port)
            if rule and (host.ip, port) not in already_reported:
                alerts.append(
                    Alert(
                        rule.severity,
                        AlertKind.RISKY_SERVICE,
                        f"Risky service {port_label(port)} open on {describe(host)}: {rule.reason}",
                        host.ip,
                        host.mac,
                        port,
                    )
                )

    return sorted(alerts, key=lambda a: (-a.severity.rank, ipaddress.ip_address(a.ip)))


def new_device_alert(host: Host) -> Alert:
    message = f"New device on the network: {describe(host)}"
    if host.open_ports:
        message += f", open ports: {', '.join(port_label(p) for p in sorted(host.open_ports))}"
    return Alert(Severity.WARNING, AlertKind.NEW_DEVICE, message, host.ip, host.mac)


def port_opened_alert(host: Host, port: int) -> Alert:
    rule = assess_port(port)
    message = f"New open port {port_label(port)} on {describe(host)}"
    if rule:
        # A risky service appearing where there was none is the most urgent change.
        return Alert(
            Severity.CRITICAL,
            AlertKind.PORT_OPENED,
            f"{message}: {rule.reason}",
            host.ip,
            host.mac,
            port,
        )
    return Alert(Severity.WARNING, AlertKind.PORT_OPENED, message, host.ip, host.mac, port)


def summarize(alerts: list[Alert]) -> str:
    """Count alerts by severity, e.g. "3 alerts: 1 critical, 1 warning, 1 info"."""
    counts = {severity: 0 for severity in Severity}
    for alert in alerts:
        counts[alert.severity] += 1
    parts = [f"{counts[s]} {s.value}" for s in reversed(Severity) if counts[s]]
    noun = "alert" if len(alerts) == 1 else "alerts"
    return f"{len(alerts)} {noun}: {', '.join(parts)}" if alerts else "no alerts"
