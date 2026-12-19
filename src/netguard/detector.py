"""Compare the network as it is now against its baseline and report what changed.

The baseline is the user's statement of "this is normal": the known devices
and the ports each one had open. Every difference becomes an Alert with a
severity, and risky services are flagged even when nothing changed.

Signs of ARP spoofing (a man-in-the-middle attack) are flagged too: the router
answering with a different MAC address, or one MAC answering for several IPs.
"""

import ipaddress
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum

from netguard.port_scanner import lookup_service
from netguard.risk import Severity, assess_port
from netguard.vendors import RANDOMIZED, is_randomized


class AlertKind(str, Enum):
    NEW_DEVICE = "new_device"
    DEVICE_OFFLINE = "device_offline"
    PORT_OPENED = "port_opened"
    PORT_CLOSED = "port_closed"
    RISKY_SERVICE = "risky_service"
    GATEWAY_CHANGED = "gateway_changed"
    SHARED_MAC = "shared_mac"
    UNUSUAL_TIME = "unusual_time"
    MAC_CHANGED = "mac_changed"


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
    # A display name: the one the user gave the device, or the one it announces
    # over mDNS. Only for showing; devices are always identified by MAC.
    name: str | None = None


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
    details = [part for part in (host.name or host.hostname, vendor, host.mac) if part]
    return f"{host.ip} ({', '.join(details[:2])})" if details else host.ip


def port_label(port: int) -> str:
    """Return "23 (telnet)", or just "8123" when the service is unknown."""
    service = lookup_service(port)
    return f"{port} ({service})" if service else str(port)


def compare(
    baseline: dict[str, Host] | None, current: list[Host], gateway: str | None = None
) -> list[Alert]:
    """Return alerts for the current scan, most severe first.

    baseline maps MAC -> Host. With no baseline, only risky services and shared
    MAC addresses are reported. gateway is the router's IP address, if known.
    """
    alerts: list[Alert] = []
    already_reported: set[tuple[str, int]] = set()  # (ip, port) pairs

    if baseline is not None:
        current_macs = {host.mac for host in current if host.mac}
        rotated = match_rotated_macs(baseline, current)

        for host in current:
            if not host.mac:
                continue  # without a MAC we can't tell which known device this is
            known = baseline.get(host.mac)
            if known is None and host.mac in rotated:
                known = baseline[rotated[host.mac]]
                alerts.append(mac_changed_alert(host, known))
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
            if mac not in current_macs and mac not in rotated.values():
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

    if baseline is not None and gateway:
        alerts.extend(gateway_alerts(baseline, current, gateway))
    alerts.extend(shared_mac_alerts(current, gateway))
    return sort_alerts(alerts)


def sort_alerts(alerts: Iterable[Alert]) -> list[Alert]:
    """Most severe first, then by IP address."""
    return sorted(alerts, key=lambda a: (-a.severity.rank, ipaddress.ip_address(a.ip)))


# --- ARP spoofing --------------------------------------------------------------
#
# Devices find each other's MAC address with ARP, which has no authentication: any
# device can answer "192.168.1.1 is at my MAC". An attacker who claims the router's
# IP receives everyone's internet traffic and can read or change it before passing
# it on. Two traces show up in the ARP cache that discovery reads.


def gateway_alerts(baseline: dict[str, Host], current: list[Host], gateway: str) -> list[Alert]:
    """The router's IP now answers with a different MAC than in the baseline."""
    expected = next((h for h in baseline.values() if h.ip == gateway), None)
    seen = next((h for h in current if h.ip == gateway), None)
    if expected is None or seen is None or not seen.mac or seen.mac == expected.mac:
        return []
    return [
        Alert(
            Severity.CRITICAL,
            AlertKind.GATEWAY_CHANGED,
            f"The router {gateway} now answers with MAC {seen.mac} instead of {expected.mac}: "
            "possible ARP spoofing (man-in-the-middle). If you replaced the router, "
            "run 'netguard baseline save'.",
            gateway,
            seen.mac,
        )
    ]


def shared_mac_alerts(current: list[Host], gateway: str | None) -> list[Alert]:
    """One MAC answers for several IPs. Critical when one of them is the router."""
    ips_by_mac: dict[str, list[str]] = defaultdict(list)
    for host in current:
        if host.mac:
            ips_by_mac[host.mac].append(host.ip)

    alerts = []
    for mac, ips in ips_by_mac.items():
        if len(ips) < 2:
            continue
        ips = sorted(ips, key=ipaddress.ip_address)
        listed = ", ".join(ips)
        if gateway in ips:
            alerts.append(
                Alert(
                    Severity.CRITICAL,
                    AlertKind.SHARED_MAC,
                    f"MAC {mac} answers for the router {gateway} and for other addresses "
                    f"({listed}): possible ARP spoofing (man-in-the-middle)",
                    gateway,
                    mac,
                )
            )
        else:
            alerts.append(
                Alert(
                    Severity.WARNING,
                    AlertKind.SHARED_MAC,
                    f"MAC {mac} answers for several addresses ({listed}): possible ARP "
                    "spoofing, or a Wi-Fi range extender, which does this normally",
                    ips[0],
                    mac,
                )
            )
    return alerts


# --- Accepted risks ------------------------------------------------------------


def acceptance_key(alert: Alert) -> tuple[str, str, int | None] | None:
    """What accepting this alert covers, as (scope, MAC, port); None if it can't be accepted.

    Accepting a port on a device covers both "risky service open" and "port opened".
    New devices are accepted by adding them to the baseline instead, and a changed
    router MAC is never accepted: if the router was replaced, save a new baseline.
    """
    if not alert.mac:
        return None  # without a MAC, the device can't be recognized next time
    if alert.kind in (AlertKind.RISKY_SERVICE, AlertKind.PORT_OPENED) and alert.port:
        return ("port", alert.mac, alert.port)
    if alert.kind in (AlertKind.SHARED_MAC, AlertKind.UNUSUAL_TIME):
        return (alert.kind.value, alert.mac, None)
    return None


def remove_accepted(
    alerts: list[Alert], accepted: set[tuple[str, str, int | None]]
) -> tuple[list[Alert], int]:
    """Drop alerts the user has accepted. Returns the remaining alerts and how many were hidden."""
    kept = [a for a in alerts if acceptance_key(a) not in accepted]
    return kept, len(alerts) - len(kept)


# --- Private (randomized) MAC addresses that change ------------------------------


def identity_name(host: Host) -> str | None:
    """The hostname without its domain, lowercased: "Borhans-iPhone.lan" -> "borhans-iphone"."""
    return host.hostname.split(".")[0].lower() or None if host.hostname else None


def match_rotated_macs(baseline: dict[str, Host], current: list[Host]) -> dict[str, str]:
    """Known devices that came back with a new private MAC. Returns new MAC -> old MAC.

    Phones and laptops can rotate their randomized MAC, which would otherwise look
    like one device leaving and a stranger arriving. A new randomized MAC is matched
    to a known randomized one that is missing now, when both have the same hostname
    and that hostname is unique in the baseline and in this scan. Hostnames can be
    chosen by anyone on the network, so a match is still reported, never silent.
    """
    current_macs = {h.mac for h in current if h.mac}

    def unique_by_name(hosts: Iterable[Host]) -> dict[str, Host]:
        groups: dict[str, list[Host]] = defaultdict(list)
        for host in hosts:
            if name := identity_name(host):
                groups[name].append(host)
        return {name: group[0] for name, group in groups.items() if len(group) == 1}

    known = unique_by_name(baseline.values())
    seen = unique_by_name(current)
    matches = {}
    for name, host in seen.items():
        old = known.get(name)
        if (
            old is not None
            and host.mac
            and old.mac
            and host.mac not in baseline
            and old.mac not in current_macs
            and is_randomized(host.mac)
            and is_randomized(old.mac)
        ):
            matches[host.mac] = old.mac
    return matches


def mac_changed_alert(host: Host, known: Host) -> Alert:
    return Alert(
        Severity.INFO,
        AlertKind.MAC_CHANGED,
        f"Known device {describe(host)} changed its private MAC from {known.mac} to "
        f"{host.mac}; recognized by its hostname, and the baseline now follows it",
        host.ip,
        host.mac,
    )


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
