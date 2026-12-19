"""Tell networks apart, so home and office (or a friend's place) each get their own baseline.

The address range alone is not enough: millions of homes use 192.168.1.0/24. A
network is recognized by its range plus its router's MAC address. If the router's
MAC is different, the network still counts as known when devices from its baseline
are there too. That matters for security: a changed router MAC on a known network
is exactly what ARP spoofing looks like, and must be compared against the baseline
(which raises the alarm), not treated as a new network.
"""

from dataclasses import dataclass
from datetime import datetime


@dataclass
class NetworkProfile:
    id: int
    name: str
    cidr: str  # e.g. "192.168.1.0/24"
    gateway_mac: str | None  # the router's MAC when the baseline was saved
    created_at: datetime
    baseline_devices: int = 0


def recognize(
    profiles: list[NetworkProfile],
    cidr: str,
    gateway_mac: str | None,
    current_macs: set[str],
    baseline_macs: dict[int, set[str]],
) -> NetworkProfile | None:
    """The saved network a scan belongs to, or None for a network not seen before.

    baseline_macs maps network id -> the MACs in its baseline.
    """
    candidates = [p for p in profiles if p.cidr == cidr]
    if gateway_mac:
        for profile in candidates:
            if profile.gateway_mac == gateway_mac:
                return profile

    # The router's MAC is unknown or different: look for known devices instead.
    # The router itself doesn't count, since its MAC is the question.
    others = current_macs - {gateway_mac}

    def overlap(profile: NetworkProfile) -> int:
        return len(baseline_macs.get(profile.id, set()) & others)

    best = max(candidates, key=overlap, default=None)
    return best if best is not None and overlap(best) > 0 else None
