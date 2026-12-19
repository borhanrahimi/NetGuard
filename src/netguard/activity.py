"""Learn when each device is usually online, and flag it when it shows up at an odd hour.

A printer that has never been on at 3 AM suddenly being online at 3 AM may be worth a
look. The trap is that "never seen at 3 AM" means nothing if NetGuard never ran at
3 AM, so a device is only unusual at an hour when earlier checks *did* run around
that hour, on several different days, and never saw it.

The rule learns by itself: once a device has been seen at an hour, it is normal
there from then on.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, tzinfo

from netguard.detector import Alert, AlertKind, Host, describe
from netguard.risk import Severity

# How far back to learn from, so a device whose routine changes is relearned.
LOOKBACK = timedelta(days=30)
# Hours on each side of the current hour that count as "the same time of day".
WINDOW_HOURS = 1
# Checks around this hour must have run on at least this many different days.
MIN_DAYS = 3
# A device must have been seen this many times before it has a routine at all;
# brand-new devices are reported as new devices instead.
MIN_SIGHTINGS = 5


@dataclass
class Presence:
    """One earlier scan: when it finished, and the MACs of the devices it saw."""

    finished_at: datetime
    macs: set[str] = field(default_factory=set)


def hour_distance(a: int, b: int) -> int:
    """Hours apart on a 24-hour clock, so 23:00 and 00:00 are 1 apart."""
    diff = abs(a - b) % 24
    return min(diff, 24 - diff)


def unusual_time_alerts(
    history: list[Presence], current: list[Host], now: datetime, tz: tzinfo | None = None
) -> list[Alert]:
    """Alerts for devices online now at an hour when earlier checks never saw them.

    history holds the earlier scans of this network. Hours are taken in tz, by
    default this computer's time zone, since routines follow local time.
    """
    hour = now.astimezone(tz).hour
    nearby = [
        p for p in history if hour_distance(p.finished_at.astimezone(tz).hour, hour) <= WINDOW_HOURS
    ]
    days = {p.finished_at.astimezone(tz).date() for p in nearby}
    if len(days) < MIN_DAYS:
        return []  # not enough checks at this time of day to know what is normal

    sightings: dict[str, int] = {}
    for presence in history:
        for mac in presence.macs:
            sightings[mac] = sightings.get(mac, 0) + 1
    seen_nearby = set().union(*(p.macs for p in nearby))

    start = (hour - WINDOW_HOURS) % 24
    end = (hour + WINDOW_HOURS + 1) % 24
    alerts = []
    for host in current:
        if not host.mac or host.mac in seen_nearby:
            continue
        if sightings.get(host.mac, 0) < MIN_SIGHTINGS:
            continue
        alerts.append(
            Alert(
                Severity.WARNING,
                AlertKind.UNUSUAL_TIME,
                f"{describe(host)} is online at an unusual time: never seen between "
                f"{start:02d}:00 and {end:02d}:00 in {len(nearby)} earlier checks "
                f"on {len(days)} days",
                host.ip,
                host.mac,
            )
        )
    return alerts
