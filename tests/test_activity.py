from datetime import datetime, timedelta, timezone

from netguard.activity import Presence, hour_distance, unusual_time_alerts
from netguard.detector import AlertKind, Host
from netguard.risk import Severity

UTC = timezone.utc
PRINTER = Host("192.168.1.91", "b4:e2:5b:68:e1:7d", "printer.lan", "HP Inc.")
LAPTOP = Host("192.168.1.20", "f0:18:98:12:34:20", "macbook.lan", "Apple, Inc.")

NOW = datetime(2026, 12, 18, 3, 10, tzinfo=UTC)  # 3 AM


def days_ago(days: int, hour: int, *hosts: Host) -> Presence:
    moment = (NOW - timedelta(days=days)).replace(hour=hour, minute=0)
    return Presence(moment, {h.mac for h in hosts})


def daytime_history(*hosts: Host, days: int = 5) -> list[Presence]:
    """Checks at 10:00 and 15:00 on several days, all seeing these hosts."""
    return [days_ago(d, hour, *hosts) for d in range(1, days + 1) for hour in (10, 15)]


def night_checks(*hosts: Host, days: int = 3, hour: int = 3) -> list[Presence]:
    return [days_ago(d, hour, *hosts) for d in range(1, days + 1)]


def test_hour_distance_wraps_around_midnight():
    assert hour_distance(23, 0) == 1
    assert hour_distance(1, 22) == 3
    assert hour_distance(12, 12) == 0


def test_printer_online_at_3am_for_the_first_time():
    # The laptop is on every night; the printer only during the day.
    history = daytime_history(PRINTER, LAPTOP) + night_checks(LAPTOP)

    [alert] = unusual_time_alerts(history, [PRINTER, LAPTOP], NOW, tz=UTC)

    assert (alert.severity, alert.kind) == (Severity.WARNING, AlertKind.UNUSUAL_TIME)
    assert (alert.ip, alert.mac) == (PRINTER.ip, PRINTER.mac)
    assert alert.message == (
        "192.168.1.91 (printer.lan, HP Inc.) is online at an unusual time: never seen "
        "between 02:00 and 05:00 in 3 earlier checks on 3 days"
    )


def test_nothing_is_unusual_if_netguard_never_ran_at_this_hour():
    # Only daytime checks so far: being online at 3 AM proves nothing.
    assert unusual_time_alerts(daytime_history(PRINTER), [PRINTER], NOW, tz=UTC) == []


def test_needs_checks_on_several_days():
    # One night of `watch` gives many checks around 3 AM, but only on one day.
    one_night = [Presence(NOW - timedelta(days=1, minutes=15 * i), {LAPTOP.mac}) for i in range(8)]
    history = daytime_history(PRINTER) + one_night
    assert unusual_time_alerts(history, [PRINTER], NOW, tz=UTC) == []


def test_seen_once_near_this_hour_is_normal():
    history = daytime_history(PRINTER) + night_checks(LAPTOP) + [days_ago(4, 2, PRINTER)]
    assert unusual_time_alerts(history, [PRINTER], NOW, tz=UTC) == []


def test_new_devices_have_no_routine_yet():
    # Seen only 4 times: reported as a new device by the baseline check, not here.
    history = [days_ago(d, 10, PRINTER) for d in range(1, 5)] + night_checks(LAPTOP)
    assert unusual_time_alerts(history, [PRINTER], NOW, tz=UTC) == []


def test_window_wraps_around_midnight():
    midnight = NOW.replace(hour=0)
    history = daytime_history(PRINTER) + night_checks(LAPTOP, hour=23)

    [alert] = unusual_time_alerts(history, [PRINTER], midnight, tz=UTC)

    assert "between 23:00 and 02:00" in alert.message


def test_hours_follow_the_given_time_zone():
    # 03:10 UTC is 22:10 the evening before in New York (UTC-5 in December).
    new_york = timezone(timedelta(hours=-5))
    history = daytime_history(PRINTER) + night_checks(LAPTOP)  # checks at 03:00 UTC

    [alert] = unusual_time_alerts(history, [PRINTER], NOW, tz=new_york)

    assert "between 21:00 and 00:00" in alert.message


def test_device_without_mac_is_skipped():
    history = daytime_history(PRINTER) + night_checks(LAPTOP)
    assert unusual_time_alerts(history, [Host("192.168.1.99")], NOW, tz=UTC) == []
