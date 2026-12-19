import pytest

from netguard.detector import (
    Alert,
    AlertKind,
    Host,
    acceptance_key,
    compare,
    describe,
    match_rotated_macs,
    port_label,
    remove_accepted,
)
from netguard.risk import DEFAULT_CHECK_PORTS, RISKY_PORTS, Severity, assess_port
from netguard.vendors import RANDOMIZED

CHECKED = {22, 23, 80, 443, 445}

ROUTER_MAC = "dc:08:da:d2:14:11"
PRINTER_MAC = "b4:e2:5b:68:e1:7d"


def router(**changes) -> Host:
    values = dict(
        ip="192.168.1.1",
        mac=ROUTER_MAC,
        hostname="router.lan",
        vendor="ASKEY COMPUTER CORP",
        open_ports={80, 443},
        checked_ports=CHECKED,
    )
    values.update(changes)
    return Host(**values)


def printer(**changes) -> Host:
    values = dict(
        ip="192.168.1.91",
        mac=PRINTER_MAC,
        hostname="printer.lan",
        vendor="HP Inc.",
        open_ports={80},
        checked_ports=CHECKED,
    )
    values.update(changes)
    return Host(**values)


def baseline_of(*hosts: Host) -> dict[str, Host]:
    return {host.mac: host for host in hosts}


def kinds(alerts: list[Alert]) -> list[tuple[Severity, AlertKind, str, int | None]]:
    return [(a.severity, a.kind, a.ip, a.port) for a in alerts]


def test_no_changes_no_alerts():
    assert compare(baseline_of(router(), printer()), [router(), printer()]) == []


def test_new_device():
    phone = Host("192.168.1.50", "3c:22:fb:00:00:01", "phone.lan", "Apple, Inc.", {22}, CHECKED)

    [alert] = compare(baseline_of(router()), [router(), phone])

    assert (alert.severity, alert.kind) == (Severity.WARNING, AlertKind.NEW_DEVICE)
    assert alert.mac == phone.mac
    assert alert.message == (
        "New device on the network: 192.168.1.50 (phone.lan, Apple, Inc.), open ports: 22 (ssh)"
    )


def test_device_offline():
    [alert] = compare(baseline_of(router(), printer()), [router()])
    assert (alert.severity, alert.kind, alert.mac) == (
        Severity.INFO,
        AlertKind.DEVICE_OFFLINE,
        PRINTER_MAC,
    )


def test_known_device_with_new_ip_is_not_new():
    assert compare(baseline_of(printer()), [printer(ip="192.168.1.92")]) == []


def test_port_opened_and_closed():
    now = router(open_ports={22, 80})  # 22 opened, 443 closed

    assert kinds(compare(baseline_of(router()), [now])) == [
        (Severity.WARNING, AlertKind.PORT_OPENED, "192.168.1.1", 22),
        (Severity.INFO, AlertKind.PORT_CLOSED, "192.168.1.1", 443),
    ]


def test_risky_port_opened_is_critical_and_reported_once():
    now = printer(open_ports={80, 445})

    [alert] = compare(baseline_of(printer()), [now])

    assert (alert.severity, alert.kind, alert.port) == (
        Severity.CRITICAL,
        AlertKind.PORT_OPENED,
        445,
    )
    assert "ransomware" in alert.message


def test_ports_not_checked_both_times_are_not_compared():
    # The baseline didn't check port 8080, so it being open now is not a "change".
    now = router(open_ports={80, 443, 8080}, checked_ports=CHECKED | {8080})
    # This scan didn't check 443, so it is not "closed" either.
    narrower = router(open_ports={80}, checked_ports={80})

    assert compare(baseline_of(router()), [now]) == []
    assert compare(baseline_of(router()), [narrower]) == []


def test_risky_service_in_baseline_is_still_flagged():
    camera = Host("192.168.1.37", "fc:fd:71:48:25:31", None, "AltoBeam Inc.", {23}, CHECKED)

    [alert] = compare(baseline_of(camera), [camera])

    assert (alert.severity, alert.kind, alert.port) == (
        Severity.CRITICAL,
        AlertKind.RISKY_SERVICE,
        23,
    )
    assert alert.message.startswith(
        "Risky service 23 (telnet) open on 192.168.1.37 (AltoBeam Inc., fc:fd:71:48:25:31)"
    )


def test_without_baseline_only_risky_services_are_reported():
    nas = Host("192.168.1.20", "00:11:32:00:00:01", "nas.lan", None, {80, 445}, CHECKED)

    assert kinds(compare(None, [router(), nas])) == [
        (Severity.WARNING, AlertKind.RISKY_SERVICE, "192.168.1.20", 445)
    ]


def test_device_without_mac_only_gets_risk_checks():
    unknown = Host("192.168.1.43", open_ports={23}, checked_ports=CHECKED)

    assert kinds(compare(baseline_of(router()), [router(), unknown])) == [
        (Severity.CRITICAL, AlertKind.RISKY_SERVICE, "192.168.1.43", 23)
    ]


def test_alerts_sorted_by_severity_then_ip():
    new = Host("192.168.1.10", "3c:22:fb:00:00:01", checked_ports=CHECKED)
    telnet = router(open_ports={23, 80, 443})

    alerts = compare(baseline_of(router(), printer()), [new, telnet])

    assert [a.severity for a in alerts] == [Severity.CRITICAL, Severity.WARNING, Severity.INFO]
    assert [a.kind for a in alerts] == [
        AlertKind.PORT_OPENED,
        AlertKind.NEW_DEVICE,
        AlertKind.DEVICE_OFFLINE,
    ]


def test_describe():
    assert describe(router()) == "192.168.1.1 (router.lan, ASKEY COMPUTER CORP)"
    assert describe(Host("10.0.0.5", "aa:bb:cc:dd:ee:ff")) == "10.0.0.5 (aa:bb:cc:dd:ee:ff)"
    assert describe(Host("10.0.0.5")) == "10.0.0.5"
    private = Host("10.0.0.6", "16:2a:68:eb:fc:2e", "laptop.lan", RANDOMIZED)
    assert describe(private) == "10.0.0.6 (laptop.lan, 16:2a:68:eb:fc:2e)"


def test_port_label():
    assert port_label(23) == "23 (telnet)"


class TestRisk:
    def test_risky_and_safe_ports(self):
        assert assess_port(23).severity == Severity.CRITICAL
        assert assess_port(445).severity == Severity.WARNING
        assert assess_port(443) is None

    def test_default_check_ports_include_every_risky_port(self):
        assert set(RISKY_PORTS) <= set(DEFAULT_CHECK_PORTS)
        assert DEFAULT_CHECK_PORTS == sorted(DEFAULT_CHECK_PORTS)

    def test_severity_order(self):
        assert Severity.INFO.rank < Severity.WARNING.rank < Severity.CRITICAL.rank


# --- ARP spoofing ----------------------------------------------------------------

ATTACKER_MAC = "02:66:6f:6f:00:01"
GATEWAY = "192.168.1.1"


def test_router_mac_changed():
    spoofed = router(mac=ATTACKER_MAC, hostname=None, vendor=None)

    alerts = compare(baseline_of(router()), [spoofed], gateway=GATEWAY)

    [changed] = [a for a in alerts if a.kind == AlertKind.GATEWAY_CHANGED]
    assert changed.severity == Severity.CRITICAL
    assert (changed.ip, changed.mac) == (GATEWAY, ATTACKER_MAC)
    assert f"now answers with MAC {ATTACKER_MAC} instead of {ROUTER_MAC}" in changed.message
    assert alerts[0] == changed  # the most severe alert comes first


def gateway_alerts_in(alerts: list[Alert]) -> list[Alert]:
    return [a for a in alerts if a.kind == AlertKind.GATEWAY_CHANGED]


def test_no_gateway_alert_when_router_unchanged_or_unknown():
    assert compare(baseline_of(router()), [router()], gateway=GATEWAY) == []
    # The router isn't in the baseline, or wasn't seen this time: nothing to compare.
    spoofed = router(mac=ATTACKER_MAC)
    assert gateway_alerts_in(compare(baseline_of(printer()), [spoofed], gateway=GATEWAY)) == []
    assert gateway_alerts_in(compare(baseline_of(router()), [printer()], gateway=GATEWAY)) == []
    # Without knowing the router's address, nothing is checked either.
    assert gateway_alerts_in(compare(baseline_of(router()), [spoofed], gateway=None)) == []


def test_router_mac_is_not_checked_without_a_baseline():
    spoofed = router(mac=ATTACKER_MAC)
    assert compare(None, [spoofed], gateway=GATEWAY) == []


def test_mac_claiming_the_router_and_another_address_is_critical():
    # Classic ARP spoofing: the attacker's laptop answers for the router's IP too.
    laptop = Host("192.168.1.50", ATTACKER_MAC, "laptop.lan", None, set(), CHECKED)
    fake_router = router(mac=ATTACKER_MAC)

    alerts = compare(None, [fake_router, laptop], gateway=GATEWAY)

    [shared] = alerts
    assert (shared.severity, shared.kind) == (Severity.CRITICAL, AlertKind.SHARED_MAC)
    assert (shared.ip, shared.mac) == (GATEWAY, ATTACKER_MAC)
    assert "192.168.1.1, 192.168.1.50" in shared.message


def test_shared_mac_without_the_router_is_a_warning():
    # A Wi-Fi range extender answers for the devices behind it with its own MAC.
    a = Host("192.168.1.71", ATTACKER_MAC, checked_ports=CHECKED)
    b = Host("192.168.1.70", ATTACKER_MAC, checked_ports=CHECKED)

    [shared] = compare(None, [router(), a, b], gateway=GATEWAY)

    assert (shared.severity, shared.kind, shared.ip) == (
        Severity.WARNING,
        AlertKind.SHARED_MAC,
        "192.168.1.70",
    )
    assert "range extender" in shared.message


# --- Accepted risks --------------------------------------------------------------


def alert_of(kind: AlertKind, mac: str | None = PRINTER_MAC, port: int | None = None) -> Alert:
    return Alert(Severity.WARNING, kind, "message", "192.168.1.91", mac, port)


@pytest.mark.parametrize(
    "kind, port, key",
    [
        (AlertKind.RISKY_SERVICE, 3306, ("port", PRINTER_MAC, 3306)),
        (AlertKind.PORT_OPENED, 3306, ("port", PRINTER_MAC, 3306)),
        (AlertKind.SHARED_MAC, None, ("shared_mac", PRINTER_MAC, None)),
        (AlertKind.UNUSUAL_TIME, None, ("unusual_time", PRINTER_MAC, None)),
        (AlertKind.NEW_DEVICE, None, None),
        (AlertKind.DEVICE_OFFLINE, None, None),
        (AlertKind.PORT_CLOSED, 80, None),
        (AlertKind.GATEWAY_CHANGED, None, None),
    ],
)
def test_acceptance_key(kind, port, key):
    assert acceptance_key(alert_of(kind, port=port)) == key


def test_alert_without_mac_cannot_be_accepted():
    assert acceptance_key(alert_of(AlertKind.RISKY_SERVICE, mac=None, port=23)) is None


def test_remove_accepted():
    mysql = alert_of(AlertKind.RISKY_SERVICE, port=3306)
    telnet = alert_of(AlertKind.RISKY_SERVICE, port=23)
    opened = alert_of(AlertKind.PORT_OPENED, port=3306)

    kept, hidden = remove_accepted([mysql, telnet, opened], {("port", PRINTER_MAC, 3306)})

    assert kept == [telnet]
    assert hidden == 2


# --- Names and rotated private MACs -------------------------------------------------

OLD_PHONE_MAC = "ce:73:6d:1e:05:a7"  # randomized: the "locally administered" bit is set
NEW_PHONE_MAC = "9e:41:07:12:34:88"


def phone(mac: str = OLD_PHONE_MAC, **changes) -> Host:
    values = dict(
        ip="192.168.1.68",
        mac=mac,
        hostname="Borhans-iPhone.local",
        vendor=RANDOMIZED,
        open_ports=set(),
        checked_ports=CHECKED,
    )
    values.update(changes)
    return Host(**values)


def test_describe_prefers_the_display_name():
    assert describe(printer(name="Office printer")) == "192.168.1.91 (Office printer, HP Inc.)"


def test_known_phone_with_a_new_private_mac():
    rotated = phone(NEW_PHONE_MAC, ip="192.168.1.70", hostname="borhans-iphone.lan")

    assert match_rotated_macs(baseline_of(router(), phone()), [router(), rotated]) == {
        NEW_PHONE_MAC: OLD_PHONE_MAC
    }
    [alert] = compare(baseline_of(router(), phone()), [router(), rotated])
    assert (alert.severity, alert.kind, alert.mac) == (
        Severity.INFO,
        AlertKind.MAC_CHANGED,
        NEW_PHONE_MAC,
    )
    assert f"from {OLD_PHONE_MAC} to {NEW_PHONE_MAC}" in alert.message


def test_rotated_phone_is_still_compared_with_its_baseline_ports():
    rotated = phone(NEW_PHONE_MAC, open_ports={23})
    alerts = compare(baseline_of(phone()), [rotated])
    assert kinds(alerts) == [
        (Severity.CRITICAL, AlertKind.PORT_OPENED, "192.168.1.68", 23),
        (Severity.INFO, AlertKind.MAC_CHANGED, "192.168.1.68", None),
    ]


@pytest.mark.parametrize(
    "baseline, current",
    [
        # The old MAC is still here: two devices, not one that changed.
        ([phone()], [phone(), phone(NEW_PHONE_MAC, ip="192.168.1.70")]),
        # A real (non-randomized) MAC never rotates.
        ([phone("3c:22:fb:00:00:68")], [phone(NEW_PHONE_MAC)]),
        ([phone()], [phone("3c:22:fb:00:00:68")]),
        # Different hostnames.
        ([phone()], [phone(NEW_PHONE_MAC, hostname="someone-else.lan")]),
        # Two known phones share the name: no guessing.
        ([phone(), phone("ce:73:6d:00:00:02", ip="192.168.1.69")], [phone(NEW_PHONE_MAC)]),
        # Two new phones claim the name.
        ([phone()], [phone(NEW_PHONE_MAC), phone("9e:41:07:00:00:02", ip="192.168.1.71")]),
        # No hostname at all.
        ([phone(hostname=None)], [phone(NEW_PHONE_MAC, hostname=None)]),
    ],
)
def test_no_match_unless_it_is_unambiguous(baseline, current):
    assert match_rotated_macs(baseline_of(*baseline), current) == {}
