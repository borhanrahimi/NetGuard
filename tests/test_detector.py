from netguard.detector import Alert, AlertKind, Host, compare, describe, port_label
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
