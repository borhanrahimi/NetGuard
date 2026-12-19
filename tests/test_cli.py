import argparse
import json
import sys
import time
import urllib.error
from contextlib import closing
from ipaddress import ip_network

import pytest

from netguard import cli, discovery, host_info, notify, port_scanner, storage, vendors
from netguard.cli.common import interval
from netguard.detector import AlertKind
from netguard.discovery import Device
from netguard.host_info import HostInfo
from netguard.port_scanner import PortResult, PortState
from netguard.risk import DEFAULT_CHECK_PORTS
from netguard.vendors import RANDOMIZED


@pytest.fixture
def fake_scan(monkeypatch):
    """Replace the real scanner and record how it was called."""
    calls = []

    def scan_ports(host, ports, timeout, workers):
        calls.append({"host": host, "ports": ports, "timeout": timeout, "workers": workers})
        return [
            PortResult(22, PortState.OPEN, "ssh"),
            PortResult(80, PortState.CLOSED, "http"),
            PortResult(81, PortState.FILTERED, None),
        ]

    monkeypatch.setattr(port_scanner, "scan_ports", scan_ports)
    return calls


def test_no_command_prints_help(capsys):
    assert cli.main([]) == 1
    assert "usage: netguard" in capsys.readouterr().out


def test_info(monkeypatch, capsys):
    monkeypatch.setattr(host_info, "get_host_info", lambda: HostInfo("my-laptop", "192.168.1.43"))

    assert cli.main(["info"]) == 0
    out = capsys.readouterr().out
    assert "my-laptop" in out
    assert "192.168.1.43" in out


def test_info_without_ip(monkeypatch, capsys):
    monkeypatch.setattr(host_info, "get_host_info", lambda: HostInfo("my-laptop", None))

    assert cli.main(["info"]) == 0
    assert "Unable to detect local IP address." in capsys.readouterr().out


def test_scan_passes_options_to_scanner(fake_scan):
    cli.main(["scan", "--host", "127.0.0.1", "-p", "20-22,80", "--timeout", "1", "--workers", "5"])

    assert fake_scan == [
        {"host": "127.0.0.1", "ports": [20, 21, 22, 80], "timeout": 1.0, "workers": 5}
    ]


def test_scan_shows_only_open_ports_by_default(fake_scan, capsys):
    assert cli.main(["scan"]) == 0
    out = capsys.readouterr().out
    assert "22      open      ssh" in out
    assert "closed  " not in out
    assert "1 open, 1 closed, 1 filtered" in out


def test_scan_all_shows_every_port(fake_scan, capsys):
    cli.main(["scan", "--all"])
    out = capsys.readouterr().out
    assert "80      closed    http" in out
    assert "81      filtered  unknown" in out


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "--ports", "70000"],
        ["scan", "--ports", "abc"],
        ["scan", "--timeout", "0"],
        ["scan", "--workers", "0"],
    ],
)
def test_scan_rejects_bad_options(args, fake_scan):
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == 2
    assert fake_scan == []


def test_scan_unresolvable_host(fake_scan, capsys):
    assert cli.main(["scan", "--host", "no-such-host.invalid"]) == 2
    assert "could not resolve host" in capsys.readouterr().err
    assert fake_scan == []


@pytest.fixture
def netguard_home(tmp_path, monkeypatch):
    """Keep the database and vendor list out of the real home folder."""
    monkeypatch.setenv("NETGUARD_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture
def fake_discover(monkeypatch, netguard_home):
    """Replace the real network sweep and record how it was called."""
    calls = []

    def discover_devices(network, timeout, workers, vendors, use_mdns):
        calls.append(
            {"network": str(network), "timeout": timeout, "workers": workers, "mdns": use_mdns}
        )
        return [
            Device("192.168.1.1", "dc:08:da:d2:14:11", "router.lan", "ASKEY COMPUTER CORP"),
            Device("192.168.1.43", None, None, None),
        ]

    monkeypatch.setattr(discovery, "discover_devices", discover_devices)
    monkeypatch.setattr(discovery, "default_network", lambda: ip_network("192.168.1.0/24"))
    return calls


def test_discover_prints_and_saves(fake_discover, netguard_home, capsys):
    assert cli.main(["discover"]) == 0
    out = capsys.readouterr().out

    assert "Discovering devices on 192.168.1.0/24 (254 addresses)" in out
    assert "192.168.1.1     dc:08:da:d2:14:11  ASKEY COMPUTER CORP" in out
    assert "192.168.1.43    unknown" in out
    assert "Found 2 devices" in out
    assert "Tip: run 'netguard update-vendors'" in out
    assert "Saved as scan #1" in out
    assert (netguard_home / "netguard.db").exists()


def test_discover_passes_options(fake_discover):
    cli.main(["discover", "-n", "10.0.0.0/28", "--timeout", "0.5", "--workers", "8", "--no-save"])
    cli.main(["discover", "--no-mdns", "--no-save"])
    assert fake_discover == [
        {"network": "10.0.0.0/28", "timeout": 0.5, "workers": 8, "mdns": True},
        {"network": "192.168.1.0/24", "timeout": 1.0, "workers": 64, "mdns": False},
    ]


def test_discover_no_save(fake_discover, netguard_home, capsys):
    cli.main(["discover", "--no-save"])
    assert "Saved" not in capsys.readouterr().out
    assert not (netguard_home / "netguard.db").exists()


@pytest.mark.parametrize("network", ["abc", "10.0.0.0/8", "fe80::/64"])
def test_discover_rejects_bad_network(fake_discover, network):
    with pytest.raises(SystemExit) as exc:
        cli.main(["discover", "--network", network])
    assert exc.value.code == 2
    assert fake_discover == []


def test_discover_without_local_ip(fake_discover, monkeypatch, capsys):
    def no_ip():
        raise ValueError("could not detect the local IP address")

    monkeypatch.setattr(discovery, "default_network", no_ip)
    assert cli.main(["discover"]) == 2
    assert "could not detect the local IP address" in capsys.readouterr().err


def test_devices_before_any_discovery(netguard_home, capsys):
    assert cli.main(["devices"]) == 0
    assert "No devices saved yet" in capsys.readouterr().out


def test_devices_lists_saved_devices(fake_discover, capsys):
    cli.main(["discover"])
    capsys.readouterr()

    assert cli.main(["devices"]) == 0
    out = capsys.readouterr().out
    assert "dc:08:da:d2:14:11" in out
    assert "router.lan" in out
    assert "192.168.1.43" not in out  # no MAC, so it can't be tracked as a device
    assert "1 known devices, last scan #1" in out


def test_update_vendors(monkeypatch, netguard_home, capsys):
    monkeypatch.setattr(vendors, "download_vendors", lambda path: 40000)
    assert cli.main(["update-vendors"]) == 0
    assert "Saved 40000 vendors" in capsys.readouterr().out


def test_update_vendors_offline(monkeypatch, netguard_home, capsys):
    def offline(path):
        raise urllib.error.URLError("no network")

    monkeypatch.setattr(vendors, "download_vendors", offline)
    assert cli.main(["update-vendors"]) == 1
    assert "could not update the vendor list" in capsys.readouterr().err


# --- check / baseline / alerts -------------------------------------------------

ROUTER = Device("192.168.1.1", "dc:08:da:d2:14:11", "router.lan", "ASKEY COMPUTER CORP")
CAMERA = Device("192.168.1.37", "fc:fd:71:48:25:31", "camera.lan", "AltoBeam Inc.")


@pytest.fixture
def network(monkeypatch, netguard_home):
    """A fake network: set .devices and .open_ports, then run netguard check."""

    class FakeNetwork:
        devices = [ROUTER, CAMERA]
        open_ports = {ROUTER.ip: {80, 443}, CAMERA.ip: {554}}
        gateway = ROUTER.ip
        port_calls = []

    def discover_devices(network, **options):
        return list(FakeNetwork.devices)

    def scan_hosts(hosts, ports, timeout, workers):
        FakeNetwork.port_calls.append({"hosts": hosts, "ports": ports})
        return {
            host: [
                PortResult(
                    port,
                    PortState.OPEN
                    if port in FakeNetwork.open_ports.get(host, ())
                    else PortState.CLOSED,
                )
                for port in ports
            ]
            for host in hosts
        }

    monkeypatch.setattr(discovery, "discover_devices", discover_devices)
    monkeypatch.setattr(discovery, "default_network", lambda: ip_network("192.168.1.0/24"))
    monkeypatch.setattr(port_scanner, "scan_hosts", scan_hosts)
    monkeypatch.setattr(host_info, "get_default_gateway", lambda: FakeNetwork.gateway)
    return FakeNetwork


def run(capsys, *args) -> str:
    assert cli.main(list(args)) == 0
    return capsys.readouterr().out


def test_check_without_baseline(network, capsys):
    out = run(capsys, "check")

    assert f"scanning {len(DEFAULT_CHECK_PORTS)} ports on each" in out
    assert "192.168.1.1     router.lan                    80 (http), 443 (https)" in out
    assert "Found 2 devices with 3 open ports" in out
    assert "No baseline yet" in out
    assert "No risky services found." in out
    assert "run 'netguard baseline save --name NAME'" in out
    assert "Saved as scan #1" in out
    assert network.port_calls[0]["hosts"] == [ROUTER.ip, CAMERA.ip]


def test_check_without_baseline_still_flags_risky_services(network, capsys):
    network.open_ports = {CAMERA.ip: {23}}
    out = run(capsys, "check")
    assert "CRITICAL  Risky service 23 (telnet) open on 192.168.1.37" in out
    assert "1 alert: 1 critical" in out


def test_check_after_baseline_all_clear(network, capsys):
    run(capsys, "check")
    out = run(capsys, "baseline", "save")
    assert "Saved 2 devices to the baseline of 192.168.1.0/24 from scan #1" in out
    assert "netguard networks rename 1 Home" in out

    out = run(capsys, "check")
    assert "Compared with the baseline" in out
    assert "All clear" in out


def test_check_reports_changes(network, capsys):
    run(capsys, "check")
    run(capsys, "baseline", "save")

    intruder = Device("192.168.1.66", "3c:22:fb:00:00:66", None, "Apple, Inc.")
    network.devices = [ROUTER, intruder]  # camera gone, new device joined
    network.open_ports = {ROUTER.ip: {80, 443, 23}}  # telnet opened on the router
    out = run(capsys, "check")

    lines = [line for line in out.splitlines() if line.startswith(("CRITICAL", "WARNING", "INFO"))]
    assert lines[0].startswith("CRITICAL  New open port 23 (telnet) on 192.168.1.1")
    assert lines[1].startswith("WARNING   New device on the network: 192.168.1.66")
    assert lines[2].startswith("INFO      Known device not seen: 192.168.1.37")
    assert "3 alerts: 1 critical, 1 warning, 1 info" in out

    alerts_out = run(capsys, "alerts", "--severity", "warning")
    assert "#2" in alerts_out
    assert "New open port 23" in alerts_out
    assert "Known device not seen" not in alerts_out


def test_check_custom_ports(network, capsys):
    run(capsys, "check", "-p", "22,80", "-n", "10.0.0.0/24")
    assert network.port_calls[0]["ports"] == [22, 80]


def test_baseline_show(network, capsys):
    assert "No baseline saved yet" in run(capsys, "baseline")

    run(capsys, "check")
    run(capsys, "baseline", "save")
    out = run(capsys, "baseline")
    assert "192.168.1.1     dc:08:da:d2:14:11  router.lan                    80, 443" in out
    assert "2 known devices" in out


def test_baseline_save_merge_and_scan_id(network, capsys):
    run(capsys, "check")  # scan 1: router + camera
    network.devices = [ROUTER]
    run(capsys, "check")  # scan 2: router only

    run(capsys, "baseline", "save")  # from scan 2
    assert "1 known devices" in run(capsys, "baseline")

    assert "Added 2 devices" in run(capsys, "baseline", "save", "--scan", "1", "--merge")
    assert "2 known devices" in run(capsys, "baseline")


def test_baseline_save_without_scans(netguard_home, capsys):
    assert cli.main(["baseline", "save"]) == 1
    assert "Run 'netguard check' first" in capsys.readouterr().err


def test_baseline_save_unknown_scan(network, capsys):
    run(capsys, "check")
    assert cli.main(["baseline", "save", "--scan", "9"]) == 1
    assert "could not find scan #9" in capsys.readouterr().err


def test_baseline_from_discover_scan_warns_about_ports(fake_discover, capsys):
    run(capsys, "discover")
    out = run(capsys, "baseline", "save")
    assert "Saved 1 devices" in out
    assert "Skipped 1 device(s) without a MAC address" in out
    assert "did not check ports" in out


def test_alerts_empty(netguard_home, capsys):
    assert "No alerts yet." in run(capsys, "alerts")


# --- Phase 4: watch, notifications, history, export -----------------------------


@pytest.fixture
def sent(monkeypatch):
    """Capture notifications instead of sending them."""
    notifications = []

    class Recorder:
        name = "desktop"

        def send(self, notification):
            notifications.append(notification)

    monkeypatch.setattr(notify, "DesktopNotifier", Recorder)
    return notifications


@pytest.fixture
def no_sleep(monkeypatch):
    sleeps = []
    monkeypatch.setattr(time, "sleep", sleeps.append)
    return sleeps


def test_check_fail_on(network, capsys):
    network.open_ports = {CAMERA.ip: {445}}  # smb: a warning
    assert cli.main(["check", "--fail-on", "critical"]) == 0
    assert cli.main(["check", "--fail-on", "warning"]) == 1


def test_check_notifies_desktop(network, sent, capsys):
    network.open_ports = {CAMERA.ip: {23}}
    out = run(capsys, "check", "--desktop")

    assert "Notified (desktop) about 1 alert(s)." in out
    [notification] = sent
    assert "1 critical" in notification.title


def test_check_notify_level(network, sent, capsys):
    run(capsys, "check")
    run(capsys, "baseline", "save")
    network.devices = [ROUTER]  # camera offline: only an info alert

    run(capsys, "check", "--desktop")
    assert sent == []
    run(capsys, "check", "--desktop", "--notify-level", "info")
    assert len(sent) == 1


def test_check_bad_notification_settings_fail_before_scanning(network, monkeypatch, capsys):
    monkeypatch.delenv("NETGUARD_SMTP_HOST", raising=False)
    assert cli.main(["check", "--email", "me@example.com"]) == 2
    assert "NETGUARD_SMTP_HOST" in capsys.readouterr().err
    assert network.port_calls == []


def test_check_on_another_network_skips_the_baseline(network, monkeypatch, capsys):
    run(capsys, "check")
    run(capsys, "baseline", "save", "--name", "Home")

    network.devices = [Device("10.0.0.5", "3c:22:fb:00:00:05", "cafe.lan", None)]
    out = run(capsys, "check", "-n", "10.0.0.0/24")

    assert "This network has no baseline yet" in out
    assert "Known networks: Home (192.168.1.0/24)" in out
    assert "New device" not in out
    assert "Known device not seen" not in out


def test_watch_runs_count_times(network, no_sleep, capsys):
    out = run(capsys, "watch", "--interval", "5m", "--count", "3")

    assert "one check every 5m" in out
    assert out.count("=== Check") == 3
    assert no_sleep == [300, 300]  # no sleep after the last check
    assert "Saved as scan #3" in out
    assert "OPEN PORTS" not in out  # watch keeps each check short


def test_watch_notifies_only_new_alerts(network, monkeypatch, sent, capsys):
    network.open_ports = {CAMERA.ip: {23}}
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 2:  # before the third check, a second risky port opens
            network.open_ports = {CAMERA.ip: {23, 6379}}

    monkeypatch.setattr(time, "sleep", sleep)
    run(capsys, "watch", "--count", "3", "--desktop")

    assert [len(n.alerts) for n in sent] == [1, 1]  # telnet once, then only redis
    assert "6379" in sent[1].body


def test_watch_keeps_going_after_an_error(network, no_sleep, monkeypatch, capsys):
    calls = []

    def flaky():
        calls.append(1)
        if len(calls) == 1:
            raise ValueError("could not detect the local IP address")
        return ip_network("192.168.1.0/24")

    monkeypatch.setattr(discovery, "default_network", flaky)
    assert cli.main(["watch", "--count", "2"]) == 0
    captured = capsys.readouterr()
    assert "could not detect the local IP address" in captured.err
    assert "Saved as scan #1" in captured.out


def test_watch_stops_on_ctrl_c(network, monkeypatch, capsys):
    def interrupt(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(time, "sleep", interrupt)
    assert "Stopped watching." in run(capsys, "watch")


@pytest.mark.parametrize(
    "value, seconds", [("90", 90), ("30s", 30), ("15m", 900), ("2h", 7200), (" 1H ", 3600)]
)
def test_interval(value, seconds):
    assert interval(value) == seconds


@pytest.mark.parametrize("value", ["", "5", "abc", "1d", "-5m", "1.5h"])
def test_bad_interval(value):
    with pytest.raises(argparse.ArgumentTypeError):
        interval(value)


def test_history(network, capsys):
    assert "No scans yet" in run(capsys, "history")

    run(capsys, "discover")
    network.open_ports = {CAMERA.ip: {23}}
    run(capsys, "check")

    lines = run(capsys, "history").splitlines()
    assert lines[0].split() == ["SCAN", "TIME", "NETWORK", "DEVICES", "PORTS", "ALERTS"]
    assert lines[1].startswith("#2")
    assert lines[1].split()[-3:] == ["2", str(len(DEFAULT_CHECK_PORTS)), "1"]
    assert lines[2].startswith("#1")
    assert lines[2].split()[-2:] == ["-", "0"]  # discovery-only: no ports checked


def test_export_to_terminal_and_file(network, netguard_home, capsys):
    run(capsys, "check")

    scans = json.loads(run(capsys, "export", "scans"))
    assert scans[0]["devices"][0]["ip"] == ROUTER.ip

    target = netguard_home / "devices.csv"
    assert "Exported devices as CSV" in run(
        capsys, "export", "devices", "-f", "csv", "-o", str(target)
    )
    assert target.read_text().startswith(
        "mac,ip,name,mdns_name,hostname,vendor,device_type,first_seen,last_seen"
    )


@pytest.fixture
def fake_uvicorn(monkeypatch, netguard_home):
    """Record how the dashboard server would be started, without starting it."""
    import uvicorn

    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: calls.append(kwargs))
    return calls


def test_serve_listens_on_localhost_by_default(fake_uvicorn, capsys):
    assert cli.main(["serve"]) == 0
    assert fake_uvicorn == [{"host": "127.0.0.1", "port": 8000, "log_level": "warning"}]
    out, err = capsys.readouterr()
    assert "http://127.0.0.1:8000" in out
    assert err == ""


def test_serve_warns_when_reachable_from_the_network(fake_uvicorn, capsys):
    assert cli.main(["serve", "--host", "0.0.0.0", "--port", "9000"]) == 0
    assert fake_uvicorn[0]["host"] == "0.0.0.0"
    assert fake_uvicorn[0]["port"] == 9000
    assert "no login" in capsys.readouterr().err


def test_serve_without_web_extras(monkeypatch, netguard_home, capsys):
    monkeypatch.setitem(sys.modules, "uvicorn", None)  # makes `import uvicorn` fail
    assert cli.main(["serve"]) == 2
    assert 'pip install -e ".[web]"' in capsys.readouterr().err


# --- ARP spoofing and accepted risks ----------------------------------------------

ATTACKER_MAC = "02:66:6f:6f:00:01"


def test_check_detects_a_changed_router_mac(network, capsys):
    run(capsys, "check")
    run(capsys, "baseline", "save")
    network.devices = [Device(ROUTER.ip, ATTACKER_MAC), CAMERA]

    out = run(capsys, "check")

    assert f"CRITICAL  The router 192.168.1.1 now answers with MAC {ATTACKER_MAC}" in out


def test_check_ignores_a_router_outside_the_network(network, capsys):
    network.gateway = "10.0.0.1"  # e.g. a VPN's router
    run(capsys, "check")
    run(capsys, "baseline", "save")
    network.devices = [Device(ROUTER.ip, ATTACKER_MAC), CAMERA]

    assert "The router" not in run(capsys, "check")


def latest_alert_id(netguard_home, kind) -> int:
    with closing(storage.connect(netguard_home / "netguard.db")) as conn:
        return next(s.id for s in storage.list_alerts(conn) if s.alert.kind == kind)


def test_accept_hides_an_alert_until_unaccepted(network, netguard_home, capsys):
    network.open_ports = {ROUTER.ip: {80}, CAMERA.ip: {23, 554}}
    assert "Risky service 23 (telnet)" in run(capsys, "check")

    alerts_out = run(capsys, "alerts")
    assert alerts_out.splitlines()[0].startswith("ID     TIME")
    alert_id = latest_alert_id(netguard_home, AlertKind.RISKY_SERVICE)

    out = run(capsys, "accept", str(alert_id), "--note", "old camera, isolated")
    assert "Accepted (ID 1): Risky service 23 (telnet)" in out
    assert "Already accepted" in run(capsys, "accept", str(alert_id))

    listed = run(capsys, "accepted")
    assert "192.168.1.37 (camera.lan)" in listed
    assert "port 23 (telnet)" in listed
    assert "old camera, isolated" in listed

    out = run(capsys, "check")
    assert "23 (telnet), 554 (rtsp)" in out  # still listed as open, just not alerted
    assert "Risky service 23" not in out
    assert "1 accepted alert not shown" in out

    assert "Removed accepted risk 1" in run(capsys, "unaccept", "1")
    assert "Risky service 23 (telnet)" in run(capsys, "check")
    assert "No accepted risks" in run(capsys, "accepted")


def test_new_devices_are_not_accepted_but_added_to_the_baseline(network, netguard_home, capsys):
    run(capsys, "check")
    run(capsys, "baseline", "save")
    network.devices = [ROUTER, CAMERA, Device("192.168.1.66", "3c:22:fb:00:00:66")]
    run(capsys, "check")
    alert_id = latest_alert_id(netguard_home, AlertKind.NEW_DEVICE)

    assert cli.main(["accept", str(alert_id)]) == 1
    assert "baseline save --merge" in capsys.readouterr().err


def test_accept_and_unaccept_unknown_ids(netguard_home, capsys):
    assert cli.main(["accept", "99"]) == 1
    assert "no alert with ID 99" in capsys.readouterr().err
    assert cli.main(["unaccept", "99"]) == 1
    assert "no accepted risk with ID 99" in capsys.readouterr().err


# --- Phase 8: names, networks, rotated MACs ----------------------------------------


def test_name_a_device(network, capsys):
    run(capsys, "check")

    assert 'Named 192.168.1.37 (fc:fd:71:48:25:31) "Front door camera"' in run(
        capsys, "name", CAMERA.ip, "Front door camera"
    )
    assert "Front door camera" in run(capsys, "devices")
    network.open_ports = {CAMERA.ip: {23}}
    assert "on 192.168.1.37 (Front door camera, AltoBeam Inc.)" in run(capsys, "check")

    out = run(capsys, "name", CAMERA.mac, "--clear")
    assert "it shows as camera.lan again" in out
    assert "Front door camera" not in run(capsys, "devices")


def test_name_errors(network, capsys):
    run(capsys, "check")
    assert cli.main(["name", "192.168.1.250", "Nobody"]) == 1
    assert "no known device at 192.168.1.250" in capsys.readouterr().err
    assert cli.main(["name", CAMERA.ip]) == 2  # neither a name nor --clear
    assert cli.main(["name", CAMERA.ip, "Cam", "--clear"]) == 2


def test_check_labels_the_router(network, netguard_home, capsys):
    run(capsys, "check")
    with closing(storage.connect(netguard_home / "netguard.db")) as conn:
        assert storage.find_device(conn, ROUTER.ip).device_type == "router"


def test_networks_list_rename_and_remove(network, capsys):
    assert "No networks saved yet" in run(capsys, "networks")
    run(capsys, "check")
    run(capsys, "baseline", "save")

    listed = run(capsys, "networks")
    assert "1    192.168.1.0/24        192.168.1.0/24      dc:08:da:d2:14:11  2" in listed

    assert "Renamed network 1 to Home" in run(capsys, "networks", "rename", "1", "Home")
    assert "=== Home (192.168.1.0/24), router dc:08:da:d2:14:11 ===" in run(capsys, "baseline")
    assert "Compared with the baseline of Home (192.168.1.0/24)" in run(capsys, "check")

    assert "Removed network 1" in run(capsys, "networks", "remove", "1")
    assert "No baseline yet" in run(capsys, "check")
    assert cli.main(["networks", "remove", "1"]) == 1
    assert cli.main(["networks", "rename", "7", "X"]) == 1


def test_a_friends_network_with_the_same_range_gets_its_own_baseline(network, capsys):
    run(capsys, "check")
    run(capsys, "baseline", "save", "--name", "Home")

    # Same 192.168.1.0/24, but another router and none of our devices.
    friends_router = Device(ROUTER.ip, "a4:2b:b0:00:00:01", "router.home", None)
    tv = Device("192.168.1.50", "a4:77:33:00:00:50", "tv.home", None)
    network.devices = [friends_router, tv]
    out = run(capsys, "check")
    assert "This network has no baseline yet" in out
    assert "The router" not in out  # not mistaken for ARP spoofing at home
    assert "New device" not in out

    assert "Saved 2 devices to the baseline of Friends" in run(
        capsys, "baseline", "save", "--name", "Friends"
    )
    assert "Compared with the baseline of Friends" in run(capsys, "check")

    network.devices = [ROUTER, CAMERA]  # back home
    assert "Compared with the baseline of Home" in run(capsys, "check")


def test_phone_with_a_rotated_private_mac(network, netguard_home, capsys):
    old_phone = Device("192.168.1.68", "ce:73:6d:1e:05:a7", "Borhans-iPhone.local", RANDOMIZED)
    network.devices = [ROUTER, CAMERA, old_phone]
    run(capsys, "check")
    run(capsys, "baseline", "save")
    run(capsys, "name", old_phone.ip, "My phone")

    new_phone = Device("192.168.1.70", "9e:41:07:12:34:88", "Borhans-iPhone.local", RANDOMIZED)
    network.devices = [ROUTER, CAMERA, new_phone]
    out = run(capsys, "check")
    assert "INFO      Known device 192.168.1.70 (Borhans-iPhone.local" in out
    assert "changed its private MAC from ce:73:6d:1e:05:a7 to 9e:41:07:12:34:88" in out
    assert "New device" not in out
    assert "Known device not seen" not in out

    # The baseline and the name followed the phone, so the next check is quiet.
    assert "All clear" in run(capsys, "check")
    with closing(storage.connect(netguard_home / "netguard.db")) as conn:
        assert storage.find_device(conn, new_phone.mac).alias == "My phone"
