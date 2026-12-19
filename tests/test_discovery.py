import ipaddress
import subprocess

import pytest

from netguard import discovery
from netguard.discovery import (
    Device,
    default_network,
    discover_devices,
    normalize_mac,
    parse_arp_table,
    parse_network,
    ping,
    ping_command,
    ping_sweep,
)
from netguard.mdns import MdnsDevice
from netguard.vendors import RANDOMIZED

MACOS_ARP = """\
? (192.168.1.1) at dc:8:da:d2:14:11 on en0 ifscope [ethernet]
? (192.168.1.15) at 86:43:cd:51:60:9 on en0 ifscope [ethernet]
? (192.168.1.25) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
"""

LINUX_ARP = """\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         dc:08:da:d2:14:11     *        eth0
192.168.1.25     0x1         0x0         00:00:00:00:00:00     *        eth0
"""

WINDOWS_ARP = """\
Interface: 192.168.1.43 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           dc-08-da-d2-14-11     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
"""


class TestParseNetwork:
    def test_cidr(self):
        assert parse_network("192.168.1.0/24") == ipaddress.ip_network("192.168.1.0/24")

    def test_host_bits_are_ignored(self):
        assert parse_network("192.168.1.43/24") == ipaddress.ip_network("192.168.1.0/24")

    @pytest.mark.parametrize("spec", ["", "abc", "192.168.1.0/33", "fe80::/64", "10.0.0.0/8"])
    def test_invalid(self, spec):
        with pytest.raises(ValueError):
            parse_network(spec)


class TestDefaultNetwork:
    def test_uses_slash_24_around_local_ip(self):
        assert default_network("192.168.1.43") == ipaddress.ip_network("192.168.1.0/24")

    def test_no_local_ip(self, monkeypatch):
        monkeypatch.setattr(discovery, "get_local_ip", lambda: None)
        with pytest.raises(ValueError):
            default_network()


class TestNormalizeMac:
    def test_pads_and_lowercases(self):
        assert normalize_mac("DC:8:DA:D2:14:11") == "dc:08:da:d2:14:11"

    def test_windows_dashes(self):
        assert normalize_mac("dc-08-da-d2-14-11") == "dc:08:da:d2:14:11"


class TestParseArpTable:
    def test_macos(self):
        assert parse_arp_table(MACOS_ARP) == {
            "192.168.1.1": "dc:08:da:d2:14:11",
            "192.168.1.15": "86:43:cd:51:60:09",
        }

    def test_linux(self):
        assert parse_arp_table(LINUX_ARP) == {"192.168.1.1": "dc:08:da:d2:14:11"}

    def test_windows(self):
        assert parse_arp_table(WINDOWS_ARP) == {"192.168.1.1": "dc:08:da:d2:14:11"}

    def test_empty(self):
        assert parse_arp_table("") == {}


class TestPing:
    @pytest.mark.parametrize(
        "system, expected",
        [
            ("Darwin", ["ping", "-c", "1", "-W", "500", "10.0.0.1"]),
            ("Linux", ["ping", "-c", "1", "-W", "1", "10.0.0.1"]),
            ("Windows", ["ping", "-n", "1", "-w", "500", "10.0.0.1"]),
        ],
    )
    def test_command_per_os(self, monkeypatch, system, expected):
        monkeypatch.setattr(discovery.platform, "system", lambda: system)
        assert ping_command("10.0.0.1", 0.5) == expected

    @pytest.mark.parametrize("returncode, expected", [(0, True), (2, False)])
    def test_exit_code(self, monkeypatch, returncode, expected):
        def fake_run(command, **kwargs):
            return subprocess.CompletedProcess(command, returncode)

        monkeypatch.setattr(discovery.subprocess, "run", fake_run)
        assert ping("10.0.0.1") is expected

    def test_ping_missing(self, monkeypatch):
        def fake_run(command, **kwargs):
            raise FileNotFoundError("ping")

        monkeypatch.setattr(discovery.subprocess, "run", fake_run)
        assert ping("10.0.0.1") is False


def test_ping_sweep_pings_every_host(monkeypatch):
    pinged = []

    def fake_ping(ip, timeout):
        pinged.append(ip)
        return ip == "10.0.0.2"

    monkeypatch.setattr(discovery, "ping", fake_ping)
    network = ipaddress.ip_network("10.0.0.0/29")  # hosts .1 to .6

    assert ping_sweep(network) == {"10.0.0.2"}
    assert sorted(pinged) == [f"10.0.0.{i}" for i in range(1, 7)]


def test_discover_devices_combines_ping_and_arp(monkeypatch):
    monkeypatch.setattr(discovery, "ping_sweep", lambda network, timeout, workers: {"10.0.0.10"})
    monkeypatch.setattr(
        discovery,
        "read_arp_table",
        lambda: {
            "10.0.0.2": "dc:08:da:00:00:02",  # ignored ping, but answered ARP
            "10.0.0.10": "86:43:cd:51:60:09",  # randomized (private) MAC
            "172.16.0.1": "dc:08:da:00:00:99",  # a different network
        },
    )
    monkeypatch.setattr(
        discovery, "lookup_hostname", lambda ip: "router" if ip == "10.0.0.2" else None
    )

    devices = discover_devices(
        ipaddress.ip_network("10.0.0.0/24"), vendors={"DC08DA": "ASKEY COMPUTER CORP"}
    )

    # Sorted numerically: "10.0.0.2" comes before "10.0.0.10".
    assert devices == [
        Device("10.0.0.2", "dc:08:da:00:00:02", "router", "ASKEY COMPUTER CORP"),
        Device("10.0.0.10", "86:43:cd:51:60:09", None, RANDOMIZED),
    ]


def test_discover_devices_ping_only_has_no_mac(monkeypatch):
    monkeypatch.setattr(discovery, "ping_sweep", lambda network, timeout, workers: {"10.0.0.5"})
    monkeypatch.setattr(discovery, "read_arp_table", lambda: {})
    monkeypatch.setattr(discovery, "lookup_hostname", lambda ip: None)

    assert discover_devices(ipaddress.ip_network("10.0.0.0/24")) == [Device("10.0.0.5")]


def test_discover_devices_nothing_found(monkeypatch):
    monkeypatch.setattr(discovery, "ping_sweep", lambda network, timeout, workers: set())
    monkeypatch.setattr(discovery, "read_arp_table", lambda: {})
    assert discover_devices(ipaddress.ip_network("10.0.0.0/24")) == []


def test_discover_devices_adds_mdns_names_and_types(monkeypatch):
    announced = {
        "10.0.0.10": MdnsDevice("10.0.0.10", "Office Printer", "HP12.local", {"_ipp._tcp"}),
        # Ignores ping, but announced itself.
        "10.0.0.30": MdnsDevice("10.0.0.30", "Living Room", None, {"_googlecast._tcp"}),
        "192.168.5.5": MdnsDevice("192.168.5.5", "Elsewhere"),  # not on this network
    }
    monkeypatch.setattr(discovery.mdns, "browse", lambda: announced)
    monkeypatch.setattr(discovery, "ping_sweep", lambda network, timeout, workers: {"10.0.0.10"})
    monkeypatch.setattr(discovery, "read_arp_table", lambda: {"10.0.0.30": "a4:77:33:00:00:30"})
    monkeypatch.setattr(discovery, "lookup_hostname", lambda ip: f"host-{ip[-2:]}.lan")

    devices = discover_devices(ipaddress.ip_network("10.0.0.0/24"))

    assert devices == [
        # The device's own mDNS hostname wins over the router's name for it.
        Device("10.0.0.10", None, "HP12.local", None, "Office Printer", "printer"),
        Device(
            "10.0.0.30", "a4:77:33:00:00:30", "host-30.lan", None, "Living Room", "media player"
        ),
    ]


def test_discover_devices_without_mdns(monkeypatch):
    def browse():
        raise AssertionError("mDNS should not be used")

    monkeypatch.setattr(discovery.mdns, "browse", browse)
    monkeypatch.setattr(discovery, "ping_sweep", lambda network, timeout, workers: set())
    monkeypatch.setattr(discovery, "read_arp_table", lambda: {})
    assert discover_devices(ipaddress.ip_network("10.0.0.0/24"), use_mdns=False) == []


def test_hostnames_from_the_network_are_cleaned(monkeypatch):
    monkeypatch.setattr(
        discovery.socket, "gethostbyaddr", lambda ip: ("evil\x1b[31m.lan", [], [ip])
    )
    assert discovery.lookup_hostname("10.0.0.5") == "evil[31m.lan"
