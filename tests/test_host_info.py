import subprocess

import pytest

from netguard import host_info
from netguard.host_info import parse_linux_route, parse_macos_route, parse_windows_route

MACOS_ROUTE = """\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
"""

LINUX_ROUTE = """\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
"""

WINDOWS_ROUTE = """\
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.43     25
"""


def test_parse_macos_route():
    assert parse_macos_route(MACOS_ROUTE) == "192.168.1.1"
    assert parse_macos_route("    gateway: link#11\n") is None  # no router (e.g. offline)
    assert parse_macos_route("route: writing to routing socket: not in table") is None


def test_parse_linux_route():
    # 0101A8C0 is little-endian hex for 192.168.1.1
    assert parse_linux_route(LINUX_ROUTE) == "192.168.1.1"
    assert parse_linux_route(LINUX_ROUTE.splitlines()[0]) is None


def test_parse_windows_route():
    assert parse_windows_route(WINDOWS_ROUTE) == "192.168.1.1"
    assert parse_windows_route("IPv4 Route Table\n") is None


def test_gateway_from_linux_route_file(tmp_path, monkeypatch):
    route_file = tmp_path / "route"
    route_file.write_text(LINUX_ROUTE)
    monkeypatch.setattr(host_info, "LINUX_ROUTE_FILE", route_file)
    assert host_info.get_default_gateway() == "192.168.1.1"


@pytest.mark.parametrize(
    "system, output, command",
    [
        ("Darwin", MACOS_ROUTE, ["route", "-n", "get", "default"]),
        ("Windows", WINDOWS_ROUTE, ["route", "print", "-4", "0.0.0.0"]),
    ],
)
def test_gateway_from_route_command(tmp_path, monkeypatch, system, output, command):
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=output, stderr="")

    monkeypatch.setattr(host_info, "LINUX_ROUTE_FILE", tmp_path / "missing")
    monkeypatch.setattr(host_info.platform, "system", lambda: system)
    monkeypatch.setattr(host_info.subprocess, "run", run)

    assert host_info.get_default_gateway() == "192.168.1.1"
    assert calls == [command]


def test_gateway_unknown_when_route_is_missing(tmp_path, monkeypatch):
    def run(cmd, **kwargs):
        raise FileNotFoundError("route")

    monkeypatch.setattr(host_info, "LINUX_ROUTE_FILE", tmp_path / "missing")
    monkeypatch.setattr(host_info.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(host_info.subprocess, "run", run)

    assert host_info.get_default_gateway() is None
