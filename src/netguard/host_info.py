import ipaddress
import platform
import re
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path

LINUX_ROUTE_FILE = Path("/proc/net/route")


@dataclass
class HostInfo:
    hostname: str
    local_ip: str | None


def get_local_ip() -> str | None:
    """Return the IP address this machine uses for outbound traffic."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            # A UDP "connect" sends no packets; it only picks a network route.
            s.connect(("1.1.1.1", 80))
            return s.getsockname()[0]
    except OSError:
        return None


def get_host_info() -> HostInfo:
    return HostInfo(hostname=socket.gethostname(), local_ip=get_local_ip())


# --- Default gateway (the router) ----------------------------------------------


def parse_macos_route(text: str) -> str | None:
    """Gateway from `route -n get default`, which prints a "gateway: 192.168.1.1" line."""
    match = re.search(r"^\s*gateway:\s*(\S+)\s*$", text, re.MULTILINE)
    return valid_ipv4(match[1]) if match else None


def parse_linux_route(text: str) -> str | None:
    """Gateway from /proc/net/route: the row whose destination is 00000000.

    Addresses there are hex in little-endian byte order: 0101A8C0 is 192.168.1.1.
    """
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 3 and fields[1] == "00000000" and fields[2] != "00000000":
            try:
                return str(ipaddress.IPv4Address(bytes.fromhex(fields[2])[::-1]))
            except ValueError:
                return None
    return None


def parse_windows_route(text: str) -> str | None:
    """Gateway from `route print -4 0.0.0.0`: "0.0.0.0  0.0.0.0  192.168.1.1  ..."."""
    match = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\s", text, re.M)
    return valid_ipv4(match[1]) if match else None


def valid_ipv4(text: str) -> str | None:
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        return None  # e.g. "link#11" when there is no router


def get_default_gateway() -> str | None:
    """The router's IP address, from the OS routing table. None if it can't be found."""
    try:
        if LINUX_ROUTE_FILE.exists():
            return parse_linux_route(LINUX_ROUTE_FILE.read_text())
        if platform.system() == "Windows":
            command, parse = ["route", "print", "-4", "0.0.0.0"], parse_windows_route
        else:
            command, parse = ["route", "-n", "get", "default"], parse_macos_route
        completed = subprocess.run(command, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return parse(completed.stdout)
