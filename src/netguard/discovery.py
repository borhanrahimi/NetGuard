"""Find devices on the local network.

Discovery needs no root privileges and works in two passes:

1. Ping sweep: ping every address in the subnet at the same time. A reply
   proves the host is up. As a side effect, the OS has to learn each
   host's MAC address (via ARP) before it can send the ping.
2. ARP cache: read the OS's ARP table to get those MAC addresses. This also
   finds devices that ignore ping (many phones and firewalled PCs) but still
   answered the ARP request that the ping triggered.

While the sweep runs, an mDNS / Bonjour query asks devices for their names and
services (see netguard.mdns), which also finds some that ignore ping.
"""

import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from netguard import mdns
from netguard.host_info import get_local_ip
from netguard.vendors import lookup_vendor

DEFAULT_PREFIX = 24
DEFAULT_TIMEOUT = 1.0
DEFAULT_WORKERS = 64
MAX_HOSTS = 4096

LINUX_ARP_FILE = Path("/proc/net/arp")

# An IPv4 address followed, later on the same line, by a MAC address. Matches:
#   macOS / BSD:  ? (192.168.1.1) at dc:8:da:d2:14:11 on en0 ifscope [ethernet]
#   Linux:        192.168.1.1  0x1  0x2  dc:08:da:d2:14:11  *  eth0
#   Windows:      192.168.1.1       dc-08-da-d2-14-11     dynamic
ARP_LINE = re.compile(
    r"\b(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b.*?"
    r"\b(?P<mac>[0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})\b",
    re.IGNORECASE,
)

# Not real devices: "no MAC yet" and the broadcast address.
IGNORED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


@dataclass
class Device:
    ip: str
    mac: str | None = None
    hostname: str | None = None
    vendor: str | None = None
    mdns_name: str | None = None  # the name it announces, e.g. "Living Room TV"
    device_type: str | None = None  # e.g. "printer", from its mDNS services


def parse_network(spec: str) -> ipaddress.IPv4Network:
    """Turn "192.168.1.0/24" into a network, rejecting ones too big to sweep."""
    try:
        network = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        raise ValueError(f"invalid network: {spec!r}") from None
    if network.version != 4:
        raise ValueError(f"only IPv4 networks are supported: {spec!r}")
    if network.num_addresses > MAX_HOSTS:
        raise ValueError(f"network is too large (more than {MAX_HOSTS} addresses): {spec!r}")
    return network


def default_network(local_ip: str | None = None) -> ipaddress.IPv4Network:
    """Guess the LAN as the /24 around this machine's IP (true for most home networks)."""
    local_ip = local_ip or get_local_ip()
    if local_ip is None:
        raise ValueError("could not detect the local IP address; pass a network explicitly")
    return ipaddress.ip_network(f"{local_ip}/{DEFAULT_PREFIX}", strict=False)


def normalize_mac(mac: str) -> str:
    """Write every MAC the same way: "DC-8-DA-..." becomes "dc:08:da:..."."""
    return ":".join(part.zfill(2) for part in re.split("[:-]", mac.lower()))


def ping_command(ip: str, timeout: float) -> list[str]:
    """Build a one-packet ping command; each OS spells the timeout differently."""
    system = platform.system()
    if system == "Windows":
        return ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]  # milliseconds
    if system == "Darwin":
        return ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip]  # milliseconds
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout))), ip]  # whole seconds


def ping(ip: str, timeout: float = DEFAULT_TIMEOUT) -> bool:
    """Return True if the host answers a single ping."""
    try:
        completed = subprocess.run(
            ping_command(ip, timeout),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 1,  # safety net in case ping ignores its own timeout
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0


def ping_sweep(
    network: ipaddress.IPv4Network,
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
) -> set[str]:
    """Ping every host address in the network at once; return the ones that replied."""
    hosts = [str(ip) for ip in network.hosts()]
    if not hosts:
        return set()
    with ThreadPoolExecutor(max_workers=min(workers, len(hosts))) as pool:
        replies = pool.map(lambda ip: ping(ip, timeout), hosts)
        return {ip for ip, alive in zip(hosts, replies, strict=True) if alive}


def parse_arp_table(text: str) -> dict[str, str]:
    """Map IP -> MAC from ARP table text (macOS, Linux, or Windows format)."""
    table = {}
    for line in text.splitlines():
        match = ARP_LINE.search(line)
        if not match:
            continue  # headers, "(incomplete)" entries, interface lines
        mac = normalize_mac(match["mac"])
        if mac not in IGNORED_MACS:
            table[match["ip"]] = mac
    return table


def read_arp_table() -> dict[str, str]:
    """Read the OS's ARP cache. Returns an empty dict if it can't be read."""
    try:
        if LINUX_ARP_FILE.exists():
            # Linux exposes the cache as a file, and many distros no longer ship `arp`.
            return parse_arp_table(LINUX_ARP_FILE.read_text())
        command = ["arp", "-a"] if platform.system() == "Windows" else ["arp", "-an"]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return parse_arp_table(completed.stdout)


def lookup_hostname(ip: str) -> str | None:
    """Reverse DNS: ask the network's DNS server (usually the router) for a name."""
    try:
        name = socket.gethostbyaddr(ip)[0]
    except OSError:
        return None
    # Devices choose their own names through DHCP, so keep printable text only.
    return mdns.clean_text(name)


def discover_devices(
    network: ipaddress.IPv4Network,
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    vendors: dict[str, str] | None = None,
    use_mdns: bool = True,
) -> list[Device]:
    """Find live devices in the network, sorted by IP address.

    vendors is an OUI -> manufacturer table (see netguard.vendors); without it,
    only randomized MACs get a vendor label. use_mdns=False skips asking devices
    for their names over mDNS.
    """
    with ThreadPoolExecutor(max_workers=1) as background:
        announced_future = background.submit(mdns.browse) if use_mdns else None
        alive = ping_sweep(network, timeout=timeout, workers=workers)
        announced = announced_future.result() if announced_future else {}
    arp_table = read_arp_table()  # read after the sweep, so it is freshly filled

    # The ARP cache covers every network this machine talks to; keep only ours.
    host_ips = {str(ip) for ip in network.hosts()}
    found = alive | ((arp_table.keys() | announced.keys()) & host_ips)
    ips = sorted(found, key=ipaddress.ip_address)
    if not ips:
        return []

    with ThreadPoolExecutor(max_workers=min(workers, len(ips))) as pool:
        hostnames = list(pool.map(lookup_hostname, ips))

    devices = []
    for ip, hostname in zip(ips, hostnames, strict=True):
        mac = arp_table.get(ip)
        vendor = lookup_vendor(mac, vendors or {}) if mac else None
        info = announced.get(ip)
        devices.append(
            Device(
                ip=ip,
                mac=mac,
                # A device's own mDNS name ("Borhans-iPhone.local") stays the same when
                # its private MAC changes; routers often number theirs ("iphone-761").
                hostname=(info.hostname if info else None) or hostname,
                vendor=vendor,
                mdns_name=info.name if info else None,
                device_type=info.device_type if info else None,
            )
        )
    return devices
