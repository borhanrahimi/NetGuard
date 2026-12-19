"""Ask devices for their names and services over mDNS / Bonjour, with no extra packages.

Printers, TVs, speakers, Apple devices, and smart-home gear announce themselves on
the local network with multicast DNS (RFC 6762) and DNS service discovery (RFC 6763):
"I am 'Living Room TV', I offer Google Cast". NetGuard asks once, in two rounds:

1. Which service types exist?  (a PTR query for _services._dns-sd._udp.local)
2. Who offers each of them?    (PTR queries for _ipp._tcp.local, _googlecast._tcp.local, ...)

Queries are sent from an ordinary port rather than 5353, which makes them "legacy
unicast" queries (RFC 6762 section 6.7): devices answer straight back to that port,
so NetGuard never has to share port 5353 with the OS's own mDNS service.

Names come from the network, so anyone on it can choose theirs. They are cleaned of
control characters (which could rewrite the terminal) and only ever displayed: no
security decision depends on them.
"""

import ipaddress
import re
import select
import socket
import struct
import time
from dataclasses import dataclass, field

MDNS_ADDRESS = ("224.0.0.251", 5353)
SERVICE_TYPES_NAME = "_services._dns-sd._udp.local"

TYPE_A, TYPE_PTR, TYPE_TXT, TYPE_SRV = 1, 12, 16, 33
CLASS_IN = 1

MAX_NAME_LENGTH = 64
QUESTIONS_PER_PACKET = 12

# Service type -> device type, most telling first: a Mac offers both
# _companion-link and _smb, and should be called an Apple device, not a computer.
DEVICE_TYPES = [
    ("printer", {"_ipp", "_ipps", "_printer", "_pdl-datastream", "_uscan", "_scanner"}),
    ("media player", {"_googlecast", "_amzn-wplay"}),
    ("speaker", {"_sonos"}),
    ("Apple device", {"_companion-link", "_apple-mobdev2", "_rdlink", "_remotepairing"}),
    ("media player", {"_airplay"}),
    ("speaker", {"_raop"}),
    ("smart home", {"_hap", "_homekit", "_matter", "_matterc", "_matterd"}),
    ("computer", {"_smb", "_afpovertcp", "_ssh", "_sftp-ssh", "_rfb", "_workstation"}),
]

# Services whose instance names are chosen by people ("Living Room", "HP LaserJet").
# Others use IDs: Spotify Connect "SpZc-0F953B", Matter "196594", UUIDs.
NAMED_SERVICES = {
    "_airplay",
    "_raop",
    "_companion-link",
    "_googlecast",
    "_amzn-wplay",
    "_ipp",
    "_ipps",
    "_printer",
    "_pdl-datastream",
    "_hap",
    "_sonos",
    "_smb",
    "_afpovertcp",
}
# Hex IDs and UUIDs are not names, even from a named service.
ID_LIKE = re.compile(r"[0-9a-f]{2,}(?:-[0-9a-f]+)*", re.IGNORECASE)


@dataclass
class Record:
    name: str
    type: int
    data: object  # str (PTR, A), tuple (SRV), dict (TXT)


@dataclass
class MdnsDevice:
    ip: str
    name: str | None = None  # friendly name, e.g. "Living Room TV"
    hostname: str | None = None  # e.g. "HP12AB34.local"
    services: set[str] = field(default_factory=set)  # e.g. {"_ipp._tcp"}

    @property
    def device_type(self) -> str | None:
        prefixes = {service.split(".")[0] for service in self.services}
        for device_type, markers in DEVICE_TYPES:
            if prefixes & markers:
                return device_type
        return None


def clean_text(text: str) -> str | None:
    """Keep printable characters only, and not too many of them."""
    cleaned = "".join(ch for ch in text if ch.isprintable()).strip()
    return cleaned[:MAX_NAME_LENGTH] or None


# --- Building and reading DNS messages -----------------------------------------


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode()
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(names: list[str], qtype: int = TYPE_PTR) -> bytes:
    """A DNS query with one question per name."""
    header = struct.pack("!6H", 0, 0, len(names), 0, 0, 0)  # id, flags, counts
    return header + b"".join(encode_name(n) + struct.pack("!2H", qtype, CLASS_IN) for n in names)


def read_name(data: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """Read a possibly compressed name. Returns (name, offset after it)."""
    labels = []
    while True:
        if offset >= len(data):
            raise ValueError("name runs past the end of the message")
        length = data[offset]
        if length & 0xC0 == 0xC0:  # pointer to a name earlier in the message
            if depth > 10:
                raise ValueError("too many name pointers")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            rest, _ = read_name(data, pointer, depth + 1)
            labels.append(rest)
            return ".".join(labels), offset + 2
        offset += 1
        if length == 0:
            return ".".join(labels), offset
        labels.append(data[offset : offset + length].decode("utf-8", "replace"))
        offset += length


def parse_message(data: bytes) -> list[Record]:
    """The answer, authority, and additional records of a DNS response.

    Raises ValueError for anything malformed; a hostile device can send anything.
    """
    try:
        _, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!6H", data)
    except struct.error:
        raise ValueError("message too short") from None
    if not flags & 0x8000:
        return []  # a query, not a response
    offset = 12
    for _ in range(qdcount):
        _, offset = read_name(data, offset)
        offset += 4

    records = []
    for _ in range(ancount + nscount + arcount):
        name, offset = read_name(data, offset)
        try:
            rtype, _, _, length = struct.unpack_from("!HHIH", data, offset)
        except struct.error:
            raise ValueError("record header runs past the end") from None
        offset += 10
        end = offset + length
        if end > len(data):
            raise ValueError("record data runs past the end")
        if rtype == TYPE_PTR:
            records.append(Record(name, rtype, read_name(data, offset)[0]))
        elif rtype == TYPE_A and length == 4:
            records.append(Record(name, rtype, str(ipaddress.IPv4Address(data[offset:end]))))
        elif rtype == TYPE_SRV and length >= 7:
            priority, weight, port = struct.unpack_from("!3H", data, offset)
            target = read_name(data, offset + 6)[0]
            records.append(Record(name, rtype, (priority, weight, port, target)))
        elif rtype == TYPE_TXT:
            records.append(Record(name, rtype, parse_txt(data[offset:end])))
        offset = end
    return records


def parse_txt(data: bytes) -> dict[str, str]:
    """TXT data is a list of length-prefixed "key=value" strings."""
    values = {}
    offset = 0
    while offset < len(data):
        length = data[offset]
        item = data[offset + 1 : offset + 1 + length].decode("utf-8", "replace")
        offset += 1 + length
        key, _, value = item.partition("=")
        if key:
            values[key.lower()] = value
    return values


# --- Turning records into devices ----------------------------------------------


def lower(name: str) -> str:
    return name.lower().rstrip(".")


def friendly_name(instance: str, service: str, txt: dict[str, str]) -> tuple[int, str] | None:
    """A display name from one service instance, with its rank (lower is better)."""
    if txt.get("fn"):
        return 0, txt["fn"]  # Chromecasts: the name the user chose
    prefix = service.split(".")[0]
    if prefix not in NAMED_SERVICES:
        return None
    name = instance[: -len(service) - len(".local") - 1].replace("\\", "")
    if prefix == "_raop":
        name = name.partition("@")[2]  # "A1B2C3D4E5F6@Living Room"
    if not name or ID_LIKE.fullmatch(name):
        return None
    return 1, name


def collect(responses: list[tuple[str, list[Record]]]) -> dict[str, MdnsDevice]:
    """Group the records of all responses by device IP address.

    responses holds (sender IP, records) pairs. A device's address comes from its
    A record when there is one, since a Bonjour sleep proxy may answer for others;
    otherwise from the sender of the response.
    """
    addresses: dict[str, str] = {}  # hostname -> IP
    targets: dict[str, str] = {}  # service instance -> hostname
    txt: dict[str, dict[str, str]] = {}  # service instance -> TXT values
    instances: list[tuple[str, str, str]] = []  # (instance, service type, sender)
    for sender, records in responses:
        for r in records:
            if r.type == TYPE_A:
                addresses[lower(r.name)] = r.data
            elif r.type == TYPE_SRV:
                targets[lower(r.name)] = r.data[3]
            elif r.type == TYPE_TXT:
                txt[lower(r.name)] = r.data
            elif r.type == TYPE_PTR and lower(r.name) != lower(SERVICE_TYPES_NAME):
                instances.append((r.data, r.name, sender))

    devices: dict[str, MdnsDevice] = {}
    best_rank: dict[str, int] = {}
    for instance, service_type, sender in instances:
        service = lower(service_type).removesuffix(".local")
        if "._sub." in service:
            continue  # a subtype ("_t35._sub._matterd._udp"), not a service of its own
        key = lower(instance)
        hostname = targets.get(key)
        ip = (addresses.get(lower(hostname)) if hostname else None) or sender
        device = devices.setdefault(ip, MdnsDevice(ip))
        device.services.add(service)
        if hostname and not device.hostname:
            device.hostname = clean_text(hostname.rstrip("."))
        found = friendly_name(instance, service, txt.get(key, {}))
        if found and found[0] < best_rank.get(ip, 99):
            best_rank[ip] = found[0]
            device.name = clean_text(found[1])
    return devices


def service_types(responses: list[tuple[str, list[Record]]]) -> list[str]:
    found = {
        r.data
        for _, records in responses
        for r in records
        if r.type == TYPE_PTR and lower(r.name) == lower(SERVICE_TYPES_NAME)
    }
    return sorted(found)


# --- Talking to the network ----------------------------------------------------


def ask(sock: socket.socket, names: list[str], wait: float) -> list[tuple[str, list[Record]]]:
    """Send PTR queries for these names and gather responses for `wait` seconds."""
    for start in range(0, len(names), QUESTIONS_PER_PACKET):
        sock.sendto(build_query(names[start : start + QUESTIONS_PER_PACKET]), MDNS_ADDRESS)
    responses = []
    deadline = time.monotonic() + wait
    while (remaining := deadline - time.monotonic()) > 0:
        ready, _, _ = select.select([sock], [], [], remaining)
        if not ready:
            break
        data, (sender, _) = sock.recvfrom(9000)
        try:
            responses.append((sender, parse_message(data)))
        except ValueError:
            continue  # ignore malformed packets
    return responses


def browse(wait: float = 1.5) -> dict[str, MdnsDevice]:
    """Find devices that announce themselves over mDNS. Returns IP -> device.

    Takes about 2 × wait seconds. Returns an empty dict if mDNS can't be used
    (no network, or multicast blocked).
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            sock.bind(("", 0))
            types = service_types(ask(sock, [SERVICE_TYPES_NAME], wait))
            if not types:
                return {}
            return collect(ask(sock, types, wait))
    except OSError:
        return {}
