import struct

import pytest

from netguard import mdns
from netguard.mdns import (
    TYPE_A,
    TYPE_PTR,
    TYPE_SRV,
    TYPE_TXT,
    MdnsDevice,
    Record,
    build_query,
    clean_text,
    collect,
    encode_name,
    parse_message,
    read_name,
    service_types,
)

# Captured before conftest.py replaces browse() for every test.
REAL_BROWSE = mdns.browse

TV = "192.168.1.30"
PRINTER = "192.168.1.10"


def record(name: str, rtype: int, rdata: bytes) -> bytes:
    return encode_name(name) + struct.pack("!HHIH", rtype, 1, 120, len(rdata)) + rdata


def response(*records: bytes, questions: list[str] = ()) -> bytes:
    header = struct.pack("!6H", 0, 0x8400, len(questions), len(records), 0, 0)
    body = b"".join(encode_name(q) + struct.pack("!2H", TYPE_PTR, 1) for q in questions)
    return header + body + b"".join(records)


def txt(**values: str) -> bytes:
    out = b""
    for key, value in values.items():
        item = f"{key}={value}".encode()
        out += bytes([len(item)]) + item
    return out


def srv(target: str, port: int = 631) -> bytes:
    return struct.pack("!3H", 0, 0, port) + encode_name(target)


# --- Messages --------------------------------------------------------------------


def test_build_query():
    query = build_query(["_ipp._tcp.local", "_airplay._tcp.local"])
    assert struct.unpack_from("!6H", query) == (0, 0, 2, 0, 0, 0)
    assert encode_name("_ipp._tcp.local") + struct.pack("!2H", TYPE_PTR, 1) in query


def test_parse_every_record_type():
    data = response(
        record("_ipp._tcp.local", TYPE_PTR, encode_name("Office Printer._ipp._tcp.local")),
        record("Office Printer._ipp._tcp.local", TYPE_SRV, srv("HP12AB34.local")),
        record("Office Printer._ipp._tcp.local", TYPE_TXT, txt(ty="HP LaserJet", rp="ipp")),
        record("HP12AB34.local", TYPE_A, bytes([192, 168, 1, 10])),
        questions=["_ipp._tcp.local"],
    )

    assert parse_message(data) == [
        Record("_ipp._tcp.local", TYPE_PTR, "Office Printer._ipp._tcp.local"),
        Record("Office Printer._ipp._tcp.local", TYPE_SRV, (0, 0, 631, "HP12AB34.local")),
        Record("Office Printer._ipp._tcp.local", TYPE_TXT, {"ty": "HP LaserJet", "rp": "ipp"}),
        Record("HP12AB34.local", TYPE_A, PRINTER),
    ]


def test_read_compressed_name():
    # "local" at offset 0, then "_ipp._tcp" followed by a pointer back to offset 0.
    data = encode_name("local") + b"\x04_ipp\x04_tcp\xc0\x00"
    assert read_name(data, 7) == ("_ipp._tcp.local", len(data))


def test_ignores_queries():
    assert parse_message(build_query(["_ipp._tcp.local"])) == []


@pytest.mark.parametrize(
    "data",
    [
        b"\x00\x01",  # shorter than a header
        response(record("a.local", TYPE_A, b"\x01\x02\x03\x04"))[:-2],  # cut short
        struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c",  # pointer loop
    ],
)
def test_malformed_messages_raise_value_error(data):
    with pytest.raises(ValueError):
        parse_message(data)


def test_clean_text_strips_control_characters():
    # An escape sequence in a name could rewrite the user's terminal.
    assert clean_text("Evil\x1b[2J TV\n") == "Evil[2J TV"
    assert clean_text("x" * 100) == "x" * 64
    assert clean_text("\x00\x07") is None


# --- From records to devices -------------------------------------------------------


def ptr(service: str, instance: str) -> Record:
    return Record(f"{service}.local", TYPE_PTR, f"{instance}.{service}.local")


def test_collect_names_types_and_addresses():
    responses = [
        (
            PRINTER,
            [
                ptr("_ipp._tcp", "HP LaserJet Pro M404"),
                Record("HP LaserJet Pro M404._ipp._tcp.local", TYPE_SRV, (0, 0, 631, "HP12.local")),
                Record("HP12.local", TYPE_A, PRINTER),
            ],
        ),
        (
            TV,
            [
                ptr("_googlecast._tcp", "Chromecast-4f2a9c"),
                Record("Chromecast-4f2a9c._googlecast._tcp.local", TYPE_TXT, {"fn": "Living Room"}),
            ],
        ),
    ]

    devices = collect(responses)

    assert devices[PRINTER] == MdnsDevice(
        PRINTER, "HP LaserJet Pro M404", "HP12.local", {"_ipp._tcp"}
    )
    assert devices[PRINTER].device_type == "printer"
    assert devices[TV].name == "Living Room"  # the name the user chose, from TXT "fn"
    assert devices[TV].device_type == "media player"


def test_a_record_beats_the_sender():
    # A Bonjour sleep proxy (e.g. an Apple TV) answers for a sleeping Mac.
    responses = [
        (
            TV,
            [
                ptr("_smb._tcp", "Sam's iMac"),
                Record("Sam's iMac._smb._tcp.local", TYPE_SRV, (0, 0, 445, "imac.local")),
                Record("imac.local", TYPE_A, "192.168.1.21"),
            ],
        )
    ]
    assert set(collect(responses)) == {"192.168.1.21"}


def test_only_human_names_are_kept():
    responses = [
        (
            "192.168.1.31",
            [
                ptr("_spotify-connect._tcp", "SpZc-0F953B"),  # an ID, not a name
                ptr("_raop._tcp", "A1B2C3D4E5F6@Kitchen"),
            ],
        ),
        ("192.168.1.149", [ptr("_companion-link._tcp", "B323B40F-E58A-4D39-91A1-4E971826FEA4")]),
        ("192.168.1.139", [ptr("_matterd._udp", "196594"), ptr("_t35._sub._matterd._udp", "x")]),
    ]

    devices = collect(responses)

    assert devices["192.168.1.31"].name == "Kitchen"
    assert devices["192.168.1.31"].device_type == "speaker"
    assert devices["192.168.1.149"].name is None  # a UUID
    assert devices["192.168.1.149"].device_type == "Apple device"
    assert devices["192.168.1.139"].services == {"_matterd._udp"}  # subtypes skipped
    assert devices["192.168.1.139"].device_type == "smart home"


def test_device_type_prefers_the_most_telling_service():
    mac = MdnsDevice("1.1.1.1", services={"_smb._tcp", "_companion-link._tcp", "_ssh._tcp"})
    assert mac.device_type == "Apple device"
    assert MdnsDevice("1.1.1.2", services={"_http._tcp"}).device_type is None


def test_service_types():
    responses = [
        (
            TV,
            [
                Record(mdns.SERVICE_TYPES_NAME, TYPE_PTR, "_googlecast._tcp.local"),
                Record(mdns.SERVICE_TYPES_NAME, TYPE_PTR, "_airplay._tcp.local"),
            ],
        ),
        (PRINTER, [Record(mdns.SERVICE_TYPES_NAME, TYPE_PTR, "_airplay._tcp.local")]),
    ]
    assert service_types(responses) == ["_airplay._tcp.local", "_googlecast._tcp.local"]


# --- browse() ------------------------------------------------------------------------


def test_browse_asks_for_service_types_then_their_devices(monkeypatch):
    asked = []

    def ask(sock, names, wait):
        asked.append(names)
        if names == [mdns.SERVICE_TYPES_NAME]:
            return [(TV, [Record(mdns.SERVICE_TYPES_NAME, TYPE_PTR, "_googlecast._tcp.local")])]
        return [(TV, [ptr("_googlecast._tcp", "Living Room TV")])]

    monkeypatch.setattr(mdns, "ask", ask)

    devices = REAL_BROWSE(wait=0.01)

    assert asked == [[mdns.SERVICE_TYPES_NAME], ["_googlecast._tcp.local"]]
    assert devices[TV].name == "Living Room TV"


def test_browse_finds_nothing_quietly(monkeypatch):
    monkeypatch.setattr(mdns, "ask", lambda sock, names, wait: [])
    assert REAL_BROWSE(wait=0.01) == {}

    def no_network(sock, names, wait):
        raise OSError("Network is unreachable")

    monkeypatch.setattr(mdns, "ask", no_network)
    assert REAL_BROWSE(wait=0.01) == {}
