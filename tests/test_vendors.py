import io

import pytest

from netguard import vendors
from netguard.vendors import (
    RANDOMIZED,
    download_vendors,
    is_randomized,
    load_vendors,
    lookup_vendor,
    parse_vendor_csv,
)

SAMPLE_CSV = """\
Registry,Assignment,Organization Name,Organization Address
MA-L,DC08DA,ASKEY COMPUTER CORP,"10F,No.119,JIANKANG RD,ZHONGHE DIST NEW TAIPEI TAIWAN TW 23585 "
MA-L,B4E25B,HP Inc.,10300 Energy Dr Spring TX US 77389
MA-L,286FB9,"Nokia Shanghai Bell Co., Ltd.","No.388 Ning Qiao Road
Shanghai CN 201206"
"""


class FakeResponse(io.BytesIO):
    """Stands in for the object urllib.request.urlopen returns."""


@pytest.fixture
def fake_download(monkeypatch):
    def use(body: bytes):
        monkeypatch.setattr(
            vendors.urllib.request, "urlopen", lambda req, timeout: FakeResponse(body)
        )

    return use


def test_parse_vendor_csv():
    assert parse_vendor_csv(io.StringIO(SAMPLE_CSV)) == {
        "DC08DA": "ASKEY COMPUTER CORP",
        "B4E25B": "HP Inc.",
        "286FB9": "Nokia Shanghai Bell Co., Ltd.",  # quoted name, address spans two lines
    }


@pytest.mark.parametrize(
    "mac, expected",
    [
        ("dc:08:da:d2:14:11", False),  # manufacturer-assigned
        ("b4:e2:5b:68:e1:7d", False),
        ("86:43:cd:51:60:09", True),  # 0x86 has the 0x02 bit set
        ("4a:ef:5c:3b:98:21", True),
        ("02:00:00:00:00:01", True),
    ],
)
def test_is_randomized(mac, expected):
    assert is_randomized(mac) is expected


class TestLookupVendor:
    table = {"DC08DA": "ASKEY COMPUTER CORP"}

    def test_known(self):
        assert lookup_vendor("dc:08:da:d2:14:11", self.table) == "ASKEY COMPUTER CORP"

    def test_unknown(self):
        assert lookup_vendor("b4:e2:5b:68:e1:7d", self.table) is None

    def test_randomized(self):
        assert lookup_vendor("86:43:cd:51:60:09", self.table) == RANDOMIZED


def test_load_vendors_missing_file(tmp_path):
    assert load_vendors(tmp_path / "oui.csv") == {}


def test_download_then_load(tmp_path, fake_download):
    fake_download(SAMPLE_CSV.encode())
    path = tmp_path / "sub" / "oui.csv"

    assert download_vendors(path) == 3
    assert load_vendors(path)["B4E25B"] == "HP Inc."


def test_bad_download_keeps_old_file(tmp_path, fake_download):
    path = tmp_path / "oui.csv"
    path.write_text(SAMPLE_CSV)
    fake_download(b"<html>Service unavailable</html>")

    with pytest.raises(ValueError):
        download_vendors(path)
    assert path.read_text() == SAMPLE_CSV


def test_default_file_uses_netguard_home(tmp_path, monkeypatch):
    monkeypatch.setenv("NETGUARD_HOME", str(tmp_path))
    assert vendors.default_vendor_file() == tmp_path / "oui.csv"
