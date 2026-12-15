"""Look up a device's manufacturer from its MAC address.

The first 3 bytes of a MAC address are an OUI (Organizationally Unique
Identifier) that the IEEE assigns to each manufacturer. The IEEE publishes the
full list as a CSV file; `netguard update-vendors` downloads it once.
"""

import csv
import io
import urllib.request
from collections.abc import Iterable
from pathlib import Path

from netguard import __version__
from netguard.paths import data_dir

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"

# Shown instead of a vendor for randomized addresses, which have no OUI.
RANDOMIZED = "(randomized MAC)"


def default_vendor_file() -> Path:
    return data_dir() / "oui.csv"


def is_randomized(mac: str) -> bool:
    """True for "locally administered" MACs, e.g. a phone's private Wi-Fi address.

    The second-lowest bit of the first byte marks an address the device made up
    itself instead of one burned in by the manufacturer.
    """
    return int(mac.split(":")[0], 16) & 0b10 != 0


def parse_vendor_csv(rows: Iterable[str]) -> dict[str, str]:
    """Map OUI ("DC08DA") -> organization name from the IEEE CSV."""
    vendors = {}
    for row in csv.DictReader(rows):
        oui = (row.get("Assignment") or "").strip().upper()
        name = (row.get("Organization Name") or "").strip()
        if len(oui) == 6 and name:
            vendors[oui] = name
    return vendors


def load_vendors(path: Path | None = None) -> dict[str, str]:
    """Read the downloaded vendor list. Returns an empty dict if it is missing."""
    path = path or default_vendor_file()
    try:
        with open(path, newline="", encoding="utf-8") as f:
            return parse_vendor_csv(f)
    except FileNotFoundError:
        return {}


def download_vendors(path: Path | None = None, url: str = OUI_URL) -> int:
    """Download the IEEE vendor list and save it. Returns the number of vendors."""
    path = path or default_vendor_file()
    request = urllib.request.Request(url, headers={"User-Agent": f"netguard/{__version__}"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read()

    vendors = parse_vendor_csv(io.StringIO(data.decode("utf-8")))
    if not vendors:
        raise ValueError("the downloaded file contains no vendors")

    # Write to a temporary file first so a failed download never leaves a broken list.
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_bytes(data)
    temp.replace(path)
    return len(vendors)


def lookup_vendor(mac: str, vendors: dict[str, str]) -> str | None:
    """Return the manufacturer for a normalized MAC ("dc:08:da:..."), if known."""
    if is_randomized(mac):
        return RANDOMIZED
    return vendors.get(mac.replace(":", "")[:6].upper())
