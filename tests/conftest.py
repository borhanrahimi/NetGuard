import pytest

from netguard import mdns


@pytest.fixture(autouse=True)
def no_real_mdns(monkeypatch):
    """No test may send real mDNS queries (test_mdns.py keeps the real browse() for its own)."""
    monkeypatch.setattr(mdns, "browse", lambda wait=1.5: {})
