from datetime import datetime, timezone

from netguard.networks import NetworkProfile, recognize

T = datetime(2026, 12, 1, tzinfo=timezone.utc)
HOME_ROUTER = "dc:08:da:d2:14:11"
FRIEND_ROUTER = "a4:2b:b0:00:00:01"
ATTACKER = "02:66:6f:6f:00:01"
LAPTOP, PRINTER, STRANGER = "f0:18:98:00:00:01", "b4:e2:5b:00:00:02", "3c:22:fb:00:00:03"

HOME = NetworkProfile(1, "Home", "192.168.1.0/24", HOME_ROUTER, T)
OFFICE = NetworkProfile(2, "Office", "10.0.0.0/24", "00:1b:21:00:00:09", T)
BASELINES = {1: {HOME_ROUTER, LAPTOP, PRINTER}, 2: {"00:1b:21:00:00:09"}}


def test_recognized_by_range_and_router_mac():
    found = recognize([HOME, OFFICE], "192.168.1.0/24", HOME_ROUTER, set(), BASELINES)
    assert found == HOME


def test_same_range_with_another_router_and_no_known_devices_is_a_new_network():
    # A friend's house uses 192.168.1.0/24 too.
    found = recognize([HOME], "192.168.1.0/24", FRIEND_ROUTER, {FRIEND_ROUTER, STRANGER}, BASELINES)
    assert found is None


def test_changed_router_mac_with_known_devices_is_still_home():
    # ARP spoofing (or a new router): the baseline must be used so the alarm goes off.
    found = recognize([HOME], "192.168.1.0/24", ATTACKER, {ATTACKER, PRINTER}, BASELINES)
    assert found == HOME


def test_unknown_router_mac_falls_back_to_known_devices():
    upgraded = NetworkProfile(1, "192.168.1.0/24", "192.168.1.0/24", None, T)
    assert recognize([upgraded], "192.168.1.0/24", None, {LAPTOP}, BASELINES) == upgraded
    assert recognize([upgraded], "192.168.1.0/24", None, {STRANGER}, BASELINES) is None


def test_router_itself_does_not_count_as_a_known_device():
    # Only the router answered, and with the wrong MAC: not enough to call it home.
    found = recognize([HOME], "192.168.1.0/24", ATTACKER, {ATTACKER}, BASELINES)
    assert found is None


def test_two_networks_with_the_same_range():
    cafe = NetworkProfile(3, "Cafe", "192.168.1.0/24", FRIEND_ROUTER, T)
    assert recognize([HOME, cafe], "192.168.1.0/24", FRIEND_ROUTER, set(), BASELINES) == cafe
    assert recognize([HOME, cafe], "10.0.0.0/24", HOME_ROUTER, set(), BASELINES) is None
