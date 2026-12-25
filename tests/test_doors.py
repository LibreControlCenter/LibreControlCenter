"""Which ports the devices offer, and which one is new."""
import json

import pytest

from lcc import doc as sitedoc, doors, privacy
from lcc.load import edit_site, load_site
from lcc.store import Store
from lcc.logs import Logs
from lcc.words import german
from test_features import files, root  # noqa: F401

NOW, DAY = 1_790_000_000.0, 86400
CAM = {"mac": "02:c1:00:00:00:05", "ip": "192.168.20.41", "hostname": "camera"}
TV = {"mac": "02:c1:00:00:00:06", "ip": "192.168.10.77", "name": "tv"}


@pytest.fixture
def site(root):          # noqa: F811
    edit_site(root / "s", lambda d: d.__setitem__("detection", {"ports": ["things"]}))
    return load_site(root / "s")


def test_whose_turn_it_is(site):
    gateway = {"mac": "02:c1:00:00:00:99", "ip": str(next(n for n in site.networks if n.name == "things").address.ip)}
    here = [CAM, TV, gateway, {"mac": "02:c1:00:00:00:07"}]
    assert doors.due(site, {}, here, NOW) == [CAM]
    assert doors.due(site, {CAM["mac"]: {"at": NOW - 6 * DAY, "open": []}}, here, NOW) == [] and doors.due(site, {CAM["mac"]: {"at": NOW - 7 * DAY, "open": []}}, here, NOW) == [CAM]


def go(site, store, got, at):
    hits = doors.judge(site, store, [CAM], {CAM["ip"]: got}, NOW + at)
    events = Logs().opened(site, store, hits, NOW + at)
    return [(h["subject"], h["severity"]) for h in hits], [e["text"] for e in events]


def test_what_is_new(site):
    store = Store()
    assert go(site, store, [False], 0) == ([], []) and doors.due(site, doors.known(store), [CAM], NOW + DAY) == [CAM]      # asleep: again tomorrow
    assert go(site, store, [True, 80, 554, 23], DAY) == ([("23", "look")], [])                 # the first time only what nobody should have
    assert go(site, store, [True, 80], 8 * DAY) == ([], []) and go(site, store, [True, 80, 554], 15 * DAY) == ([], [])      # closed for a while is no news
    hits, told = go(site, store, [True, 80, 8123, 5555], 22 * DAY)
    assert hits == [("5555", "likely"), ("8123", "look")] and told == ["camera offers a port that was closed before: 5555", "camera offers a port that was closed before: 8123"]
    assert all(german(t) != t for t in told)
    assert doors.known(store)[CAM["mac"]]["open"] == [23, 80, 554, 5555, 8123]
    assert {f["kind"] for f in store.findings()} == {"opened"}


def test_it_goes_with_the_client_and_with_the_setting(site, root):          # noqa: F811
    store = Store()
    go(site, store, [True, 80], 0)
    assert privacy.about(site, store, CAM["mac"])["ports"][0]["open"] == [80]
    privacy.forget(site, store, CAM["mac"])
    assert privacy.about(site, store, CAM["mac"])["ports"] == [] and doors.known(store) == {}


def test_a_network_with_another_name(site, root):          # noqa: F811
    edit_site(root / "s", lambda d: sitedoc.rename(d, "networks", "things", "gadgets"))
    assert load_site(root / "s").detection.ports == ["gadgets"]
    with pytest.raises(ValueError, match="unknown network"):
        edit_site(root / "s", lambda d: d["detection"].__setitem__("ports", ["nowhere"]))


def test_the_list_is_one_that_ucode_can_read():
    assert json.loads(json.dumps(doors.PORTS)) == sorted(set(doors.PORTS)) and doors.WRONG <= set(doors.PORTS) and 80 < len(doors.PORTS) < 130
