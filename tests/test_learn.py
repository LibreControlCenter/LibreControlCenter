"""What one device needs, seen for 14 days, as rules. Nobody has these addresses and names."""
import pytest
from fastapi.testclient import TestClient

from lcc import learn
from lcc import doc as sitedoc
from lcc.load import edit_site, load_facts, load_site
from lcc.render import render
from lcc.server import Config, create_app
from lcc.store import Store
from test_features import files, root  # noqa: F401

NOW, DAY = 1_790_000_000.0, 86400


@pytest.fixture
def world(root, tmp_path):          # noqa: F811
    edit_site(root / "s", lambda d: d.__setitem__("detection", {"names": True, "connections": True}))
    site, store = load_site(root / "s"), Store(tmp_path / "learn.db")
    c = next(c for c in site.clients if c.network != site.management_network)
    ip = site.client_ip(c.name)
    mac = c.all_macs[0]
    learn._put(store, {mac: {"name": c.name, "since": NOW, "until": NOW + 14 * DAY, "done": False, "names": [], "doors": [], "to": [], "inside": [], "much": False, "own": False}})

    class World:
        folder = root / "s"

        def poll(self, at=0.0, asked=(), flows=(), named=(), own=(), who=ip):
            by_ip = {ip: {"mac": mac, "ip": ip}, "192.0.2.50": {"mac": "02:00:00:00:77:77"}}
            return learn.look(site, store, {who: {n: [1, 0, 0, 0] for n in asked}}, {who: {f: [0, 4000] for f in flows}}, set(named), set(own), by_ip, NOW + at)

        def rules(self):
            return learn.proposal(site, mac, learn.noted(store)[mac])
    w = World()
    w.site, w.store, w.c, w.mac, w.ip = site, store, c, mac, ip
    return w


def test_what_it_did_and_nothing_else(world):
    other = next(c for c in world.site.clients if c.network != world.c.network)
    there = world.site.client_ip(other.name)
    router = world.site.network(world.c.network).router_ip
    world.poll(asked=["api.example.com", f"nas.{world.site.dns.domain}"], flows=["tcp 9.9.9.77 443", "udp 9.9.9.78 9999", f"tcp {there} 8123", f"udp {router} 53", "udp 239.1.1.1 1900"], named=["9.9.9.77"])
    world.poll(30, asked=["api.example.com"], who="192.0.2.50", flows=["tcp 9.9.9.90 22"])        # somebody else
    got = world.rules()
    rules = [o["value"] for o in got["ops"]]
    assert [(r["target"], r["dest"], r.get("dest_name"), r.get("dest_ip"), r["proto"], r.get("dest_port")) for r in rules] == [
        ("ACCEPT", "wan", ["api.example.com"], None, "tcp", ["443"]), ("ACCEPT", other.network, None, [f"@{other.name}"], "tcp", "8123"),
        ("ACCEPT", "wan", None, ["9.9.9.78"], "udp", "9999"), ("REJECT", "*", None, None, "all", None)], rules
    assert all(r["src"] == world.c.network and r["src_mac"] == f"@{world.c.name}" for r in rules)
    assert got["but"] == ["some addresses have no name, and they may change"]
    # The site takes them, before every other rule and in this order, and the router gets them.
    was = [r.id for r in world.site.firewall.rules]
    edit_site(world.folder, lambda d: sitedoc.apply(d, got["ops"]))
    site = load_site(world.folder)
    assert [r.id for r in site.firewall.rules] == [o["key"] for o in got["ops"]] + was
    text = next(f.content for f in render(site, "gw", load_facts(world.folder).get("gw")) if f.dest == "/etc/config/firewall")
    assert f"option name '{world.c.name}: nothing else'" in text and "api.example.com" not in text
    # Proposed once more, the old ones go.
    again = learn.proposal(site, world.mac, learn.noted(world.store)[world.mac])["ops"]
    assert sorted(o["key"] for o in again if o["op"] == "remove") == sorted(o["key"] for o in got["ops"])
    edit_site(world.folder, lambda d: sitedoc.apply(d, again))
    assert [r.id for r in load_site(world.folder).firewall.rules] == [r.id for r in site.firewall.rules]


def test_a_name_that_was_known_only_later(world):
    world.poll(flows=["tcp 9.9.9.77 8883"])
    assert learn.noted(world.store)[world.mac]["to"] == ["tcp 9.9.9.77 8883"]
    world.poll(30, asked=["mqtt.example.net"], named=["9.9.9.77"])
    x = learn.noted(world.store)[world.mac]
    assert x["to"] == [] and x["doors"] == ["tcp 8883"] and x["names"] == ["mqtt.example.net"]


def test_nobody_answered(world):
    learn.look(world.site, world.store, {world.ip: {"gone.example.com": [3, 0, 3, 0], "ads.example.com": [2, 2, 0, 0]}}, {world.ip: {"tcp 9.9.9.77 443": [2, 4000, 4001]}},
               set(), set(), {world.ip: {"mac": world.mac}}, NOW)
    got = world.rules()
    assert got["ops"] == [] and got["but"] == ["nothing was seen of it, so there is nothing to propose"]


def test_the_days_are_over(world):
    world.poll(asked=["api.example.com"], flows=["tcp 9.9.9.77 443"], named=["9.9.9.77"])
    assert world.poll(14 * DAY - 1) == [] and world.poll(14 * DAY) == [world.c.name] and world.poll(14 * DAY + 30) == []
    before = learn.noted(world.store)
    world.poll(15 * DAY, asked=["later.example.org"], flows=["tcp 9.9.9.99 22"])
    assert learn.noted(world.store) == before                 # it is over
    world.poll(45 * DAY)
    assert learn.noted(world.store) == {}


def test_a_computer_is_too_much(world):
    world.poll(asked=[f"www.site{i}.example" for i in range(400)], own=[world.mac])
    x = learn.noted(world.store)[world.mac]
    assert len(x["names"]) == learn.NAMES and x["much"] and x["own"]
    assert any("a computer or a phone" in b for b in world.rules()["but"]) and any("server of its own" in b for b in world.rules()["but"])


def test_many_names_under_one():
    assert learn.shorter(["a.cam.example.com", "b.cam.example.com", "c.cam.example.com", "time.example.org"]) == ["cam.example.com", "time.example.org"]
    assert learn.shorter(["a.co.uk", "b.co.uk", "c.co.uk"]) == ["a.co.uk", "b.co.uk", "c.co.uk"]
    assert learn.shorter(["example.com", "x.example.com"]) == ["example.com"]


def test_over_the_api(root):          # noqa: F811
    api = TestClient(create_app(Config(root, monitor_interval=0)))
    client = load_site(root / "s").clients[0]
    mac = client.all_macs[0]
    assert api.post("/api/sites/s/learn", json={"mac": mac}).status_code == 422           # the detectors are off
    edit_site(root / "s", lambda d: d.__setitem__("detection", {"names": True, "connections": True}))
    assert api.post("/api/sites/s/learn", json={"mac": "02:00:00:00:99:99"}).status_code == 422
    r = api.post("/api/sites/s/learn", json={"mac": mac.upper(), "days": 7})
    assert r.status_code == 200 and r.json()["name"] == client.name and r.json()["until"] - r.json()["since"] == 7 * DAY, r.text
    assert [x["mac"] for x in api.get("/api/sites/s/learn").json()] == [mac]
    assert api.get(f"/api/sites/s/learn/{mac}").json()["ops"] == []
    assert api.get(f"/api/sites/s/clients/{client.name}/about").json()["learned"][0]["names"] == []
    assert api.delete(f"/api/sites/s/learn/{mac}").status_code == 200 and api.get("/api/sites/s/learn").json() == []
    assert api.get(f"/api/sites/s/learn/{mac}").status_code == 404
