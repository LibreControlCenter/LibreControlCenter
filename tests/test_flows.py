"""Who is connected with whom, as a sign of what is on a device. Nobody has these addresses."""
import random

import pytest

from lcc import flows, health
from lcc.load import edit_site, load_site
from lcc.monitor import Monitor
from lcc.store import Store
from lcc.transport import Ssh
from lcc.words import german
from test_features import files, root  # noqa: F401

NOW, POLL, DAY = 1_790_000_000.0, 30, 86400
PHONE = {"mac": "02:c1:00:00:00:09", "ip": "192.168.20.41", "hostname": "phone"}
BY_IP = {PHONE["ip"]: PHONE, "2a02:db8::41": PHONE | {"ip": "2a02:db8::41"}}
FAR = "9.9.9.77"


@pytest.fixture
def world(root):          # noqa: F811
    edit_site(root / "s", lambda d: d.__setitem__("detection", {"names": True, "connections": True}))

    class World:
        site, f, ports = load_site(root / "s"), flows.Flows(), 1024

        def names(self, since=-DAY - 3600, until=0, step=1800, answers=(), own=()):
            for t in range(since, until, step):
                self.f.names(self.site, list(answers), {PHONE["mac"]}, set(own), NOW + t)

        def poll(self, at, *to, ip=PHONE["ip"], none=0):
            """`to`: whom it calls anew."""
            self.ports += len(to)
            return [(h["kind"], h["subject"], h["severity"]) for h in self.f.judge(self.site, {ip: {t: [none, self.ports - i] for i, t in enumerate(to)}}, BY_IP, NOW + at)]

        def clock(self, every, hours, jitter=0.0, to=f"tcp {FAR} 443", start=0, ip=PHONE["ip"], seed=1):
            rnd, out, next_ = random.Random(seed), [], start
            for t in range(start, start + int(hours * 3600), POLL):
                if t % 1800 == 0:
                    self.names(t, t + 1)
                if t >= next_:
                    out += self.poll(t, to, ip=ip)
                    next_ += every * (1 + rnd.uniform(-jitter, jitter))
                else:
                    out += self.poll(t, ip=ip)
            return out
    w = World()
    w.poll(-POLL)
    return w


@pytest.mark.parametrize("every, hours, jitter", [(120, 3.1, 0), (600, 3.1, 0.1), (3600, 14, 0.05)])
def test_like_clockwork(world, every, hours, jitter):
    world.names()
    got = world.clock(every, hours, jitter)
    assert got[0] == ("calls", FAR, "likely") and len(got) == 1


def test_a_name_led_there(world):
    world.names(answers=[FAR])
    assert world.clock(600, 5) == []


def test_no_clock(world):
    world.names()
    rnd = random.Random(3)
    for t in range(0, 8 * 3600, POLL):                         # somebody who reads here and there
        assert world.poll(t, *([f"tcp {FAR} 443"] if rnd.random() < 0.05 else [])) == []
    assert world.clock(60, 4, start=10 * 3600) == []           # as often as that is a connection that is always there
    assert world.clock(600, 4, to="udp 9.9.9.78 123", start=15 * 3600) == []
    assert world.clock(600, 4, to="tcp 192.168.10.5 443", start=20 * 3600) == []


def test_until_the_names_are_known(world):
    assert world.clock(600, 5) == []                           # nobody knows yet whether one led there
    world.f._since[world.site.id] = NOW - 2 * DAY, NOW + 5 * 3600
    assert world.clock(600, 3.1, start=5 * 3600)[0][2] == "likely"


def test_who_asks_somewhere_else(world):
    world.names(own=[PHONE["mac"]])
    assert world.clock(600, 3.1) == [("calls", FAR, "look")]


def test_the_same_door_at_many(world):
    out = lambda n, port=23, a="9.9.{}.1": [f"tcp {a.format(i)} {port}" for i in range(n)]      # noqa: E731
    assert world.poll(0, *out(12)) == [] and world.poll(30, *out(12)) == []
    assert world.poll(60, *out(25)) == [("many", "internet:23", "likely")]
    assert world.poll(90, *out(40, 443)) == [] and world.poll(120, *out(40, 443, "192.168.10.{}")) == []      # they answer
    assert world.poll(150, *out(25, 443, "192.168.10.{}"), none=1) == [("many", "inside:443", "likely")]
    assert world.poll(180, *out(15, 22)) == [] and world.poll(180 + 3700, *out(15, 22, "9.8.{}.1")) == []       # an hour later


def test_mail(world):
    to = [f"tcp 9.9.9.{i} 25" for i in range(6)]
    assert world.poll(0, *to[:1]) == [] and world.poll(30, *to[:4]) == [] and world.poll(60, *to) == [("mail", "mail", "likely")]
    assert world.poll(90, *to[:1]) == []


def test_whose_they_are(world):
    many = [f"tcp 9.9.{i}.1 23" for i in range(25)]
    gateway = str(world.site.networks[0].address.ip)
    assert world.poll(0, *many, ip=gateway) == [] and world.poll(30, *many, ip="9.9.9.1") == [] and world.poll(60, *many, ip="2a02:db8::9") == []
    assert world.poll(90, *many[:12]) == [] and world.poll(120, *many[12:], ip="2a02:db8::41") == [("many", "internet:23", "likely")]


def test_what_was_open_before(root):          # noqa: F811
    edit_site(root / "s", lambda d: d.__setitem__("detection", {"connections": True}))
    site, f = load_site(root / "s"), flows.Flows()
    was = {PHONE["ip"]: {f"tcp 9.9.{i}.1 22": [0, 4000 + i] for i in range(30)}}
    assert f.judge(site, was, BY_IP, NOW) == [] and f.judge(site, was, BY_IP, NOW + 30) == []
    assert f.judge(site, was, BY_IP, NOW + 3000) == []         # nobody looked in between


def test_a_poll(root):          # noqa: F811
    """What is connected goes no further than here, and what is found is told in both languages."""
    edit_site(root / "s", lambda d: d.__setitem__("detection", {"connections": True}))
    store, n = Store(), [0]

    def poll(site, name, *a, **kw):
        if name != load_site(root / "s").gateway.name:
            return {"time": 1}
        n[0] += 1
        return {"time": 1, "system": {"uptime": 99999}, "neighbours": [{"ip": PHONE["ip"], "mac": PHONE["mac"], "device": "br-lan.20"}],
                "answers": ["9.9.9.1"], "six": {}, "flows": {PHONE["ip"]: {f"tcp 9.9.{i}.1 23": [1, n[0] * 100 + i] for i in range(25)}}}
    m = Monitor(lambda: ["s"], lambda name: load_site(root / name), lambda s: set(), Ssh(), 30, poll, lambda name: store)
    m.poll_site("s")
    assert not store.findings()
    m.poll_site("s")
    [f] = store.findings()
    assert (f["kind"], f["whose"], f["severity"], f["family"]) == ("many", PHONE["mac"], "likely", "probing") and f["evidence"]["port"] == 23 and len(f["evidence"]["others"]) == 5
    [e] = [e for e in store.events() if e["kind"] == "attack"]
    assert e["text"].endswith("tries port 23 at many addresses on the internet, like malware that spreads") and german(e["text"]) != e["text"], e["text"]
    assert "9.9.7.1" not in str(m.snaps("s")) and not {"flows", "answers", "six"} & {k for s in m.snaps("s").values() for k in s}


def test_blind(root):          # noqa: F811
    edit_site(root / "s", lambda d: d.__setitem__("detection", {"connections": True}))
    site = load_site(root / "s")
    ok = lambda **gw: {d["id"]: (d["ok"], d["why"]) for d in health.detectors(site, gw, NOW)}.get("connections")          # noqa: E731
    assert ok() is None and ok(flows_read=True) == (True, "")
    assert ok(flows_read=True, flows_cut=True) == (False, "there are more than the router can count") and ok(flows_read=False) == (False, "the router does not show them")
