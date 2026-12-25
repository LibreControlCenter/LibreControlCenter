"""What the detectors found, as one list: what is one finding, how sure it is, and who is told."""
import time

import pytest

from lcc import air, attacks, findings, rogue
from lcc.load import load_site
from lcc.logs import Logs
from lcc.model import Detection, Fine, Site
from lcc.store import Store
from test_access import come, ctl, quick  # noqa: F401
from test_features import root  # noqa: F401

CAM = {"mac": "02:c1:00:00:00:05", "ip": "192.168.20.41", "hostname": "camera"}
SNORT = 'snort[1]: [1:{}:5] "{}" [Classification: x] [Priority: 3] {{TCP}} {} -> {}'
BAD = lambda sign: SNORT.format(24017, sign + "MALWARE-CNC beacon", CAM["ip"] + ":1", "203.0.113.80:80")          # noqa: E731
LISTED = ("banIP/outbound/drop/feodo.v4: IN=br-lan.20 OUT=eth1 MAC=02:00:00:00:00:01:02:c1:00:00:00:05:08:00 "
          "SRC=192.168.20.41 DST=9.9.9.8 LEN=60 PROTO=TCP SPT=5 DPT=443 SYN")
TRY = "dropbear[2]: Bad password attempt for 'root' from {}:50000"


@pytest.fixture
def poll(root):          # noqa: F811
    site, store, logs, start = load_site(root / "s"), Store(None), Logs(), time.time()

    def go(*lines, at=0, ago=0):
        now = start + at
        got = logs.take(go.site, store, "gw", {"lines": [(now - ago, 6, x) for x in lines]}, [CAM], 1e6, now)
        return [e["text"] for e in got]
    go.site, go.store, go.now = site, store, start
    go.fine = lambda **x: setattr(go, "site", site.model_copy(update={"detection": Detection(fine=[Fine(**x)])}))
    return go


def test_the_same_is_one_and_every_one_counts(poll):
    assert len(poll(BAD(""), BAD(""))) == 1
    assert poll(BAD(""), at=60) == [] and poll(BAD(""), at=120, ago=3600) == []      # nobody is told of it, or not any more
    f, = poll.store.findings()
    assert (f["n"], f["whose"], f["role"], f["kind"], f["subject"], f["severity"], f["state"]) == (4, CAM["mac"], "suspect", "malware", "24017", "likely", "open")
    assert f["first"] == int(poll.now + 120 - 3600) and f["last"] == int(poll.now + 60) and f["evidence"]["others"] == ["203.0.113.80"]


def test_messages_have_an_end_and_counting_has_not(poll):
    told = poll(*[SNORT.format(k, "SERVER-OTHER x", "203.0.113.9:5", "192.168.10.10:443") for k in range(1, 31)])
    assert len(told) == attacks.MOST and len(poll.store.findings()) == 30


def test_how_sure_it_is(poll):
    poll(BAD("Sure: "))
    assert poll.store.findings()[0]["severity"] == "sure"
    poll(SNORT.format(5, "Cut off: SERVER-WEBAPP bypass", "203.0.113.9:5", CAM["ip"] + ":443"))
    poll(SNORT.format(6, "Sure: PUA-ADWARE toolbar", CAM["ip"] + ":5", "203.0.113.9:443"))
    got = {f["subject"]: (f["severity"], f["role"]) for f in poll.store.findings()}
    # Whom somebody outside tried it at has done nothing.
    assert got["5"] == ("look", "target") and got["6"] == ("likely", "suspect")


def test_two_that_agree(poll):
    assert len(poll(BAD(""))) == 1
    told = poll(LISTED, at=1200)
    assert told[-1] == "Two different signs of malware at camera" and len(told) == 2, told
    assert {(f["kind"], f["severity"], f["evidence"]["with"]) for f in poll.store.findings()} == {("malware", "sure", "address"), ("address", "sure", "malware")}
    assert "Two different signs of malware at camera" not in poll(LISTED, BAD(""), at=1260)


def test_dealt_with_and_here_again(poll):
    """How sure it was the last time says nothing about this time."""
    poll(BAD(""), LISTED)
    for f in poll.store.findings():
        assert f["severity"] == "sure"
        poll.store.put_finding(f | {"state": "done", "ended": poll.now + 10})
    poll(LISTED, at=9000)
    f = next(f for f in poll.store.findings() if f["kind"] == "address")
    assert (f["state"], f["severity"], f["n"]) == ("open", "likely", 2) and "with" not in f["evidence"]
    assert "Two different signs of malware at camera" in poll(BAD(""), at=9060)         # and two of them are told anew


def test_two_that_do_not(poll):
    poll(BAD(""))
    assert not any("Two" in x for x in poll(LISTED, at=2 * 3600))                       # not within an hour
    assert not any("Two" in x for x in poll(*[TRY.format(CAM["ip"])] * 6, at=2 * 3600))        # a wrong password is no sign of malware
    assert {f["severity"] for f in poll.store.findings()} == {"likely"}


def test_what_is_fine_here(poll):
    poll.fine(kind="address", who=CAM["mac"].upper(), what="feodo")
    assert poll(LISTED) == [] and poll.store.findings()[0]["n"] == 1
    assert len(poll(BAD(""))) == 1 and poll.store.findings("kind = 'malware'")[0]["severity"] == "likely"       # and it does not count as a second one
    poll.fine(kind="address", who="192.168.20.99")
    assert len(poll(LISTED)) == 2
    with pytest.raises(ValueError, match="neither a MAC nor an address"):
        Fine(kind="attack", who="camera")


def test_wrong_passwords(poll):
    assert poll(*[TRY.format(CAM["ip"])] * 4) == [] and not poll.store.findings()
    assert poll(TRY.format(CAM["ip"])) == [f"Failed logins at gw from {CAM['ip']}"]
    assert len(poll(*[TRY.format("203.0.113.9")] * 5, *[TRY.format("203.0.113.8")] * 5)) == 2
    inside, outside = sorted(poll.store.findings("kind = 'login'"), key=lambda f: f["role"])
    assert (inside["whose"], inside["severity"]) == (CAM["mac"], "likely")
    # Whoever tries it from outside is one finding, or each address would be.
    assert (outside["whose"], outside["severity"], sorted(outside["evidence"]["others"])) == ("gw", "look", ["203.0.113.8", "203.0.113.9"])


def test_done_until_it_comes_again(ctl, come):          # noqa: F811
    s, site, now = ctl.store("a"), ctl.running("a"), time.time()
    hit = lambda at: findings.book(site, s, [findings.address({"mac": CAM["mac"], "src": CAM["ip"], "who": "", "dst": "9.9.9.8"}, "feodo", at)])     # noqa: E731
    hit(now - 60)
    c = come("eve")
    states = lambda q="": [f["state"] for f in c.get(f"/api/sites/a/findings{q}").json()["list"]]          # noqa: E731
    f, = c.get("/api/sites/a/findings").json()["list"]
    assert f["technique"] == "T1071" and f["who"] == CAM["ip"] and states("?state=done") == []
    assert c.post(f"/api/sites/a/findings/{f['id']}", json={"done": True}).json()["state"] == "done"
    hit(now - 30)                                       # read late, but from before
    assert states() == ["done"] and states("?state=open") == []
    hit(now + 30)
    assert states() == ["open"]
    assert c.post("/api/sites/a/findings/999", json={"done": True}).status_code == 404
    assert c.get("/api/sites/a/findings?state=x").status_code == 422
    leo = come("leo")
    assert leo.get("/api/sites/a/findings").status_code == 403 == leo.post(f"/api/sites/a/findings/{f['id']}", json={"done": True}).status_code
    # Only who may do everything says that something is fine here.
    fine = {"fine": [{"kind": "address", "who": CAM["mac"]}]}
    assert c.put("/api/sites/a/sections/detection", json=fine).status_code == 403
    r = come("olga").put("/api/sites/a/sections/detection", json=fine)
    assert r.status_code == 200, r.text
    assert states() == ["fine"] and states("?state=open") == []


def test_what_is_known_and_forgotten(ctl, come):        # noqa: F811
    s, c = ctl.store("a"), ctl.doc("a")["clients"][0]
    for mac in (c["mac"].lower(), CAM["mac"]):
        findings.book(ctl.running("a"), s, [findings.address({"mac": mac, "src": "10.0.0.9", "who": "", "dst": "9.9.9.8"}, "feodo", time.time())])
    olga = come("olga")
    got = olga.get(f"/api/sites/a/clients/{c['name']}/about").json()["findings"]
    assert len(got) == 1 and got[0]["about"] == "feodo" and got[0]["details"]["others"] == ["9.9.9.8"]
    assert olga.delete(f"/api/sites/a/clients/{c['name']}/about").json()["deleted"]["findings"] == 1
    assert [f["whose"] for f in s.findings()] == [CAM["mac"]]
    s.prune(time.time() + 91 * 86400, 90)
    assert not s.findings()


class Ctl:
    """As much of the controller as rogue and air ask for."""
    sim, busy_devices = False, staticmethod(lambda _: set())

    def __init__(self):
        self.s, self.told = Store(None), []
        self.monitor = type("M", (), {"live": staticmethod(lambda *_: {"clients": [CAM]}),
                                      "watch": type("W", (), {"tell": staticmethod(lambda _, events: self.told.extend(e["text"] for e in events))})})
        self.store = lambda _: self.s


def test_foreign_ones(root, monkeypatch):          # noqa: F811
    site: Site = load_site(root / "s")
    net, c, now, got = site.networks[0].name, Ctl(), time.time(), {}
    monkeypatch.setattr(rogue, "ask", lambda *_: got)
    got[net] = {"address": "192.168.10.77", "mac": CAM["mac"]}
    for k in range(3):
        rogue.look(c, "s", site, now + k * 3700)
    f, = c.s.findings()
    assert (f["kind"], f["n"], f["whose"], f["who"], f["subject"]) == ("dhcp", 3, CAM["mac"], "camera", net) and len(c.told) == 1
    ssid = site.wifi.wlans[0].ssid
    raw = {"radios": [{"neighbours": [{"ssid": ssid, "bssid": "02:aa:00:00:00:01", "foreign": True}]}]}
    monkeypatch.setattr(air, "judge", lambda *_: raw)
    for _ in range(2):
        air.hear(c, "s", site, "ap", {})
    f = c.s.findings("kind = 'air'")[0]
    assert (f["n"], f["role"], f["who"]) == (2, "stranger", ssid) and len(c.told) == 2
    # Meant to be so: neither that it is there nor that it is gone.
    fine = site.model_copy(update={"detection": Detection(fine=[Fine(kind="dhcp", who=CAM["mac"])])})
    got.clear()
    rogue.look(c, "s", fine, now + 5 * 3700)
    assert len(c.told) == 2
