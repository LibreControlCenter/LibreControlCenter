"""The test of the detection: what it says at each step, and that it accuses nobody."""
import time
from pathlib import Path

import pytest

from lcc import attacks, trial
from lcc.load import load_site
from lcc.logs import Logs
from lcc.model import Alerts, Detection, Intrusion
from lcc.store import Store
from test_access import come, ctl, quick  # noqa: F401
from test_features import root  # noqa: F401

LINE = 'snort[1]: [1:24017:5] "Sure: MALWARE-OTHER Possible malicious redirect - rebots.php" [Classification: x] [Priority: 3] {{TCP}} {}:5 -> 192.0.2.80:80'
ALL = ["client 192.168.10.150", "asked", "found x", "done"]


@pytest.fixture
def site(root):          # noqa: F811
    s = load_site(root / "s")
    return s.model_copy(update={"intrusion": Intrusion(mode="watch"), "alerts": Alerts(webhook="http://192.0.2.1/x")})


class Ctl:
    sim, cfg = False, type("C", (), {"ssh": None})

    def __init__(self, site, reads=True):
        self.site, self.s, self.sent = site, Store(None), []
        self.monitor = self
        self.logs, self.watch, self.reads = Logs(), self, reads

    def send(self, url, body):
        self.sent.append(body)

    def look_again(self, name, wait):
        if self.reads:
            self.logs.take(self.site, self.s, "gw", {"lines": [(time.time(), 6, LINE.format("192.168.10.150"))]}, [], 1e6, time.time())


def go(monkeypatch, site, said, **kw):
    monkeypatch.setattr(trial.actions, "shell", lambda *a, **k: "\n".join(said) + "\n")
    monkeypatch.setattr(trial.time, "sleep", lambda _: None)
    monkeypatch.setattr(trial, "WAITS", .2)
    c = Ctl(site, **kw)
    return c, {s["id"]: s["why"] or s["ok"] for s in trial.go(c, "s", site, trial._where(site, None))["steps"]}


def test_from_one_end_to_the_other(monkeypatch, site):
    c, steps = go(monkeypatch, site, ALL)
    assert steps == {"request": True, "snort": True, "controller": True, "webhook": True}
    assert [m["title"] for m in c.sent] == ["Test"] and not c.s.events()
    f, = c.s.findings()
    assert (f["test"], f["state"], f["whose"], f["severity"]) == (1, "done", "test", "sure")


@pytest.mark.parametrize("said, reads, why", [
    (["no address", "done"], True, {"request": "the router gave the test client no address"}),
    (["no name", "done"], True, {"request": "the router does not find the server"}),
    ([*ALL[:2], "done"], True, {"request": True, "snort": "Snort did not find it"}),
    (ALL, False, {"request": True, "snort": True, "controller": "the controller did not read it in the router's log"})])
def test_where_it_ends(monkeypatch, site, said, reads, why):
    c, steps = go(monkeypatch, site, said, reads=reads)
    assert steps == why and not c.sent


def test_messages_that_cannot_go_out(monkeypatch, site):
    _, steps = go(monkeypatch, site.model_copy(update={"alerts": Alerts()}), ALL)
    assert steps["message"] == "there is no address to send messages to"
    _, steps = go(monkeypatch, site.model_copy(update={"alerts": Alerts(webhook="http://192.0.2.1/x", kinds=["line"])}), ALL)
    assert steps["webhook"] is True and steps["kinds"] == "messages about known attacks are switched off"

    def refused(*_):
        raise OSError("refused")
    monkeypatch.setattr(Ctl, "send", refused)
    assert go(monkeypatch, site, ALL)[1]["webhook"] == "OSError: refused"


def test_only_the_test_is_a_test(site):
    logs, store, now = Logs(), Store(None), time.time()
    cam = {"mac": "02:c1:00:00:00:05", "ip": "192.168.20.41", "hostname": "camera"}
    take = lambda ip, late=0: logs.take(site, store, "gw", {"lines": [(now + late, 6, LINE.format(ip))]}, [cam], 1e6, now + late)          # noqa: E731
    with logs.trial(site.id):
        assert take("192.168.10.150") == [] and logs.seen(site.id, "192.168.10.150") and not logs.seen(site.id, "192.168.10.151")
        assert len(take(cam["ip"])) == 1                                # somebody real, at the same time
    assert take("192.168.10.152", 60) == []                             # a line that came late
    assert len(take("192.168.10.150", 700)) == 1                        # and afterwards it is one like any other
    assert sorted((f["test"], f["n"]) for f in store.findings()) == [(0, 1), (0, 1), (1, 2)]
    with logs.trial(site.id):
        assert logs.seen(site.id, "192.168.10.152") is None             # the next one starts anew


def test_a_second_test_is_not_kept_quiet():
    """Snort writes the same about the same device once in five minutes, but not this."""
    assert f"sid = {attacks.TRIAL}, type = 'limit', track = 'by_src', count = 1, seconds = 1 " in (Path(trial.__file__).parent / "files/lcc-intrusion.lua").read_text()


def test_before_it_starts(site):
    with pytest.raises(ValueError, match="does not look for known attacks"):
        trial.ready(site.model_copy(update={"intrusion": Intrusion()}))
    with pytest.raises(ValueError, match=f"rule {attacks.TRIAL}"):
        trial.ready(site.model_copy(update={"intrusion": Intrusion(mode="watch", ignore=[attacks.TRIAL])}))
    with pytest.raises(ValueError, match="nobody gets to the internet from nowhere"):
        trial._where(site, "nowhere")
    for url in ("https://example.com", "http://example.com/x", "http://a b", "http://x;reboot"):
        with pytest.raises(ValueError):
            Detection(test=url)


def test_who_may(ctl, come, monkeypatch):          # noqa: F811
    monkeypatch.setattr(trial, "go", lambda *_: {"steps": []})          # nothing is to leave this computer
    assert come("eve").post("/api/sites/a/detection/test", json={}).status_code == 403
    c = come("olga")
    assert c.post("/api/sites/a/detection/test", json={}).status_code == 422
    assert c.put("/api/sites/a/sections/intrusion", json={"mode": "watch"}).status_code == 200
    r = c.post("/api/sites/a/detection/test", json={})
    assert r.status_code == 200 and r.json()["job"], r.text
