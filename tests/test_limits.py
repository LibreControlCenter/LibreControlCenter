"""How fast and how long somebody may use the internet."""
import datetime as dt
import json
import subprocess
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

import lcc.actions
from lcc import allowance, doc
from lcc.load import edit_site, load_site
from lcc.server import Config, create_app
from lcc.store import Store
from test_features import files, root  # noqa: F401

NOON = dt.datetime(2026, 12, 24, 12, tzinfo=ZoneInfo("Europe/Berlin")).timestamp()


def limits(*entries, groups=({"name": "Kids", "members": ["nas", "printer"]}, {"name": "Nobody", "members": []})):
    def change(d):
        d["groups"], d["limits"] = [dict(g) for g in groups], [dict(e) for e in entries]
        d.setdefault("system", {})["zonename"] = "Europe/Berlin"
        for x in d["devices"]:
            (x.get("wan") or {}).pop("sqm", None)              # it takes the fast path away by itself
    return change


def cut(root, *entries, **kw):
    return files(root, change=limits(*entries, **kw))


def test_nothing_changes_without_limits(root):
    before = cut(root)["/etc/lcc/cut.sh"].content
    after = cut(root)
    assert after["/etc/lcc/cut.sh"].content == before and "spent" not in before and "ct mark" not in before
    assert "option flow_offloading '1'" in after["/etc/config/firewall"].content


def test_a_group_shares_one_speed(root):
    f = cut(root, {"who": "@Kids", "down_kbit": 20000, "up_kbit": 5000}, {"who": "@Nobody", "down_kbit": 1000})
    sh, site = f["/etc/lcc/cut.sh"].content, load_site(root / "s")
    macs = sorted({m for n in ("nas", "printer") for m in site.client(n).all_macs})
    assert sh.count("limit rate over") == 2 and "2500000 bytes/second" in sh and "625000 bytes/second" in sh
    assert f"ether saddr {{ {', '.join(macs)} }} ct mark set" in sh
    assert "{  }" not in sh and "{ }" not in sh                      # an empty set would refuse the bans, too
    assert "option flow_offloading '0'" in f["/etc/config/firewall"].content
    assert "spent" not in sh
    assert "ct mark" not in cut(root, {"who": "@Nobody", "down_kbit": 1000})["/etc/lcc/cut.sh"].content


def test_no_name_gets_into_the_script(root):
    name = "$(reboot) `x`"
    f = cut(root, {"who": f"@{name}", "down_kbit": 1000, "minutes": 60}, groups=({"name": name, "members": ["nas"]},))
    sh = f["/etc/lcc/cut.sh"].content
    assert "reboot" not in sh and subprocess.run(["sh", "-n"], input=sh, text=True).returncode == 0


def test_time_needs_the_counter(root):
    f = cut(root, {"who": "@nas", "minutes": 60})
    assert "/etc/config/nlbwmon" in f and "add set inet lcc spent" in f["/etc/lcc/cut.sh"].content
    assert "option flow_offloading '1'" in f["/etc/config/firewall"].content        # that costs nothing


@pytest.mark.parametrize("entries, why", [
    ([{"who": "@nas"}], "neither how fast nor how long"),
    ([{"who": "@ghost", "minutes": 5}], "there is no 'ghost'"),
    ([{"who": "lan", "minutes": 5}], "there is no"),
    ([{"who": "@nas", "minutes": 5}, {"who": "@nas", "down_kbit": 1000}], "is there twice"),
    ([{"who": "@nas", "down_kbit": 1000}, {"who": "@Kids", "up_kbit": 1000}], "would have two speeds"),
    ([{"who": "@nas", "down_kbit": 100}], "greater than or equal to 500"),
])
def test_what_is_refused(root, entries, why):
    with pytest.raises(ValueError, match=why):
        cut(root, *entries)


def test_a_limit_goes_with_its_client(root):
    cut(root, {"who": "@nas", "minutes": 60}, {"who": "@Kids", "down_kbit": 1000})
    s = root / "s"
    site = edit_site(s, lambda d: (doc.rename(d, "clients", "nas", "box"), doc.rename(d, "groups", "Kids", "Children")))
    assert [x.who for x in site.limits] == ["@box", "@Children"]
    edit_site(s, lambda d: d.get("integrations", {}).pop("homeassistant", None))
    assert [x.who for x in edit_site(s, lambda d: doc.remove(d, "clients", "box")).limits] == ["@Children"]


# --- the minutes ------------------------------------------------------------------

class Line:
    """The gateway's counter: it looks every 30 seconds."""
    def __init__(self, site, store=None, step=30):
        self.site, self.store, self.step, self.now = site, store or Store(), step, NOON
        self.bytes, self.shown = {}, {}
        self.count()

    def count(self):
        return allowance.count(self.store, self.site, {m: (v, 0) for m, v in self.shown.items()}, self.now, self.step)

    def go(self, seconds, **rates):
        """`rates`: client → kbit/s"""
        ended = []
        for _ in range(int(seconds / self.step)):
            self.now += self.step
            for name in {c.name for c in self.site.clients}:
                mac = self.site.client(name).mac
                self.bytes[mac] = self.bytes.get(mac, 1000) + rates.get(name, 0) * 125 * self.step
            if int(self.now) % 30 < self.step:
                self.shown = dict(self.bytes)
            ended += self.count()
        return ended

    def used(self, who):
        return allowance.today(self.store, self.site, self.now)[who]


@pytest.mark.parametrize("step", [10, 30, 60])
def test_minutes_are_counted(root, step):
    cut(root, {"who": "@Kids", "minutes": 60}, {"who": "@nas", "minutes": 30})
    x = Line(load_site(root / "s"), step=step)
    x.go(60)
    x.go(600, nas=2000)
    assert 9 <= x.used("@nas")["used"] <= 11 and 9 <= x.used("@Kids")["used"] <= 11
    x.go(3600, nas=5)                                        # a phone in a pocket
    assert x.used("@nas")["used"] <= 11
    x.go(600, nas=2000, printer=2000)                        # two at the same time are not twice the time
    assert 19 <= x.used("@Kids")["used"] <= 22
    ended = x.go(1200, nas=2000)
    assert [e.who for e in ended] == ["@nas"] and x.used("@nas")["out"] and not x.used("@Kids")["out"]


def test_the_day_ends_at_midnight(root):
    cut(root, {"who": "@nas", "minutes": 10})
    x = Line(load_site(root / "s"))
    x.go(900, nas=2000)
    assert x.used("@nas")["out"]
    x.go(12 * 3600)
    assert x.used("@nas") == {"used": 0, "minutes": 10, "more": 0, "out": False}
    assert [e.who for e in x.go(900, nas=2000)] == ["@nas"]        # said again on the new day
    at = lambda *d: dt.datetime(*d, tzinfo=ZoneInfo("Europe/Berlin")).timestamp()   # noqa: E731
    for d, hours in (((2026, 10, 25), 25), ((2027, 3, 28), 23)):       # the clock changes in this night
        assert allowance.day(x.site, at(*d, 0, 0))[1] - at(*d, 0, 0) == hours * 3600


def test_a_counter_that_began_again(root):
    cut(root, {"who": "@nas", "minutes": 10})
    x = Line(load_site(root / "s"))
    x.go(300, nas=2000)
    x.bytes = {}
    x.go(300, nas=2000)
    assert 9 <= x.used("@nas")["used"] <= 11


# --- put out, and let in again ------------------------------------------------------

def test_out_until_midnight_or_until_more(root, monkeypatch):
    cut(root, {"who": "@nas", "minutes": 10})
    d, ran = load_site(root / "s"), []
    monkeypatch.setattr(lcc.actions, "shell", lambda s, dev, cmd, *a, **k: ran.append(cmd) or "done")
    app = create_app(Config(sites=root, monitor_interval=0, token="t"))
    ctl, mac = app.state.controller, d.client("nas").mac
    monkeypatch.setattr(ctl.monitor, "look_again", lambda *a, **k: None)
    store, gw = ctl.store("s"), d.gateway.name
    settle = lambda now, spent, total: allowance.settle(ctl, "s", d, {gw: {"cut": {"spent": spent}, "usage": {mac: [total, 0]}}}, now)   # noqa: E731
    allowance.settle(ctl, "s", d, {gw: {"cut": {}, "usage": {mac: [1, 0]}}}, NOON)
    assert store.note("allowance") is None                 # not applied yet: nothing is counted
    monkeypatch.setattr(allowance.time, "time", lambda: NOON + 700)
    for i in range(24):
        settle(NOON + i * 30, {}, i * 10_000_000)
    assert ran and f"spent {12 * 3600 - 20 * 30} {mac}" in ran[0]
    assert store.events()[0]["kind"] == "time" and "10 minutes" in store.events()[0]["text"]
    assert len([e for e in store.events() if e["kind"] == "time"]) == 1
    n = len(ran)
    settle(NOON + 720, {mac: 9}, 24 * 10_000_000)
    assert len(ran) == n                                   # the gateway has it already
    settle(NOON + 750, {}, 24 * 10_000_000)
    assert len(ran) == n + 1                               # it was restarted: told again
    http = TestClient(app, headers={"authorization": "Bearer t"})
    assert http.post("/api/sites/s/more", json={"who": "@printer", "minutes": 5}).status_code == 404
    got = http.post("/api/sites/s/more", json={"who": "@nas", "minutes": 30}).json()
    assert got["out"] is False and got["more"] == 30 and got["used"] == 10
    settle(NOON + 780, {mac: 9}, 24 * 10_000_000)
    assert f"cut.sh more {mac}" in ran[-1]
    assert json.loads(store.note("allowance"))["@nas"]["told"] is False


def test_only_who_may_configure_sets_one(root):
    from lcc import access
    changes = [{"kind": "limits", "op": "changed", "fields": []}]
    with pytest.raises(PermissionError):
        access.check(access.Person("leo", {"s": "everyday"}), "s", changes)
    assert access.ROUTES["POST /api/sites/{site}/more"] == "everyday"


def test_who_goes_first(root):
    def ask(**x):
        def change(d):
            d["groups"] = [{"name": "Kids", "members": ["nas", "printer"]}]
            d["priority"] = x
        return change
    f = files(root, change=ask(first=["@nas", "things"], last=["@Kids"], calls=True))
    sh = f["/etc/lcc/cut.sh"].content
    assert "option script 'lcc.qos'" in f["/etc/config/sqm"].content and "ctinfo" in f["/usr/lib/sqm/lcc.qos"].content
    # The later line counts: a call of somebody who is last goes first all the same.
    at = [sh.index(x) for x in ("| 0x1000", 'iifname "br-lan.20" ct mark', "udp dport { 3478")]
    assert at == sorted(at) and "chain inet lcc rank {" in sh and subprocess.run(["sh", "-n"], input=sh, text=True).returncode == 0
    with pytest.raises(ValueError, match="cannot be first and last"):
        files(root, change=ask(first=["@nas"], last=["@nas"]))
    with pytest.raises(ValueError, match="there is no 'ghost'"):
        files(root, change=ask(first=["@ghost"]))

    def renamed(d):
        doc.rename(d, "clients", "printer", "store")
    files(root, change=ask(first=["@printer"], last=["things"]))
    edit_site(root / "s", renamed)
    assert load_site(root / "s").priority.first == ["@store"]
    edit_site(root / "s", lambda d: doc.remove(d, "clients", "store"))
    assert load_site(root / "s").priority.first == [] and load_site(root / "s").priority.last == ["things"]
    # Without shaping there is no queue anybody could be first in.
    f = files(root, change=lambda d: d["devices"][0]["wan"].pop("sqm"))
    assert "/usr/lib/sqm/lcc.qos" not in f and "ct mark" not in f["/etc/lcc/cut.sh"].content
