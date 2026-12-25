"""A detector that sees nothing is told, and one that is only late, new or switched off is not."""
import copy
import subprocess
import time
from pathlib import Path

import pytest

from lcc import health
from lcc.alerts import Watch
from lcc.load import load_site
from lcc.model import Alerts, Mail, ThreatBlocking
from lcc.monitor import DeviceState, view
from lcc.store import Store
from lcc.words import german
from test_features import files, root  # noqa: F401

DAY = 86400
FEEDS = ["feodo", "hagezi"]
SCRIPT = Path(health.__file__).parent / "files/lcc-lists"


def gateway(now, uptime=1e6, **snort):
    return {"time": now, "system": {"uptime": uptime},
            "intrusion": {"runs": True, "rules": 700, "since": now - 3600, "why": None, "offered": 10_000, "taken": 10_100} | snort,
            "blocklists": {"status": "active", "active": ["allowlist.v4", "feodo.v4", "hagezi.v4", "country-de.v4"], "ways": {"feodo": "inout", "hagezi": "out", "debl": "in"},
                           "ages": {"feodo.v4": 7200, "hagezi.v4": 9000, "country-de.v4": 60}}}


@pytest.fixture
def site(root):          # noqa: F811
    s = load_site(root / "s")
    return s.model_copy(update={"intrusion": s.intrusion.model_copy(update={"mode": "watch"}),
                                "threat_blocking": ThreatBlocking(enabled=True, feeds=FEEDS, countries=["de"]),
                                "alerts": Alerts(webhook="http://192.0.2.1/x")})


def bad(site, g, now, was=None):
    return {d["id"]: d["why"] for d in health.detectors(site, g, now, was) if d["ok"] is False}


def test_all_is_well(site):
    now = time.time()
    was, g = gateway(now - 30), gateway(now, offered=12_000, taken=12_050)
    got = {d["id"]: d["ok"] for d in health.detectors(site, g, now, was)}
    assert got == {"snort": True, "packets": True, "rules": True, "list:feodo": True, "list:hagezi": True, "list:country": True, "outward": True}


@pytest.mark.parametrize("snort, why", [
    ({"runs": False}, {"snort": "Snort does not run"}), ({"runs": False, "why": "memory"}, {"snort": "the router has not enough memory"}),
    ({"runs": False, "since": None}, {"snort": "there are no rules yet"}), ({"taken": 10_050}, {"packets": "Snort sees 0 % of what it should"}),
    ({"taken": 11_000}, {"packets": "Snort sees 48 % of what it should"})])
def test_what_is_wrong_with_snort(site, snort, why):
    now = time.time()
    assert bad(site, gateway(now, **{"offered": 12_000, "taken": 12_050} | snort), now, gateway(now - 30, taken=10_050)) == why
    assert bad(site, gateway(now, uptime=300, **snort), now) == {}                # it is only just starting


def test_what_does_not_count(site):
    now, was = time.time(), gateway(time.time() - 30)
    assert "packets" not in {d["id"] for d in health.detectors(site, gateway(now, offered=10_100, taken=10_100), now, was)}         # hardly anything went by
    assert bad(site, gateway(now, offered=900, taken=5), now, was) == {}          # counted from the start again
    assert bad(site, gateway(now, offered=20_000, taken=5), now, was) == {}       # only one of them
    assert health.detectors(site, {"time": now, "system": {"uptime": 1e6}}, now)[0]["ok"] is None         # switched on, and not applied yet


def test_the_lists(site):
    now, g = time.time(), gateway(time.time())
    g["blocklists"]["ages"]["feodo.v4"], g["intrusion"]["since"] = 4 * DAY, now - 5 * DAY
    g["blocklists"]["active"].remove("hagezi.v4")
    assert bad(site, g, now) == {"list:feodo": "it is 4 days old", "list:hagezi": "it is not there", "rules": "its rules are 5 days old"}
    g["blocklists"]["status"] = "processing"
    assert not [d for d in health.detectors(site, g, now) if d["id"].startswith("list:") and d["ok"] is not None]
    only_in = site.model_copy(update={"threat_blocking": ThreatBlocking(enabled=True, feeds=["debl"]), "firewall": site.firewall.model_copy(update={"log": False})})
    g = gateway(now)
    g["blocklists"]["active"] = ["debl.v4"]
    assert {d["id"]: d["tell"] for d in health.detectors(only_in, g, now) if d["ok"] is False} == {"outward": False, "firewall log": False}


class Looks:
    def __init__(self, site, send=None, mail=None):
        self.site, self.store, self.now, self.sent = site, Store(None), time.time(), []
        self.watch = Watch(send or (lambda url, body: self.sent.append(body["message"])), mail or (lambda *a: self.sent.append(a[1])))

    def __call__(self, g, minutes=0.5, times=1, fresh=True):
        """The texts of what was told in these polls."""
        out = []
        for _ in range(times):
            self.now += minutes * 60
            g = copy.deepcopy(g) | {"time": self.now}
            st = DeviceState(snap=g, last_seen=self.now if fresh else self.now - 60)
            seen = view(self.site, {self.site.gateway.name: st}, [], 30)
            events = self.watch.look(self.site, self.store, seen, [], False, self.now)
            self.watch.tell(self.site, events, self.now)
            out += [e["text"] for e in events if e["kind"] == "blind"]
        return out


def test_told_once_and_when_it_is_over(site):
    look = Looks(site)
    ok, gone = gateway(look.now), gateway(look.now, runs=False)
    ok["intrusion"]["since"] = gone["intrusion"]["since"] = look.now
    assert look(ok, times=3) == [] and look(gone, times=20) == []           # it may only be starting again
    assert look(ok) == [] and look(gone, times=29) == []                    # and that began anew
    assert look(gone, times=5) == ["Nobody looks for known attacks: Snort does not run"] and look(gone, times=40) == []
    assert look(ok, times=3) == ["Known attacks are looked for again"]
    assert [x for x in look.sent if "known attacks" in x.lower()] == ["Nobody looks for known attacks: Snort does not run", "Known attacks are looked for again"]


def test_not_during_an_apply_and_not_when_it_is_off(site):
    look = Looks(site)
    gone = gateway(look.now, runs=False)
    assert look(gone, times=60, fresh=False) == []
    assert len(look(gone, times=60)) == 1
    look.site = site.model_copy(update={"intrusion": site.intrusion.model_copy(update={"mode": "off"})})
    assert look(gone, times=3) == [] and look.store.note("state:blind:snort") == "good"
    look.site = site
    assert len(look(gone, times=60)) == 1                                   # on again, it is told again


def test_messages_that_do_not_arrive(site):
    def refuse(*_):
        if look.down:
            raise OSError("refused")
        look.sent.append("web")
    look = Looks(site.model_copy(update={"alerts": Alerts(webhook="http://192.0.2.1/x", mail=Mail(server="mail.example.org", sender="a@example.org", to=["b@example.org"]))}),
                 send=refuse)
    look.down = True
    g = gateway(look.now)
    look.watch.tell(look.site, [look.store.event("line", "The internet is gone", "bad")], look.now)
    assert look(g, times=20) == []                                          # Home Assistant may be starting again
    assert look(g, times=20) == ["Messages to the web address do not get through"]
    assert any("Messages to the web address do not get through" in x for x in look.sent) and "web" not in look.sent           # by mail
    look(g, times=130)                                                     # and after an hour nobody tries it any more
    look.down = False
    look.watch.tell(look.site, [look.store.event("line", "x", "bad")], look.now)
    told = look(g, times=3)
    assert len(told) == 1 and told[0].startswith("Messages to the web address get through again. Lost: ") and not told[0].endswith(" 0")


def test_all_of_it_in_german(site):
    now, g = time.time(), gateway(time.time(), since=time.time() - 9 * DAY, taken=10_050)
    g["blocklists"] |= {"active": [], "ages": {}}
    store, event = Store(None), []
    for found in (health.detectors(site, g, now, gateway(now - 30, offered=0, taken=10_050)), health.detectors(site, gateway(now, runs=False), now)):
        for turn in ("bad", "good"):
            health.watch(site, store, [d for d in found if turn == "good" or d["why"]], lambda *_, t=turn: (t, now), lambda kind, text, *a, **k: event.append(text), now)
    assert len(event) > 10 and not [t for t in event if german(t) == t or "it is" in german(t)]


def test_who_gets_the_daily_fetching(root):          # noqa: F811
    on = files(root, change=lambda d: d.update(threat_blocking={"enabled": True, "feeds": FEEDS}, ad_blocking={"enabled": False}))
    assert "/etc/lcc/lists.sh" in on and "file /etc/lcc/lists.sh" in on["/etc/lcc/own"].content and "/etc/rc.d/S97lcc-lists" in on["/etc/sysupgrade.conf"].content
    off = files(root, change=lambda d: d.update(threat_blocking={"enabled": False}, ad_blocking={"enabled": False}))
    assert "/etc/lcc/lists.sh" not in off


def test_fetched_again_when_a_day_old(tmp_path):
    for d in ("init.d", "backup", "run"):
        (tmp_path / d).mkdir()
    for name in ("banip", "adblock-fast"):
        (tmp_path / "init.d" / name).write_text(f'#!/bin/sh\n[ "$1" = enabled ] || echo "{name} $1" >> {tmp_path}/did\n')
        (tmp_path / "init.d" / name).chmod(0o755)
    text = SCRIPT.read_text().replace("/etc/init.d", f"{tmp_path}/init.d").replace("/tmp/banIP-backup", f"{tmp_path}/backup").replace("/var/run/adblock-fast", f"{tmp_path}/run")
    head, loop, _ = text.partition("while sleep")
    assert loop

    def did():
        (tmp_path / "did").write_text("")
        subprocess.run(["sh", "-c", head.replace("logger ", ": ") + "look"], check=True)
        return (tmp_path / "did").read_text().split("\n")[:-1]
    assert did() == ["banip reload", "adblock-fast dl"]
    new, old = tmp_path / "backup/banIP.feodo.v4.gz", time.time() - 2 * DAY
    new.write_text(""), (tmp_path / "run/dnsmasq.servers").write_text("")
    assert did() == []
    import os
    os.utime(new, (old, old))
    assert did() == ["banip reload"]


def test_a_switch_chip_that_cannot_keep_apart(site):
    snaps = {"gw": {"not_apart": ["lan3", "lan4"]}, "ap-hall": {"not_apart": []}}
    assert health.apart(site, snaps) == []                    # nobody is to be apart
    on = site.model_copy(update={"networks": [site.networks[0], site.networks[1].model_copy(update={"apart": "on"}), *site.networks[2:]]})
    assert {(x["id"], x["ok"], x["why"]) for x in health.apart(on, snaps)} <= {("apart:gw", False, "lan3, lan4"), ("apart:ap-hall", True, "")}
    assert ("apart:gw", False) in {(x["id"], x["ok"]) for x in health.apart(on, snaps)}
