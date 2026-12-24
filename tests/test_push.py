"""The controller's side of an apply, with the router's own system in a folder
for a device: what it sends, how it watches, and what it says went wrong."""

import json
import shutil
import threading
import time
from pathlib import Path

import pytest
from box import box as boxes

import lcc
from lcc import bundle, transport
from lcc.load import edit_site, load_facts, load_site
from lcc.transport import Ssh, gather_facts, push, resume

pytestmark = pytest.mark.skipif(not boxes.ready(), reason="needs bwrap and the router's system: python -m tests.box.box")

FACTS = {"gw": json.loads((Path(lcc.__file__).parent / "demo_site/facts/gw.json").read_text())}
DEMO = Path(__file__).parent.parent / "examples" / "demo"


@pytest.fixture
def gw(monkeypatch):
    b = boxes.Running()

    def ssh(host, port, args, cmd, given=None, seconds=20):
        got = b.ask(cmd, given, seconds)
        if got is None:
            raise transport.Unreachable("no route to host")
        return got
    monkeypatch.setattr(transport, "_ssh", ssh)
    # The services are not there to be restarted.
    real = bundle.script
    monkeypatch.setattr(bundle, "script", lambda n: "#!/bin/sh\nexit 0\n" if n == "lcc-reload" else real(n))
    yield b
    b.close()


@pytest.fixture
def site(tmp_path):
    shutil.copytree(DEMO, tmp_path / "demo")

    def small(doc):
        """The gateway alone, with little time."""
        for i in reversed([i for i, d in enumerate(doc["devices"]) if d["role"] != "gateway"]):
            del doc["devices"][i]
        doc["apply"] = {"deadman_seconds": 20, "confirm_seconds": 3}
    shutil.copytree(tmp_path / "demo", tmp_path / "small")
    return edit_site(tmp_path / "small", small)


@pytest.fixture(autouse=True)
def nothing_new(monkeypatch):
    monkeypatch.setattr(transport, "packages_of", lambda site, role: ([], []))


def now(b):
    return {k: v for k, v in boxes.look(b.upper).items() if not k.startswith(("etc/lcc-apply/", "etc/init.d/lcc-apply", "etc/rc.d/S01lcc-apply", "usr/sbin/lcc-"))}


def go(site, gw, **k):
    heard = []
    r = push(site, [d.name for d in site.devices], FACTS, Ssh(), False, tell=lambda *a: heard.append(a), **k)
    return r, heard


def test_an_apply_arrives_and_stays(site, gw):
    plan = push(site, ["gw"], FACTS, Ssh(), True)
    assert plan.ok and "/etc/config/network" in plan.plans["gw"]["write"] and "network" in plan.plans["gw"]["reload"], plan.log
    r, heard = go(site, gw)
    assert r.ok, r.log
    looked = r.plans["gw"].pop("looked")
    assert looked and all(len(x) == 2 for how in looked.values() for x in how)
    assert r.plans == plan.plans and r.changed["gw"] == len(plan.plans["gw"]["write"])
    assert gw.path("etc/lcc-apply/kept") and "list ipaddr" in gw.read("etc/config/network")
    assert heard[-1][1] == "kept" and gw.boots == 1       # how much of it is heard depends on the moment
    again, _ = go(site, gw)
    assert again.ok and again.plans["gw"]["write"] == []


def cable_out_when(gw, stage):
    def watch():
        while stage not in ((gw.tmp / "lcc-apply/stage").read_text() if (gw.tmp / "lcc-apply/stage").exists() else ""):
            time.sleep(0.01)
        gw.down = True
        while not gw.rebooted:
            time.sleep(0.02)
        gw.restart()
        gw.down = False
    t = threading.Thread(target=watch, daemon=True)
    t.start()


def test_a_change_that_cuts_the_controller_off(site, gw):
    was = now(gw)
    cable_out_when(gw, "files")
    t = time.time()
    r, _ = go(site, gw)
    assert not r.ok and "controller does not get here" in r.errors["gw"] and "old settings are back" in r.errors["gw"], r.log
    assert now(gw) == was and gw.boots == 2 and time.time() - t < 15
    assert r.plans["gw"]["write"]


def test_the_answer_to_the_confirmation_gets_lost(site, gw, monkeypatch):
    real, lost = transport._ssh, []

    def ssh(host, port, args, cmd, given=None, seconds=20):
        got = real(host, port, args, cmd, given, seconds)
        if "confirm" in cmd and not lost:
            lost.append(1)
            raise transport.Unreachable("reset by peer")
        return got
    monkeypatch.setattr(transport, "_ssh", ssh)
    r, _ = go(site, gw)
    assert r.ok and lost and gw.path("etc/lcc-apply/kept"), r.log


def test_the_power_goes_in_the_middle(site, gw):
    was = now(gw)
    gw.ask("mkdir -p /tmp/lcc-apply")

    def cut():
        while not gw.path("etc/lcc-apply/open"):
            time.sleep(0.005)
        gw.restart()
    threading.Thread(target=cut, daemon=True).start()
    r, _ = go(site, gw)
    assert not r.ok and "lost its power" in r.errors["gw"], r.log
    assert now(gw) == was


def sent(site, gw, ident):
    """The package is there, and then the controller is gone."""
    rc, said, _ = transport.remote(site, "gw", Ssh(), transport.SEND % "start", transport.package(site, "gw", FACTS["gw"], ident), 90)
    assert rc == 0 and "started" in said, said


def test_a_controller_that_comes_back_confirms(site, gw):
    sent(site, gw, "abc")
    r = resume(site, ["gw"], Ssh(), "abc")
    assert r.ok and r.plans["gw"]["write"] and gw.path("etc/lcc-apply/kept"), r.log
    assert resume(site, ["gw"], Ssh(), "abc").ok               # and once more, it says the same


def test_a_controller_that_comes_back_too_late_hears_how_it_ended(site, gw):
    was = now(gw)
    sent(site, gw, "abc")
    while not gw.rebooted:
        time.sleep(0.05)
    gw.restart()
    r = resume(site, ["gw"], Ssh(), "abc")
    assert not r.ok and "controller does not get here" in r.errors["gw"] and now(gw) == was, r.log


def test_a_controller_that_never_got_to_send_it(site, gw):
    go(site, gw)                                               # an earlier one has left its mark
    t = time.time()
    r = resume(site, ["gw"], Ssh(), "other")
    assert "before this one had its turn" in r.errors["gw"] and time.time() - t < 5


def test_two_controllers_at_once(site, gw):
    out = []
    ts = [threading.Thread(target=lambda: out.append(go(site, gw)[0])) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    bad = [r for r in out if not r.ok]
    assert len(bad) <= 1 and all("not finished yet" in r.errors["gw"] for r in bad), [r.log for r in out]
    assert gw.path("etc/lcc-apply/kept")


def test_nobody_there(site, gw):
    gw.down = True
    r, _ = go(site, gw)
    assert not r.ok and "Nothing was changed" in r.errors["gw"]


def test_access_points_wait_for_the_gateway(site, gw, tmp_path):
    full = load_site(tmp_path / "demo")
    gw.down = True
    r = push(full, [d.name for d in full.devices], FACTS, Ssh(), False)
    aps = [d.name for d in full.devices if not d.is_gateway]
    assert aps and all("Not touched" in r.errors[n] for n in aps)


def test_the_order_of_an_apply(site, monkeypatch, tmp_path):
    """The router, then one switch after the other, then all access points."""
    full = load_site(tmp_path / "demo")
    ap = full.device("ap-hall")
    more = [ap.model_copy(update={"name": n, "role": r}) for n, r in (("ap2", "ap"), ("sw1", "switch"), ("sw2", "switch"))]
    full, went, at_once = full.model_copy(update={"devices": [*full.devices, *more]}), [], []
    monkeypatch.setattr(transport, "_apply", lambda site, name, *a: (went.append(name), ({"write": ["x"]}, "broken" if name == "sw1" else None))[1])
    was = transport._each
    monkeypatch.setattr(transport, "_each", lambda names, work: (at_once.append(sorted(names)), was(names, work))[1])
    r = push(full, ["ap-hall", "sw1", "ap2", "sw2", "gw"], dict.fromkeys(["ap-hall", "sw1", "ap2", "sw2", "gw"], {}), Ssh(), False)
    assert at_once == [["gw"], ["sw1"], ["sw2"], ["ap-hall", "ap2"]] and went[:3] == ["gw", "sw1", "sw2"]
    assert list(r.errors) == ["sw1"]


def test_an_access_point_that_is_off_holds_up_nobody(site, gw, tmp_path, monkeypatch):
    """Facts are asked for when it is a device's turn: the way to one may only
    be there when the gateway has its changes."""
    monkeypatch.setattr(transport.time, "sleep", lambda s: None)
    clock = iter(range(0, 10**6, 5))
    full, asked = load_site(tmp_path / "demo"), []

    def ask(name):
        asked.append(name)
        if name != "gw":
            raise transport.Unreachable("no route to host")
        return FACTS["gw"]
    monkeypatch.setattr(transport.time, "monotonic", lambda: next(clock))
    r = push(full, [d.name for d in full.devices], ask, Ssh(), False)
    assert "gw" not in r.errors and r.plans["gw"]["write"], r.log
    assert "with the next apply" in r.errors["ap-hall"] and asked[0] == "gw" and asked.count("ap-hall") > 1


def test_facts(site, gw, tmp_path):
    gw.write("etc/board.json", '{"model": {"name": "Folder"}}')
    r = gather_facts(site, ["gw"], tmp_path / "facts", Ssh())
    assert r.ok, r.log
    f = load_facts(tmp_path)["gw"]
    assert f["board_json"]["model"]["name"] == "Folder" and f["netdevs"] == {} and set(f["uci"]) == {"system", "network", "wireless"}
    assert (tmp_path / "facts/gw.json").stat().st_mode & 0o77 == 0
    gw.down = True
    assert gather_facts(site, ["gw"], tmp_path / "facts", Ssh()).errors == {"gw": "no route to host"}
