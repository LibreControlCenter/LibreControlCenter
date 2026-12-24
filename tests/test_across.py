"""One site's settings on others (lcc.across), and the same step on many of them (lcc.rollouts)."""
import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lcc import access, rollouts, state
from lcc.load import load_secrets, load_site, write_secrets
from lcc.monitor import DeviceState
from lcc.server import Config, Job, create_app

DEMO = Path(__file__).parent.parent / "examples" / "demo"
SITES = ("berlin", "hamburg", "koeln", "main")


def git(d, *args):
    subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True, capture_output=True)


@pytest.fixture
def ctl(tmp_path, monkeypatch):
    monkeypatch.setitem(access.SCRYPT, "n", 2 ** 4)
    d = tmp_path / "sites"
    for n in SITES:
        (d / n).mkdir(parents=True)
        for f in ("site.yml", "secrets.yml"):
            shutil.copy(DEMO / f, d / n)
    git(d, "init", "-q"), git(d, "add", "."), git(d, "commit", "-qm", "start")
    return create_app(Config(d, data=tmp_path / "data", monitor_interval=0)).state.controller


ROOT = access.Person("root", {"*": "everything"})


@pytest.fixture
def api(ctl, monkeypatch):
    from lcc import server
    monkeypatch.setattr(server, "Controller", lambda cfg: ctl)
    return TestClient(create_app(ctl.cfg), raise_server_exceptions=False)


def follow(api, name, *parts, site="main"):
    r = api.put(f"/api/sites/{name}/sections/follows", json={"site": site, "parts": list(parts)})
    assert r.status_code == 200, r.text


def across(api):
    return api.get("/api/across").json()["sites"]


def bring(api, *names):
    r = api.post("/api/across/bring", json={"sites": list(names)})
    assert r.status_code == 200, r.text
    return r.json()["sites"]


def wlan(api, site, wid=None):
    every = api.get(f"/api/sites/{site}/wlans").json()
    return next(w for w in every if w["id"] == wid) if wid else every[0]


# --- following ------------------------------------------------------------------

def test_a_wifi_comes_from_another_site(api, ctl):
    w = wlan(api, "main")
    follow(api, "berlin", f"wlans:{w['id']}")
    assert across(api)["berlin"]["state"] == "same" and across(api)["hamburg"]["follows"] is None
    api.put(f"/api/sites/main/wlans/{w['id']}", json=w | {"ssid": "Everywhere", "devices": ["ap-hall"]})
    d = ctl.site_dir("hamburg")
    state.record(d, ["gw", "ap-hall"], state.head(d))
    api.put("/api/sites/hamburg/clients/tablet", json={"mac": "02:00:00:00:00:99", "network": "lan", "host": 77})
    ctl.store("hamburg").note("firmware:gw", json.dumps({"new": "25.12.9"}))
    assert (across(api)["hamburg"]["waiting"], across(api)["hamburg"]["firmware"]) == (1, 1)
    a = across(api)["berlin"]
    assert a["state"] == "behind" and [c["key"] for c in a["changes"]] == [w["id"]]
    assert {f["field"] for f in a["changes"][0]["fields"]} == {"ssid"}              # which access points is each site's own
    before = api.get("/api/sites/berlin/wlans").json()
    r = bring(api, "berlin")["berlin"]
    assert r["commit"] and r["changes"] == 1 and r["error"] is None
    now = api.get("/api/sites/berlin/wlans").json()
    assert now[0]["ssid"] == "Everywhere" and now[1:] == before[1:]
    assert across(api)["berlin"]["state"] == "same" and bring(api, "berlin")["berlin"]["commit"] is None
    assert across(api)["berlin"]["waiting"] is None                                 # nothing was ever applied
    assert api.get("/api/sites/berlin/history").json()[0]["subject"] == "Take over from main"


def test_the_list_is_read_once(api, monkeypatch):
    follow(api, "berlin", "wlans")
    time.sleep(.15)                                                                # a file that is younger is not trusted yet
    was, n = across(api), []
    real = state.base
    monkeypatch.setattr(state, "base", lambda *a: n.append(a) or real(*a))
    assert across(api) == was and not n
    w = wlan(api, "main")
    api.put(f"/api/sites/main/wlans/{w['id']}", json=w | {"ssid": "Everywhere"})
    assert across(api)["berlin"]["state"] == "behind" and len(n) == 2             # the one that changed and the one that follows it


def test_a_new_password_gets_to_whoever_follows(api, ctl):
    w, root = wlan(api, "main"), ctl.cfg.sites
    name = w["key"]["$secret"]
    write_secrets(root / "berlin", lambda s: s.__setitem__("only_here", "mine-alone"))
    follow(api, "berlin", f"wlans:{w['id']}")
    api.put(f"/api/sites/main/secrets/{name}", json={"value": "quite-a-new-one"})
    a = across(api)
    assert [c for c in a["berlin"]["changes"]] == [{"secret": name, "op": "changed", "keep": [f"wlans:{w['id']}.key"]}] and "quite-a-new-one" not in json.dumps(a)
    bring(api, "berlin")
    got = load_secrets(root / "berlin" / "secrets.yml")
    assert got[name] == "quite-a-new-one" and got["only_here"] == "mine-alone"
    assert load_secrets(root / "hamburg" / "secrets.yml")[name] != "quite-a-new-one"


def test_a_password_of_the_same_name_for_something_else(api, ctl):
    w = wlan(api, "main")
    name = w["key"]["$secret"]
    other = next(x for x in api.get("/api/sites/berlin/wlans").json() if x["id"] != w["id"] and x.get("key"))
    api.put(f"/api/sites/berlin/wlans/{other['id']}", json=other | {"key": {"$secret": name}})
    follow(api, "berlin", f"wlans:{w['id']}")
    assert across(api)["berlin"]["state"] == "same"                                # the same value is no trouble
    api.put(f"/api/sites/main/secrets/{name}", json={"value": "quite-a-new-one"})
    was = load_secrets(ctl.cfg.sites / "berlin" / "secrets.yml")
    r = bring(api, "berlin")["berlin"]
    assert name in r["error"] and "something else" in r["error"] and load_secrets(ctl.cfg.sites / "berlin" / "secrets.yml") == was


def keep(api, name, *own):
    f = api.get(f"/api/sites/{name}").json()["follows"]
    return api.put(f"/api/sites/{name}/sections/follows", json=f | {"own": [*f.get("own", []), *own]})


def test_all_but_one_value(api, ctl):
    """A name, a password, a server: what is kept is kept over every later taking over."""
    w, root = wlan(api, "main"), ctl.cfg.sites
    part, name = f"wlans:{w['id']}", w["key"]["$secret"]
    follow(api, "berlin", part, "dns")
    api.put(f"/api/sites/main/wlans/{w['id']}", json=w | {"ssid": "Everywhere", "hidden": True})
    api.put(f"/api/sites/main/secrets/{name}", json={"value": "quite-a-new-one"})
    api.put("/api/sites/main/sections/dns", json=api.get("/api/sites/main").json()["dns"] | {"servers": ["9.9.9.9"], "force": True})
    offers = {k for c in across(api)["berlin"]["changes"] for k in [*c["keep"], *(f["keep"] for f in c.get("fields", []))]}
    assert offers == {f"{part}.ssid", f"{part}.hidden", f"{part}.key", "dns.servers", "dns.force"}
    was = load_secrets(root / "berlin" / "secrets.yml")
    assert keep(api, "berlin", f"{part}.ssid", f"{part}.key", "dns.servers").status_code == 200
    assert bring(api, "berlin")["berlin"]["error"] is None
    now, dns = wlan(api, "berlin", w["id"]), api.get("/api/sites/berlin").json()["dns"]
    assert now["ssid"] == w["ssid"] and now["hidden"] is True and dns["force"] is True and dns.get("servers") != ["9.9.9.9"]
    assert load_secrets(root / "berlin" / "secrets.yml") == was and across(api)["berlin"]["state"] == "same"
    # Where it is new it comes whole, and nonsense is refused.
    follow(api, "koeln", part)
    keep(api, "koeln", f"{part}.ssid")
    for x in ("wlans.ssid", "ssid", "dns", "networks:lan.vlan", "dns:x.y", "wlans:.ssid"):
        assert keep(api, "berlin", x).status_code == 422, x
    api.delete(f"/api/sites/koeln/wlans/{w['id']}")
    bring(api, "koeln")
    assert wlan(api, "koeln", w["id"])["ssid"] == "Everywhere"


def test_one_that_cannot_take_it_does_not_hold_up_the_others(api, ctl):
    api.put("/api/sites/main/networks/lab", json={"vlan": 77, "address": "10.77.77.1/24"})
    w = wlan(api, "main")
    api.put("/api/sites/main/wlans/labs", json={k: v for k, v in w.items() if k != "id"} | {"ssid": "Lab", "network": "lab"})
    api.put("/api/sites/koeln/networks/lab", json={"vlan": 78, "address": "10.78.77.1/24"})
    for n in ("berlin", "koeln"):
        follow(api, n, "wlans:labs")
    assert across(api)["berlin"]["state"] == "cannot" and "lab" in across(api)["berlin"]["error"]
    raw = (ctl.cfg.sites / "berlin" / "site.yml").read_bytes()
    r = bring(api, "berlin", "koeln", "nowhere")
    assert "lab" in r["berlin"]["error"] and r["koeln"]["commit"] and "nowhere" in r["nowhere"]["error"]
    assert (ctl.cfg.sites / "berlin" / "site.yml").read_bytes() == raw and wlan(api, "koeln", "labs")["ssid"] == "Lab"


def test_a_section_keeps_what_is_about_this_place(api, ctl):
    own = api.get("/api/sites/berlin").json().get("dns") or {}
    api.put("/api/sites/main/sections/dns", json={"domain": "main", "servers": ["9.9.9.9"], "names": []})
    api.put("/api/sites/main/sections/ad_blocking", json={"enabled": True, "lists": ["https://lists.example/ads"]})
    follow(api, "berlin", "dns", "ad_blocking")
    assert bring(api, "berlin")["berlin"]["error"] is None
    s = load_site(ctl.cfg.sites / "berlin")
    assert s.dns.servers == ["9.9.9.9"] and s.dns.domain == own.get("domain", "lan") and s.ad_blocking.enabled
    assert api.get("/api/sites/berlin").json()["dns"].get("names") == own.get("names")


def test_rules_keep_their_order(api, ctl):
    ids = [r["id"] for r in api.get("/api/sites/main/rules").json()]
    new = {"name": "First", "src": "things", "dest": "wan", "target": "REJECT"}
    api.put(f"/api/sites/main/rules/first?before={ids[0]}", json=new)
    api.put("/api/sites/main/rules/last", json=new | {"name": "Last"})
    api.put("/api/sites/berlin/rules/own", json=new | {"name": "Own"})
    follow(api, "berlin", "rules")
    assert bring(api, "berlin")["berlin"]["error"] is None
    got = [r["id"] for r in api.get("/api/sites/berlin/rules").json()]
    assert got == ["first", *ids, "own", "last"]


def test_what_is_gone_there_stays_and_is_said(api):
    w = wlan(api, "main")
    follow(api, "berlin", f"wlans:{w['id']}")
    api.delete(f"/api/sites/main/wlans/{w['id']}")
    a = across(api)["berlin"]
    assert a["gone"] == [f"wlans:{w['id']}"] and a["state"] == "same" and wlan(api, "berlin", w["id"])


def test_who_cannot_be_followed(api):
    assert api.put("/api/sites/berlin/sections/follows", json={"site": "main", "parts": ["devices"]}).status_code == 422
    assert api.put("/api/sites/berlin/sections/follows", json={"site": "main", "parts": ["dns:x"]}).status_code == 422
    follow(api, "berlin", "dns", site="berlin")
    follow(api, "hamburg", "dns", site="atlantis")
    follow(api, "koeln", "dns", site="berlin")
    a = across(api)
    assert "itself" in a["berlin"]["error"] and "atlantis" in a["hamburg"]["error"] and "itself" in a["koeln"]["error"]


def test_nobody_gets_at_a_password_by_following(api, ctl):
    """Whoever runs one site must not read another one's through it."""
    w = wlan(api, "main")
    follow(api, "berlin", f"wlans:{w['id']}")
    api.put(f"/api/sites/main/secrets/{w['key']['$secret']}", json={"value": "quite-a-new-one"})
    ctl.accounts.put("root", {"*": "everything"}, "root-has-everything")
    ctl.accounts.put("olga", {"berlin": "everything"}, "olga-has-everything-on-a")
    t = api.post("/api/login", json={"name": "olga", "password": "olga-has-everything-on-a"}).json()["token"]
    api.headers["Authorization"] = f"Bearer {t}"
    assert list(across(api)) == ["berlin"] and across(api)["berlin"]["state"] == "hidden" and not across(api)["berlin"]["changes"]
    r = bring(api, "berlin", "hamburg")
    assert "right" in r["berlin"]["error"] and "no site" in r["hamburg"]["error"]
    assert load_secrets(ctl.cfg.sites / "berlin" / "secrets.yml")[w["key"]["$secret"]] != "quite-a-new-one"


# --- some at a time ----------------------------------------------------------------

@pytest.fixture
def sent(ctl, monkeypatch):
    """Applies that are over when the test says so."""
    class Sent(list):
        def end(self, name, state="ok", error=None):
            j = next(j for j in reversed(self) if j.site == name)
            j.state, j.error, j.finished = state, error, time.time()
    out = Sent()

    def job(name, user, devices, *_):
        assert isinstance(user, access.Person)
        if name in ctl._busy:
            raise BlockingIOError("busy")
        j = Job(f"job{len(out)}", name, "apply", user, devices)
        ctl.jobs[j.id] = j
        out.append(j)
        return j
    monkeypatch.setattr(ctl, "push_job", job)
    monkeypatch.setattr(ctl, "firmware_job", job)
    return out


def answers(ctl, name, at=None, **up):
    ctl.monitor.state[name] = {n.replace("_", "-"): DeviceState(snap={}, last_seen=at or time.time(), error=None if ok else "no answer in time",
                                                                failing_since=None if ok else at or time.time()) for n, ok in up.items()}


def test_waves():
    assert rollouts.waves(list("abcdefgh"), [1, 2]) == [["a"], ["b", "c"], ["d", "e"], ["f", "g"], ["h"]]
    assert rollouts.waves(["a"], rollouts.SIZES) == [["a"]]


def test_one_then_the_others(ctl, sent):
    ro, now = ctl.rollouts, time.time()
    for n in SITES:
        answers(ctl, n, gw=True, ap_hall=True)
    r = ro.new(ROOT, "apply", list(SITES), [1, 5], 10, None, {})
    ro.tick(now), ro.tick(now)
    assert [j.site for j in sent] == ["berlin"]
    sent.end("berlin")
    ro.tick(now), ro.tick(now + 300)
    assert r["state"] == "watching" and len(sent) == 1
    answers(ctl, "berlin", now + 601, gw=True, ap_hall=True)
    ro.tick(now + 602), ro.tick(now + 603)
    assert [j.site for j in sent] == list(SITES)
    for n in SITES[1:]:
        sent.end(n)
        answers(ctl, n, now + 1300, gw=True, ap_hall=True)
    ro.tick(now + 604), ro.tick(now + 1301)
    assert r["state"] == "done" and all(s["state"] == "ok" for s in r["sites"].values())
    assert ro.tick(now + 1400) is None and len(sent) == 4


def test_the_first_that_fails_stops_the_rest(ctl, sent):
    ro, now = ctl.rollouts, time.time()
    r = ro.new(ROOT, "apply", list(SITES), [1, 5], 0, None, {})
    ro.tick(now)
    sent.end("berlin", "failed", "gw: nothing worked any more")
    ro.tick(now), ro.tick(now + 100)
    assert r["state"] == "stopped" and "berlin" in r["why"] and len(sent) == 1
    assert "3 still wait" in ctl.store("berlin").events(1)[0]["text"]
    # Once somebody has looked: the same one again, then the others.
    ro.go_on(ROOT, r["id"], True)
    ro.tick(now)
    sent.end("berlin")
    ro.tick(now), ro.tick(now)
    assert [j.site for j in sent] == ["berlin", "berlin", "hamburg", "koeln", "main"]


def test_one_that_is_quiet_afterwards_stops_it_too(ctl, sent):
    ro, now = ctl.rollouts, time.time()
    answers(ctl, "berlin", gw=True, ap_hall=True)
    r = ro.new(ROOT, "firmware", list(SITES), [1], 10, None, {})
    ro.tick(now)
    sent.end("berlin")
    ro.tick(now)
    answers(ctl, "berlin", now + 500, gw=True, ap_hall=False)
    ro.tick(now + 700)
    assert r["state"] == "stopped" and "ap-hall" in r["sites"]["berlin"]["error"] and len(sent) == 1


def test_what_was_off_before_is_left_out(ctl, sent):
    ro, now = ctl.rollouts, time.time()
    answers(ctl, "berlin", gw=True, ap_hall=False)
    answers(ctl, "hamburg", gw=False, ap_hall=False)
    r = ro.new(ROOT, "apply", ["berlin", "hamburg", "koeln"], [3], 0, None, {})
    ro.tick(now)
    assert [j.site for j in sent] == ["berlin", "koeln"] and "ap-hall" not in sent[0].devices and r["sites"]["berlin"]["off"] == ["ap-hall"]
    sent.end("berlin"), sent.end("koeln")
    ro.tick(now)
    assert r["state"] == "done" and r["sites"]["hamburg"]["state"] == "skipped"


def test_a_site_somebody_changed_since_is_not_sent(api, ctl, sent):
    ro = ctl.rollouts
    r = ro.new(ROOT, "apply", ["berlin", "hamburg"], [2], 0, None, {})
    assert api.put("/api/sites/berlin/clients/tablet", json={"mac": "02:00:00:00:00:99", "network": "lan", "host": 77}).status_code == 200
    ro.tick()                                                                      # both sites are in one repository
    assert [j.site for j in sent] == ["hamburg"] and r["sites"]["berlin"]["state"] == "held"
    seen = across(api)["koeln"]["seen"]
    api.put("/api/sites/koeln/clients/tablet", json={"mac": "02:00:00:00:00:99", "network": "lan", "host": 77})
    assert api.post("/api/rollouts", json={"sites": ["koeln"], "seen": {"koeln": seen}}).status_code == 409


def test_whoever_lost_their_account_begins_nothing_more(ctl, sent):
    ro, acc = ctl.rollouts, ctl.accounts
    acc.put("root", {"*": "everything"}, "root-has-everything")
    acc.put("kim", {"*": "everything"}, "kim-has-everything-too")
    r = ro.new(acc.person("kim"), "apply", list(SITES), [1], 0, None, {})
    ro.tick()
    sent.end("berlin")
    acc.put("kim", {"berlin": "everything", "koeln": "look"})
    ro.tick(), ro.tick()
    assert r["sites"]["hamburg"]["state"] == "held" and len(sent) == 1
    acc.drop("kim")
    for _ in range(4):
        ro.tick()
    assert r["state"] == "stopped" and "no account" in r["why"] and len(sent) == 1


def test_the_controller_restarts_in_the_middle(ctl, sent):
    """It sends nothing a second time, and what it cannot know it says."""
    ro = ctl.rollouts
    ro.new(ROOT, "apply", ["berlin", "hamburg", "koeln"], [3], 0, None, {})
    ro.tick()
    assert len(sent) == 3
    ctl.jobs.clear()
    d = ctl.site_dir("hamburg")
    state.record(d, ["gw", "ap-hall"], state.head(d))                                # through, before it could be written down
    ctl.jobs["again"] = Job("again", "berlin", "apply", "root", ["gw"], resumed=True)
    new = rollouts.Rollouts(ctl)
    new._run = lambda: None
    new.begin()
    s = new.all[0]["sites"]
    assert s["berlin"]["job"] == "again" and s["hamburg"]["state"] == "ok" and s["koeln"]["state"] == "unknown"
    ctl.jobs["again"].state = "ok"
    new.tick(), new.tick()
    assert new.all[0]["state"] == "stopped" and "koeln" in new.all[0]["why"] and len(sent) == 3


def test_at_a_set_time(ctl, sent):
    ro, now = ctl.rollouts, time.time()
    r = ro.new(ROOT, "apply", ["berlin"], [1], 0, int(now + 3600), {})
    ro.tick(now + 3500)
    assert not sent and r["state"] == "waiting"
    ro.tick(now + 3601)
    assert len(sent) == 1
    late = ro.new(ROOT, "apply", ["koeln"], [1], 0, int(now + 3600), {})
    ro.tick(now + 4 * 3600)
    assert late["state"] == "stopped" and "set time" in late["why"] and len(sent) == 1
    with pytest.raises(ValueError):
        ro.new(ROOT, "apply", ["main"], [1], 0, int(now - 3600), {})


def test_one_that_is_busy_gets_its_turn_later(ctl, sent):
    ro, now = ctl.rollouts, time.time()
    ctl._busy["berlin"] = Job("x", "berlin", "plan", "root", [])
    r = ro.new(ROOT, "apply", ["berlin"], [1], 0, None, {})
    ro.tick(now)
    assert not sent and r["sites"]["berlin"]["state"] == "waiting"
    del ctl._busy["berlin"]
    ro.tick(now + 5)
    assert len(sent) == 1
    ctl._busy["koeln"] = Job("x", "koeln", "plan", "root", [])
    k = ro.new(ROOT, "apply", ["koeln"], [1], 0, None, {})
    ro.tick(now), ro.tick(now + rollouts.BUSY + 1), ro.tick(now + rollouts.BUSY + 2)
    assert k["state"] == "stopped"


def test_never_too_many_at_once(ctl, sent, monkeypatch):
    monkeypatch.setattr(rollouts, "AT_ONCE", 2)
    ro = ctl.rollouts
    ro.new(ROOT, "apply", list(SITES), [10], 0, None, {})
    ro.tick(), ro.tick()
    assert len(sent) == 2
    sent.end("berlin")
    ro.tick()
    assert len(sent) == 3


def test_stopping_it(api, ctl, sent):
    r = api.post("/api/rollouts", json={"sites": list(SITES), "sizes": [1]}).json()
    assert r["state"] == "waiting" and r["waves"] == [[n] for n in SITES] and "digest" not in json.dumps(r)
    ctl.rollouts.tick()
    assert api.post("/api/rollouts", json={"sites": ["koeln"]}).status_code == 409      # it waits in the first one
    assert api.post(f"/api/rollouts/{r['id']}/stop").json()["state"] == "stopped"
    assert api.post(f"/api/rollouts/{r['id']}/go-on", json={"again": True}).status_code == 409
    sent.end("berlin")
    ctl.rollouts.tick(), ctl.rollouts.tick()
    got = api.get("/api/rollouts").json()[0]
    assert got["sites"]["berlin"]["state"] == "ok" and got["sites"]["hamburg"]["state"] == "waiting" and len(sent) == 1
    assert api.post(f"/api/rollouts/{r['id']}/go-on", json={"again": True}).json()["wave"] == 1


def test_who_sees_and_begins_one(api, ctl, sent):
    ctl.accounts.put("root", {"*": "everything"}, "root-has-everything")
    ctl.accounts.put("eve", {"berlin": "everyday", "koeln": "look"}, "eve-does-everyday-things")
    ctl.rollouts.new(ctl.accounts.person("root"), "apply", list(SITES), [1], 0, None, {})
    t = api.post("/api/login", json={"name": "eve", "password": "eve-does-everyday-things"}).json()["token"]
    api.headers["Authorization"] = f"Bearer {t}"
    got = api.get("/api/rollouts").json()[0]
    assert set(got["sites"]) == {"berlin", "koeln"} and got["hidden"] == 2 and got["waves"] == [["berlin"], [], ["koeln"], []]
    assert api.post(f"/api/rollouts/{got['id']}/stop").status_code == 403
    assert api.post("/api/rollouts", json={"sites": ["berlin"], "what": "firmware"}).status_code == 403
    assert api.post("/api/rollouts", json={"sites": ["koeln"]}).status_code == 403
    assert api.post("/api/rollouts", json={"sites": ["hamburg"]}).status_code == 404


def test_after_a_start_every_site_was_looked_at(ctl):
    """Reading one takes a third of a second, and there may be forty."""
    ctl.across.PAUSE, ctl.across._kept = 0, {}
    for n in SITES:                                       # what was written a moment ago is looked at again
        for f in ("site.yml", "secrets.yml"):
            if (p := ctl.site_dir(n) / f).exists():
                os.utime(p, (1, 1))
    ctl.across.warm(threading.Event())
    assert set(ctl.across._kept) == set(ctl.site_names())
