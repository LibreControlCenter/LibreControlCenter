"""History per device, events and alerts, earlier states, backup, firmware."""

import base64
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from lcc import firmware, remember
from lcc.alerts import Watch
from lcc.load import edit_site, load_site
from lcc.render import _words, packages
from lcc.server import Config, create_app
from lcc.store import Store
from test_features import DEMO, api, files, root  # noqa: F401

M, N = "02:00:00:00:00:10", "02:00:00:00:00:99"
NOW = 1_790_000_000.0


def test_usage_counts_what_grew_and_survives_resets():
    s = Store()
    s.usage(NOW, {M: (5000, 500)})                   # counted before we looked
    assert s.totals(0) == {}
    s.usage(NOW + 30, {M: (6000, 600), N: (70, 7)})  # a new one starts at nothing
    s.usage(NOW + 60, {M: (100, 10), N: (70, 7)})    # the router restarted
    assert s.totals(0) == {M: (1100, 110), N: (70, 7)}
    s.usage(NOW + 60 + 3 * 3600, {M: (100 + 4001, 10)})   # the controller was away
    assert s.totals(0)[M] == (1100 + 4001, 110) and len(s.hours(0)) == 4


def test_who_was_here_and_who_is_new():
    s = Store()
    c = {"mac": M, "name": "nas", "network": "lan", "via": {"signal": -60}}
    assert s.here(NOW, 30, [c]) == [M] and s.here(NOW + 30, 30, [c | {"via": {"signal": -50}}]) == []
    assert s.presence([M], 0) == [(NOW // 3600 * 3600, 1, -55)]
    s.here(NOW + 60, 30, [{"mac": M}])               # what is not known this time stays
    assert s.known()[M]["name"] == "nas"
    s.prune(NOW + 100 * 86400, 90)
    assert s.presence([M], 0) == [] and s.known() == {}


def view(**kw):
    v = {"clients": [], "wan": {"reachable": True, "up": True, "online": True},
         "devices": {"gw": {"polled": True, "reachable": True, "resources": {"temperature": 50}}}}
    for k, x in kw.items():
        v[k] = v[k] | x if isinstance(v.get(k), dict) else x
    return v


def test_events_hold_twice_and_say_since_when(root):
    site, s, w = load_site(root / "s"), Store(), Watch()
    look = lambda at, new=(), first=False, **kw: [e["text"] for e in w.look(site, s, view(**kw), list(new), first, NOW + at)]  # noqa: E731
    stranger = {"mac": N, "known": False, "hostname": "tab", "network": "lan", "maybe": "phone"}
    assert look(0, [N], True, clients=[stranger]) == []           # the first look knows nobody
    assert look(30, [N], clients=[stranger]) == ["tab joined lan. Maybe phone with a new address"]
    assert look(60, wan={"online": False}) == [] == look(90)      # one lost ping is no outage
    look(120, wan={"online": False})
    assert look(150, wan={"online": False}) == ["The internet is gone"]
    assert s.events(1)[0]["at"] == NOW + 120
    assert look(180, wan={"online": False}) == [] == look(690)
    assert look(720) == ["The internet is back after 10 min"]
    hot = {"gw": {"polled": True, "reachable": True, "resources": {"temperature": 90}}}
    look(750, devices=hot)
    assert look(780, devices=hot) == ["gw runs hot, 90 °C"]
    warm = {"gw": {"polled": True, "reachable": True, "resources": {"temperature": 84}}}
    assert look(810, devices=warm) == [] == look(840, devices=warm)
    gone = {"gw": {"polled": True, "reachable": False}}
    look(870, devices=gone, wan={"reachable": False})
    assert look(900, devices=gone, wan={"reachable": False}) == ["gw does not answer"]


def test_alerts_go_out_by_kind_and_again_when_it_failed(root):
    edit_site(root / "s", lambda d: d.__setitem__("alerts", {"webhook": "http://ha.example/api/webhook/x", "kinds": ["line"]}))
    site, s, sent, broken = load_site(root / "s"), Store(), [], [True]

    def send(url, body):
        if broken[0]:
            raise OSError("no route")
        sent.append(body)
    w = Watch(send)
    e = [s.event("line", "The internet is gone", "bad"), s.event("new", "tab joined lan")]
    w.tell(site, e, NOW)
    broken[0] = False
    w.tell(site, [], NOW + 60)
    assert [x["message"] for x in sent] == ["The internet is gone"] and sent[0]["title"] == "Internet" and sent[0]["site"] == "demo"
    w.tell(site, [], NOW + 90)
    assert len(sent) == 1


def test_names_are_off_until_a_network_is_listed(root):
    assert "logqueries" not in files(root)["/etc/config/dhcp"].content and "nlbwmon" not in packages(load_site(root / "s"), "gateway")[0]
    f = files(root, change=lambda d: d.__setitem__("history", {"usage": True, "names": ["lan"]}))
    assert "option logfacility '/tmp/lcc-names.log'" in f["/etc/config/dhcp"].content
    assert "list local_network '192.168.20.0/24'" in f["/etc/config/nlbwmon"].content
    assert "nlbwmon" in packages(load_site(root / "s"), "gateway")[0]
    # The buffer it asks for is raised first, then it starts anew.
    raised = f["/etc/sysctl.d/20-lcc-counts.conf"]
    assert "net.core.rmem_max=524288" in raised.content and "option netlink_buffer_size '524288'" in f["/etc/config/nlbwmon"].content
    assert _words([raised]).split() == ["sysctl", "service:nlbwmon"] and "file /etc/sysctl.d/20-lcc-counts.conf" in f["/etc/lcc/own"].content


def test_forced_names_count_for_ipv6(root):
    def change(d):
        d["firewall"]["redirects"] += [{"id": "ours", "name": "ours", "src": "lan", "src_dport": 53, "proto": ["tcp", "udp"], "target": "DNAT"},
                                       {"id": "outside", "name": "outside", "src": "wan", "src_dport": 2222, "dest_port": 22, "proto": "tcp", "target": "DNAT"}]
    fw = files(root, change=change)["/etc/config/firewall"].content
    part = lambda n: fw.split(f"config redirect '{n}'")[1].split("config ")[0]     # noqa: E731
    assert "option family 'any'" in part("ours")
    assert "family" not in part("outside")         # nothing opens from outside that was not open


def test_monitor_books_a_poll(root):
    from lcc.monitor import Monitor
    from lcc.transport import Ssh
    edit_site(root / "s", lambda d: d.__setitem__("history", {"usage": True, "names": ["lan"]}))
    n = [0]

    def poll(site, name):
        if name != "gw":
            raise RuntimeError("off")
        n[0] += 1
        return {"time": time.time(), "netdevs": {"lan1": {"mac": "02:aa:00:00:00:01"}}, "wifi": [], "interfaces": {"lan": {"device": "br-lan.10"}},
                "fdb": {"br-lan": [{"mac": M, "port": "lan1", "local": False, "age": 1}]}, "leases": [],
                "neighbours": [{"ip": "192.168.10.10", "mac": M, "device": "br-lan.10"}], "system": {}, "internet": {"online": True, "ms": 9},
                "usage": {M: [1000 * n[0], 10 * n[0]], "02:aa:00:00:00:01": [9, 9]},
                "names": {"192.168.10.10": {"example.org": [2, 0], "ads.example": [1, 1]}, "192.168.20.5": {"secret.example": [1, 0]}}}
    m = Monitor(lambda: ["s"], lambda x: load_site(root / x), lambda x: set(), Ssh(), 30, poll)
    m.poll_site("s")
    m.poll_site("s")
    st = m.store("s")
    assert st.totals(0) == {M: (1000, 10)}
    assert [r[:3] for r in st.looked_up(None, 0)] == [("example.org", 4, 0), ("ads.example", 2, 2)]   # nothing of a network not listed
    assert m.live("s", load_site(root / "s"))["wan"]["ms"] == 9
    got = remember.one(load_site(root / "s"), st, "nas")
    assert got["month"] == (1000, 10) and got["here"][0][1] >= 1 and got["names"][0][0] == "example.org"


def test_going_back_and_the_backup(api, root):  # noqa: F811
    was = (root / "s" / "site.yml").read_text()
    first = api.get("/api/sites/s/history").json()[0]["commit"]
    api.put("/api/sites/s/clients/tv", json={"mac": "02:00:00:00:00:77", "network": "lan", "host": 77}).raise_for_status()
    api.put("/api/sites/s/secrets/wifi_main", json={"value": "another-password"}).raise_for_status()
    diff = api.get(f"/api/sites/s/history/{first}").json()
    assert {"collection": "clients", "key": "tv", "op": "removed"} in diff and {"secret": "wifi_main", "op": "changed"} in diff
    raw = api.post("/api/sites/s/backup", json={"password": "correct horse"})
    assert b"another-password" not in raw.content and raw.content.startswith(b"$ANSIBLE_VAULT")
    r = api.post(f"/api/sites/s/history/{first}/restore")
    assert r.json()["commit"] and (root / "s" / "site.yml").read_text() == was
    assert load_site(root / "s").wifi.wlans[0].key != "another-password"
    assert api.post("/api/sites/s/history/0000/restore").status_code == 404
    body = {"password": "wrong password", "data": base64.b64encode(raw.content).decode()}
    assert api.post("/api/sites/s/backup/restore", json=body).status_code == 422
    api.post("/api/sites/s/backup/restore", json=body | {"password": "correct horse"}).raise_for_status()
    s = load_site(root / "s")
    assert s.client("tv").host == 77 and s.wifi.wlans[0].key == "another-password"
    assert "another-password" not in subprocess.run(["git", "-C", str(root), "log", "--format=%s"], capture_output=True, text=True).stdout


CHECK = """Version-from   25.12.6 r33311-981c978eff (kernel 6.12.112)
Version-to     25.12.7 r33553-be3d18fc70 (kernel 6.12.122)
147 packages are out-of-date
It is safe to proceed with an upgrade (re-run with '--verbose' for details)"""


def test_firmware_step_by_step(root, tmp_path):
    assert firmware.parse(CHECK) == {"now": "25.12.6", "new": "25.12.7", "downgrade": False, "packages": 147, "ok": True, "problem": None}
    site, said, state = load_site(root / "s"), [], {"boot": "a", "ver": "25.12.6"}

    def run(site, device, conf, cmd, seconds, out=None):
        said.append(cmd)
        if out:
            out.write_bytes(b"x" * 200)
            return 0, ""
        if "owut check" in cmd:
            return 0, CHECK
        if "owut install" in cmd:
            state.update(boot="b", ver="25.12.7")
        if "boot_id" in cmd:
            return 0, state["boot"] + ("\n" + state["ver"] if "RELEASE" in cmd else "")
        return 0, ""
    steps = []
    r = firmware.upgrade(site, "gw", None, None, tmp_path / "b", lambda n, t: steps.append(n), lambda t: None, run, lambda s: None)
    assert steps == firmware.STEPS and r["changed"] and (tmp_path / "b" / r["backup"]).stat().st_mode & 0o77 == 0
    waits, state["full"] = [], 2

    def busy(site, device, conf, cmd, seconds, out=None):
        if "owut download" in cmd and state["full"]:
            state["full"] -= 1
            return 1, "ERROR: Build failed with status 529 (--version-to 25.12.7)\nfirst suggestion is to wait"
        return run(site, device, conf, cmd, seconds, out)
    state.update(boot="c", ver="25.12.6")
    assert firmware.upgrade(site, "gw", None, None, tmp_path / "c", lambda n, t: None, lambda t: None, busy, waits.append)["changed"]
    assert waits[:2] == [60, 60]
    # a build that waits in the queue for longer than a call may take
    slow = iter([(124, "no answer in time")] * 2)
    asked = []

    def queue(site, device, conf, cmd, seconds, out=None):
        if "owut download" in cmd:
            asked.append(cmd)
            return next(slow, (0, ""))
        return run(site, device, conf, cmd, seconds, out)
    state.update(boot="d", ver="25.12.6")
    assert firmware.upgrade(site, "gw", None, None, tmp_path / "d", lambda n, t: None, lambda t: None, queue, lambda s: None)["changed"]
    assert len(asked) == 3 and asked[1].startswith("killall owut")
    clock = iter(range(0, 100000, 5000))
    with pytest.raises(RuntimeError, match="too busy"):
        state["full"] = 99
        state.update(boot="e", ver="25.12.6")
        firmware.upgrade(site, "gw", None, None, tmp_path / "e", lambda n, t: None, lambda t: None, busy, lambda s: None, lambda: next(clock))
    said = {"lcc-apply/open": "", "owut check": CHECK.replace("It is safe", "WARNING: It may")}
    bad = lambda *a, **k: next(((0, v) for k, v in said.items() if k in a[3]), None) or pytest.fail("went on")  # noqa: E731
    with pytest.raises(RuntimeError, match="Nothing was changed"):
        firmware.upgrade(site, "gw", None, None, tmp_path, lambda n, t: None, lambda t: None, bad)
    said["lcc-apply/open"] = "/etc/lcc-apply/open\n"
    with pytest.raises(RuntimeError, match="not finished yet"):
        firmware.upgrade(site, "gw", None, None, tmp_path, lambda n, t: None, lambda t: None, bad)
    with pytest.raises(ValueError):
        firmware.upgrade(site, "gw", "1; reboot", None, tmp_path, print, print, bad)


def test_demo_has_a_past(tmp_path):
    with TestClient(create_app(Config(tmp_path / "x", demo=True, monitor_interval=30))) as c:
        u = c.get("/api/sites/demo/usage?period=month").json()
        assert u["clients"] and u["top"] and c.get("/api/sites/demo/events").json()
        h = c.get("/api/sites/demo/clients/nas/history").json()
        assert h["hours"] and h["here"] and h["month"][0] > 0
        assert "gw" in c.get("/api/sites/demo/firmware").json()          # not "no collection of that name"
        assert c.post("/api/sites/demo/firmware/ask").json()["gw"]["new"] == "25.12.7"


def test_the_last_day_by_the_hour(tmp_path):
    with TestClient(create_app(Config(sites=tmp_path, demo=True, monitor_interval=0))) as c:
        name = c.get("/api/sites").json()[0]["id"]
        for days, n in ((1, 24), (7, 168)):
            got = c.get(f"/api/sites/{name}/lately?days={days}").json()
            assert got["n"] == len(got["down"]) == len(got["up"]) and got["n"] * got["step"] == n * 3600
            assert sum(got["down"]) >= sum(u["down"] for u in got["clients"].values()) > 0
            assert all(sum(u["by"]) == u["down"] + u["up"] for u in got["clients"].values())
            assert all(b is None or a <= b for l in got["gone"].values() for a, b in l)
