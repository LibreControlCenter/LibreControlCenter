"""Demo mode: the made-up site with simulated devices, and nothing dialled."""

import time

import pytest
from fastapi.testclient import TestClient

import lcc.monitor
import lcc.server
from lcc import demo
from lcc.server import Config, create_app


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(demo, "DELAY", 0)

    def dialled(*a, **k):
        raise AssertionError("demo mode reached for a device")
    for f in ("gather_facts", "push", "bootstrap", "read_fresh"):
        monkeypatch.setattr(lcc.server, f, dialled)
    monkeypatch.setattr(lcc.monitor, "ssh_poll", dialled)
    app = create_app(Config(tmp_path / "sites", demo=True, monitor_interval=30))
    with TestClient(app) as c:
        c.app = app
        yield c


def done(api, job):
    for _ in range(100):
        j = api.get(f"/api/jobs/{job['id']}").json()
        if j["state"] != "running":
            return j
        time.sleep(0.02)
    raise AssertionError("job did not finish")


def test_starts_applied_with_nothing_pending(api):
    assert [s["id"] for s in api.get("/api/sites").json()] == ["demo"]
    st = api.get("/api/sites/demo/status").json()
    assert {d["name"]: d["current"] for d in st["devices"]} == {"gw": True, "ap-hall": True}
    plan = done(api, api.post("/api/sites/demo/plan", json={}).json())
    assert plan["state"] == "ok"
    assert all(p["write"] == [] for p in plan["result"].values())


def test_edit_plan_apply(api):
    wlan = api.get("/api/sites/demo/wlans").json()[0]
    api.put(f"/api/sites/demo/wlans/{wlan['id']}", json=wlan | {"ssid": "Demo-Neu"}).raise_for_status()
    plan = done(api, api.post("/api/sites/demo/plan", json={}).json())
    assert "/etc/config/wireless" in plan["result"]["ap-hall"]["write"]
    assert "wireless" in plan["result"]["ap-hall"]["reload"]
    assert not api.get("/api/sites/demo/status").json()["devices"][1]["current"]

    applied = done(api, api.post("/api/sites/demo/apply", json={}).json())
    assert applied["state"] == "ok"
    assert all(d["current"] for d in api.get("/api/sites/demo/status").json()["devices"])
    again = done(api, api.post("/api/sites/demo/plan", json={}).json())
    assert all(p["write"] == [] for p in again["result"].values())


def test_restart_keeps_edits_and_what_the_devices_have(api, tmp_path):
    wlan = api.get("/api/sites/demo/wlans").json()[0]
    api.put(f"/api/sites/demo/wlans/{wlan['id']}", json=wlan | {"ssid": "Demo-Neu"}).raise_for_status()
    with TestClient(create_app(Config(tmp_path / "sites", demo=True, monitor_interval=0))) as c:
        assert c.get("/api/sites/demo/wlans").json()[0]["ssid"] == "Demo-Neu"
        plan = done(c, c.post("/api/sites/demo/plan", json={}).json())
        assert "/etc/config/wireless" in plan["result"]["ap-hall"]["write"]


def test_real_device_actions_are_refused(api):
    r = api.post("/api/sites/demo/adopt", json={"device": "ap-2", "role": "ap", "address": "192.168.10.3"})
    assert r.status_code == 422 and "demo" in r.json()["detail"]
    assert api.post("/api/sites/demo/facts", json={}).status_code == 422


def test_live_view_is_simulated(api):
    m = api.app.state.controller.monitor
    m.poll_site("demo")
    time.sleep(0.05)
    m.poll_site("demo")
    live = api.get("/api/sites/demo/live").json()
    assert live["wan"]["reachable"] and live["wan"]["down_bps"] > 0
    clients = {c["mac"]: c for c in live["clients"]}
    assert clients["02:c1:00:00:00:01"]["via"]["device"] == "ap-hall"
    assert live["rules"]["things_drop_wan"] >= 142
    assert len(live["history"]) > 60


def test_rates_do_not_depend_on_the_poll_interval():
    site = demo.load_site(demo.resources.files("lcc").joinpath("demo_site"))
    live = demo.Live()
    a = live(site, "gw")
    live.last["gw"] -= 30          # as if the next poll came 30 s later
    b = live(site, "gw")
    mbit = (b["netdevs"]["wan"]["rx"] - a["netdevs"]["wan"]["rx"]) * 8 / 30 / 1e6
    assert 15 < mbit < 60
