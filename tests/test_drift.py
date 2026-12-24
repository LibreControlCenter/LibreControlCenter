"""Somebody changes a device past the controller, weak passwords, and what a
browser is told."""

import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from lcc import drift
from lcc.advice import advice, easy
from lcc.load import load_site
from lcc.server import Config, create_app
from lcc.transport import Result



@pytest.fixture
def api(tmp_path):
    cfg = Config(sites=tmp_path / "sites", demo=True, monitor_interval=0)
    with TestClient(create_app(cfg), client=("127.0.0.1", 1)) as c:
        c.ctl = c.app.state.controller
        yield c


def told(api, kind):
    return [e for e in api.ctl.store("demo").events(50) if e["kind"] == kind]


def test_changed_past_us_is_said_once(api):
    ctl = api.ctl
    site = load_site(ctl.site_dir("demo"))
    gw = site.gateway.name
    assert drift.look(ctl, "demo", site, gw) == []             # nothing to compare with yet
    assert drift.look(ctl, "demo", site, gw) == []
    files = ctl.sim.files["demo", gw]
    f = files["/etc/config/firewall"]
    files["/etc/config/firewall"] = (f[0] + "\nconfig rule 'mine'\n", *f[1:])
    assert drift.look(ctl, "demo", site, gw) == ["/etc/config/firewall"]
    assert drift.look(ctl, "demo", site, gw) == []
    (e,) = told(api, "outside")
    assert e["level"] == "bad" and gw in e["text"] and "firewall" in e["text"]


def test_what_a_switch_does_is_no_change(tmp_path):
    """The command itself, on made-up files."""
    etc = tmp_path / "etc/config"
    etc.mkdir(parents=True)
    wifi, other = etc / "wireless", etc / "network"
    wifi.write_text("config wifi-iface 'guest'\n\toption ssid 'Guest'\n\toption disabled '1'\n")
    other.write_text("config interface 'lan'\n")
    (etc / "network.apk-new").write_text("x")

    def out(switched):
        cmd = drift.command(["/etc/passwd"], switched).replace("/etc/", f"{tmp_path}/etc/")
        lines = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, check=True).stdout.splitlines()
        assert lines[-1] == "done" and len(lines) == 3 and all(len(x.split()[0]) == 64 for x in lines[:-1])
        return lines
    on = out(True), out(False)
    wifi.write_text(wifi.read_text().replace("'1'", "'0'"))
    assert out(True) == on[0] and out(False) != on[1]
    wifi.write_text(wifi.read_text().replace("Guest'", "Other'"))
    assert out(True) != on[0]


def test_after_an_apply_it_is_as_we_left_it(api, monkeypatch):
    ctl = api.ctl
    site = load_site(ctl.site_dir("demo"))
    a, b = [d.name for d in site.devices][:2]
    now = {a: {"/etc/config/network": "1"}, b: {"/etc/config/network": "1"}}
    monkeypatch.setattr(drift, "read", lambda ctl, name, site, device: dict(now[device]))
    for d in (a, b):
        drift.look(ctl, "demo", site, d)
    now[a] = now[b] = {"/etc/config/network": "2"}
    job = type("Job", (), {"devices": [a, b], "site": "demo", "log": "", "error": None})()
    ctl._pushed(job, ctl.site_dir("demo"), site, _result({b: "gone"}), None, "me")
    end = time.time() + 5
    while time.time() < end and not ctl.store("demo").note(f"drift:{a}"):
        time.sleep(.02)
    assert drift.look(ctl, "demo", site, a) == [] and drift.look(ctl, "demo", site, b) == []
    now[a] = {"/etc/config/network": "3"}
    assert drift.look(ctl, "demo", site, a) == ["/etc/config/network"]


def _result(errors):
    r = Result.__new__(Result)
    r.__dict__.update(log="", errors=errors, plans={}, changed={}, ok=not errors)
    return r


@pytest.mark.parametrize("key, why", [
    ("12345678", "digits"), ("0176 1234567".replace(" ", ""), "digits"), ("aaaaaaaabbbb", "few"), ("Home-Guest2026", "name"), ("password123!", "common"),
    ("Sommer24", "shorter"), ("willkommen", "common"), ("k7mp-3xqd-9wne-v4ts", None), ("correct horse battery staple", None), ("ab" * 32, None)])
def test_easy_to_guess(key, why):
    got = easy(key, "Home-Guest", "demo")
    assert (got is None) if why is None else why in got


def test_weak_wifi_is_said_and_not_refused(api):
    site = load_site(api.ctl.site_dir("demo"))
    w = next(w for w in site.wifi.wlans if not w.enterprise and w.key)
    weak = w.model_copy(update={"encryption": "psk-mixed", "key": "sommer24"})
    got = advice(site.model_copy(update={"wifi": site.wifi.model_copy(update={"wlans": [weak]})}))
    assert [x["what"] for x in got] == ["encryption", "key"] and not any("sommer24" in x["text"] for x in got)
    r = api.get("/api/sites/demo/advice")
    assert r.status_code == 200 and all(x["id"] and x["text"] for x in r.json())


def test_guessing_at_the_page_is_told(api):
    api.ctl.accounts.put("anna", rights={"*": "everything"}, password="a long enough password")
    for i in range(7):
        api.post("/api/login", json={"name": f"x{i}", "password": "wrong"})
    end = time.time() + 5
    while time.time() < end and not told(api, "login"):
        time.sleep(.05)
    time.sleep(.2)
    assert len(told(api, "login")) == 1


def test_a_browser_is_told_what_to_keep_away(api):
    for path in ("/", "/next/", "/next/app.js", "/api/sites"):
        h = api.get(path).headers
        assert "frame-ancestors 'self'" in h["content-security-policy"] and h["x-content-type-options"] == "nosniff", path
        assert "'unsafe-inline'" not in h["content-security-policy"].split("script-src")[1].split(";")[0]
    assert api.get("/api/sites").headers["cache-control"] == "no-store"
    assert api.get("/next/app.js").headers["cache-control"] == "no-cache"
