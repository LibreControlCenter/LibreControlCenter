"""A device calls itself what it likes, a neighbour's Wi-Fi as well, and in the log
stands what somebody sent. On every page that is text and nothing else."""

import json
import re
import shutil
import subprocess
import urllib.error
import urllib.request

import pytest

pytest.importorskip("playwright.sync_api")
from lcc import demo  # noqa: E402
from lcc.server import Config, create_app  # noqa: E402
from test_next import DEMO, PAGES, Phone, browser  # noqa: E402,F401
from test_ui import serve  # noqa: E402

MARK = """'"><img data-made src=x onerror=window.made=1><b data-made>"""
NEW = "02:66:66:66:66:01"
LOOK = """() => ({ made: window.made || 0, there: document.querySelectorAll("[data-made]").length,
  read: document.body.innerText.includes("data-made") || [...document.querySelectorAll("input, textarea")].some((e) => e.value.includes("data-made")) })"""


@pytest.fixture
def evil(tmp_path, browser, monkeypatch):  # noqa: F811
    root = tmp_path / "sites"
    shutil.copytree(DEMO, root / "demo")
    f = root / "demo" / "site.yml"
    f.write_text(re.sub(r"(?m)^title: .*$", f"title: {json.dumps(MARK)}", f.read_text()))
    for args in (["init", "-q"], ["add", "."], ["-c", f"user.name={MARK}".replace("<", "").replace(">", ""), "-c", "user.email=t@t", "commit", "-qm", MARK]):
        subprocess.run(["git", "-C", str(root), *args], check=True)
    snap = demo.Live._snap

    def said(self, site, name):
        s = snap(self, site, name)
        for x in s["leases"]:
            x["name"] = MARK
        if s["leases"]:
            s["leases"].append({"mac": NEW, "ip": "192.168.30.99", "name": MARK, "expires": 0})
            s["neighbours"].append({"mac": NEW, "ip": "192.168.30.99", "device": "br-lan.30"})
        for w in s["wifi"]:
            for x in w["stations"]:
                x["user"] = MARK
        s["interfaces"] = s["interfaces"] | {MARK: {"up": True, "device": "br-lan"}}
        s["log"] = {"last": 3, "missed": 0, "lines": [[s["time"] - 5, 4, f"dropbear[1]: Bad password attempt for '{MARK}' from 192.168.30.99:4000"],
                                                       [s["time"] - 4, 6, f"dnsmasq-dhcp[1]: DHCPACK(br-lan.30) 192.168.30.99 {NEW} {MARK}"], [s["time"] - 3, 3, f"{MARK}[2]: {MARK}"]]}
        return s
    monkeypatch.setattr(demo.Live, "_snap", said)
    call = demo.Live.__call__

    def with_log(self, site, name):
        got = call(self, site, name)
        got["programs"][MARK] = {"memory": 9e9, "ticks": 5, "count": 1}
        return got
    monkeypatch.setattr(demo.Live, "__call__", with_log)
    app = create_app(Config(root, monitor_interval=2, demo=True))
    store = app.state.controller.store("demo")
    with serve(app) as base:
        for kind in ("applied", "attack", "login", "air", "dhcp", "joined"):
            store.event(kind, f"{MARK} {kind}", "bad", MARK, None)
        ops = [{"op": "put", "collection": "clients", "key": "evil", "value": {"mac": NEW, "network": "visitors", "host": 99, "title": MARK, "note": MARK}},
               {"op": "put", "collection": "groups", "key": "evils", "value": {"members": ["evil"]}}]
        ask = urllib.request.Request(f"{base}api/sites/demo/changes", json.dumps({"message": MARK, "ops": ops}).encode(), {"content-type": "application/json"}, method="POST")
        try:
            urllib.request.urlopen(ask)
        except urllib.error.HTTPError as e:
            raise AssertionError(e.read()) from None
        context = browser.new_context(viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True)
        p = Phone(context.new_page(), base)
        yield p
        context.close()


def test_a_name_is_text_wherever_it_stands(evil):
    evil.open("#/map")
    seen = []
    for where in [*PAGES, "#/devices/evil", f"#/devices?add-device:{NEW}", "#/devices?week", "#/devices?groups", "#/hardware/gw", "#/settings?paper", "#/settings?report", "#/config/gw?running", "#/config/gw?source"]:
        evil.page.evaluate("h => { location.hash = h; }", where)
        evil.wait(500)
        for x in [evil.page, *evil.page.frames[1:]]:
            got = x.evaluate(LOOK)
            assert not got["made"] and not got["there"], (where, got)
            if got["read"]:
                seen.append(where)
    # It did stand on most of them, or this has looked at nothing.
    assert len(set(seen)) >= 8, seen
    assert not evil.errors


def test_the_papers_as_well(evil):
    for path in ("paper", "findings/report", "report"):
        with urllib.request.urlopen(f"{evil.base}api/sites/demo/{path}") as r:
            text = r.read().decode()
        assert "<img data-made" not in (json.loads(text).get("html", "") if text.startswith("{") else text), path
