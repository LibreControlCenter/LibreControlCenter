"""The configuration as text: what runs, what would be written, what differs,
and no password in any of it."""
import json
import re
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import lcc.actions
import lcc.server
from lcc import config
from lcc.load import load_facts, load_secrets, load_site
from lcc.render import render
from lcc.server import Config, create_app
from lcc.render import File
from lcc.transport import _write_facts
from test_features import root  # noqa: F401


def secrets(root):
    return [str(x) for v in load_secrets(root / "s" / "secrets.yml", None).values() for x in (v if isinstance(v, list) else [v])]


def test_dots_for_passwords():
    text = "config wifi-iface 'x'\n\toption ssid 'Pub'\n\toption key 'it'\\''s\nover two lines'\n\toption auth_secret \"abc\"\n\tlist password plain\n\toption wpa_psk_file '/var/run/x.psk'\n"
    out = config.mask("/etc/config/wireless", text, [])
    assert out == f"config wifi-iface 'x'\n\toption ssid 'Pub'\n\toption key '{config.DOTS}'\n\toption auth_secret '{config.DOTS}'\n\tlist password '{config.DOTS}'\n\toption wpa_psk_file '/var/run/x.psk'\n"
    # One of the site's own is found wherever it stands, however it is quoted.
    hidden = config.known({"a": "pa'ss\\word", "b": ["second-one"], "short": "1"})
    assert config.mask("/etc/x", "p='pa'\\''ss\\word' q=second-one n=1", hidden) == f"p='{config.DOTS}' q={config.DOTS} n=1"


def test_a_changed_password_is_seen_but_not_shown():
    old, new = "config a 'b'\n\toption key 'old-one'\n", "config a 'b'\n\toption key 'new-one'\n"
    d = config.difference(old, new, [], "/etc/config/wireless")
    assert [x[0] for x in d] == [" ", "-", "+"] and "one" not in json.dumps(d)


def test_only_on_the_device():
    f = File("/etc/lcc/x.conf", "a\nsecret=new\n", [], "0600", True)
    got = config.compare([f], {f.dest: "a\nsecret=nobody-knows-it\n"}, ["new"])[0]
    assert got["state"] == "changed" and "nobody-knows" not in json.dumps(got) and "new" not in got["after"]


def test_states():
    ours = [File("/etc/config/network", "a\n", ["network"]), File("/etc/config/sqm", "b\n", []), File("/etc/lcc/x", "c\n", [])]
    got = {f["path"]: f for f in config.compare(ours, {"/etc/config/network": "a\n", "/etc/config/sqm": "old\n", "/etc/config/luci": "l\n"}, [])}
    assert {k: v["state"] for k, v in got.items()} == {"/etc/config/network": "same", "/etc/config/sqm": "changed", "/etc/lcc/x": "new", "/etc/config/luci": "other"}
    assert "running" not in got["/etc/config/network"] and got["/etc/config/luci"]["running"] == "l\n" and "after" not in got["/etc/config/luci"]
    assert all("state" not in f for f in config.compare(ours, None, []))       # not reached


def test_reading_a_device(root, monkeypatch):
    site = load_site(root / "s")
    ours = {f.dest: f.content for f in render(site, "gw", load_facts(root / "s").get("gw"))}

    def shell(s, dev, cmd, seconds, ssh, **k):
        mark = cmd.split("printf '%s %s\\n' ")[1].split()[0]
        return "".join(f"{mark} {p}\n{t}\n" for p, t in {**ours, "/etc/config/network": "config old 'one'\n", "/etc/config/ddns": "config service 'x'\n\toption password 'not-ours'\n"}.items())
    monkeypatch.setattr(lcc.actions, "shell", shell)
    api = TestClient(create_app(Config(root, monitor_interval=0)))
    got = api.get("/api/sites/s/devices/gw/config").json()
    state = {f["path"]: f["state"] for f in got["files"]}
    assert state["/etc/config/network"] == "changed" and state["/etc/config/ddns"] == "other" and set(state.values()) == {"same", "changed", "other"}
    text = json.dumps(got)
    assert "not-ours" not in text and not [s for s in secrets(root) if len(s) > 3 and s in text]

    def silent(*a, **k):
        raise RuntimeError("gw did not answer in time")
    monkeypatch.setattr(lcc.actions, "shell", silent)
    got = api.get("/api/sites/s/devices/gw/config").json()
    assert "did not answer" in got["error"] and got["files"][0]["after"]
    assert api.get("/api/sites/s/devices/nobody/config").status_code == 404


def test_a_controller_that_never_met_the_device(root, monkeypatch):
    """The first apply came from somewhere else: nothing is known here about
    its radios. It is asked then, instead of the page saying what is missing."""
    facts = root / "s" / "facts"
    kept = {p.name: p.read_text() for p in facts.iterdir()}
    for p in facts.iterdir():
        p.unlink()
    asked = []

    def gather(site, names, where, ssh):
        asked.append(names)
        time.sleep(.2)
        for n, t in kept.items():
            (where / n).write_text(t)
        return SimpleNamespace(ok=True)
    monkeypatch.setattr(lcc.server, "gather_facts", gather)
    monkeypatch.setattr(lcc.actions, "shell", lambda *a, **k: "")
    api = TestClient(create_app(Config(root, monitor_interval=0)))
    with ThreadPoolExecutor() as pool:                     # two pages at the same time
        got = list(pool.map(lambda _: api.get("/api/sites/s/devices/gw/config"), range(2)))
    for r in (*got, api.get("/api/sites/s/devices/gw/config")):
        assert r.status_code == 200 and r.json()["files"], r.text
    assert asked == [["gw"]]
    # It does not answer: the page says that.
    for p in facts.iterdir():
        p.unlink()
    monkeypatch.setattr(lcc.server, "gather_facts", lambda *a: SimpleNamespace(ok=False))
    for what in ("config", "inside", "files"):         # each of them needs to know the radios
        r = api.get(f"/api/sites/s/devices/gw/{what}")
        assert r.status_code >= 400 and "does not answer" in r.json()["detail"]


def test_what_a_device_said_is_never_read_half(tmp_path):
    """Pages and the monitor read it at any moment, and several can write it."""
    (tmp_path / "facts").mkdir()
    said = {"uci": {}, "board": {"release": {"description": "x" * 200_000}}}
    write = lambda: _write_facts(tmp_path / "facts" / "gw.json", said)       # noqa: E731
    write()
    with ThreadPoolExecutor(4) as pool:
        writing = [pool.submit(lambda: [write() for _ in range(60)]) for _ in range(2)]
        while not all(w.done() for w in writing):
            assert load_facts(tmp_path) == {"gw": said}
        assert all(w.result() for w in writing)


def test_no_old_page_files_after_an_update(root):
    api = TestClient(create_app(Config(root, monitor_interval=0)))
    for path in ("/next/store.js", "/vendor/preact.module.js"):
        r = api.get(path)
        assert r.status_code == 200 and r.headers["cache-control"] == "no-cache" and r.headers["etag"]
        again = api.get(path, headers={"if-none-match": r.headers["etag"]})
        assert again.status_code == 304 and again.headers["cache-control"] == "no-cache"


def test_a_browser_that_never_asks_again_gets_the_new_page_too(root, tmp_path, monkeypatch):
    """Home Assistant's phone app went on with the files it had, 2026-12-23. So
    no file of a new version may have the address it had in the old one."""
    web = tmp_path / "lcc"
    shutil.copytree(Path(lcc.server.__file__).parent, web, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(lcc.server, "__file__", str(web / "server.py"))
    kept, seen = {}, []

    def visit():
        api = TestClient(create_app(Config(root, monitor_interval=0)))
        first = api.get("/next/")
        assert first.headers["cache-control"] == "no-store"
        todo, got = [f"/next/{x}" for x in re.findall(r'(?:src|href)="([^"]+)"', first.text)], {}
        while todo:
            at = todo.pop()
            if at in got:
                continue
            if at not in kept:
                r = api.get(at)
                assert r.status_code == 200 and "immutable" in r.headers["cache-control"], at
                kept[at] = r.text if at.endswith((".js", ".css")) else ""
            got[at] = kept[at]
            todo += [at.rsplit("/", 1)[0] + "/" + x for x in re.findall(r'from "\./([^"]+)"|url\(([^)]+)\)', got[at]) for x in x if x]
        seen.append(got)
        return "".join(got.values())
    assert "a word of the new one" not in visit() and len(seen[0]) > 40
    (web / "web/next/viz.js").write_text((web / "web/next/viz.js").read_text() + "// a word of the new one\n")
    assert "a word of the new one" in visit() and not set(seen[0]) & set(seen[1])


@pytest.fixture
def demo(root):
    with TestClient(create_app(Config(root, monitor_interval=0, demo=True))) as c:
        yield c


def test_simulated(demo, root):
    got = demo.get("/api/sites/s/devices/gw/config").json()
    assert {"/etc/config/luci", "/etc/config/network"} <= {f["path"] for f in got["files"]} and not [f for f in got["files"] if f.get("diff")]
    demo.post("/api/sites/s/changes", json={"ops": [{"op": "section", "section": "wake_on_lan", "value": True}, {"op": "section", "section": "dns", "value": {"domain": "cabin"}}], "message": "x"}).raise_for_status()
    changed = [f for f in demo.get("/api/sites/s/devices/gw/config").json()["files"] if f.get("diff")]
    assert "/etc/config/dhcp" in [f["path"] for f in changed] and any("cabin" in t for f in changed for s, t in f["diff"] if s == "+")
    src = demo.get("/api/sites/s/source").json()
    assert "domain: cabin" in src["text"] and not [s for s in secrets(root) if len(s) > 3 and s in src["text"]]
