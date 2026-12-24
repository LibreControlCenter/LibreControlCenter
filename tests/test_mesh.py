"""Devices linked by radio: what they are told, and how the link changes
without cutting off the ones behind it."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from box import box as boxes

import lcc
from lcc import bundle, doc as sitedoc, mesh, state, transport
from lcc.load import edit_site, load_site
from lcc.render import packages, render
from lcc.transport import Ssh, push, resume

DEMO = Path(__file__).parent.parent / "examples" / "demo"
FACTS = {p.stem: json.loads(p.read_text()) for p in (Path(lcc.__file__).parent / "demo_site/facts").glob("*.json")}
KEY = "a-key-nobody-has-to-type"


def site_with(folder, key=KEY, **more):
    def change(doc):
        doc["apply"] = {"deadman_seconds": 25, "confirm_seconds": 5}
        if key:
            doc["wifi"]["mesh"] = {"key": key, **more}
        else:
            doc["wifi"].pop("mesh", None)
    if not folder.exists():
        shutil.copytree(DEMO, folder)
    return edit_site(folder, change)


def text(site, device, dest):
    return next(f.content for f in render(site, device, FACTS.get(device)) if f.dest == dest)


def test_what_they_are_told(tmp_path):
    site = site_with(tmp_path / "demo")
    for dev, prio in (("gw", 4096), ("ap-hall", 32768)):
        w, n = text(site, dev, "/etc/config/wireless"), text(site, dev, "/etc/config/network")
        part = w[w.index("config wifi-iface 'mesh'"):].split("\nconfig ")[0]
        assert "mode 'mesh'" in part and "device 'radio_5g'" in part and f"key '{KEY}'" in part and "encryption 'sae'" in part
        assert site.name not in re.search(r"mesh_id '(.*)'", part).group(1)
        assert n.count("list ports 'mesh0:t'") == len(site.networks) and "list ports 'mesh0'" in n
        assert "option stp '1'" in n and f"option priority '{prio}'" in n
        assert "wpad-mbedtls" in packages(site, site.device(dev).role)[0]
    site = site_with(tmp_path / "demo", key=None)
    assert "mesh" not in text(site, "gw", "/etc/config/wireless") + text(site, "gw", "/etc/config/network")


@pytest.mark.parametrize("change, words", [
    (lambda d: d["wifi"]["radios"]["5g"].update(channel="auto"), "fixed channel"),
    (lambda d: d["wifi"]["radios"]["5g"].update(channel=100), "radar"),
    (lambda d: d["wifi"]["mesh"].update(band="6g"), "no radio for 6g"),
    (lambda d: d["wifi"]["mesh"].update(devices=["nobody"]), "unknown device"),
    (lambda d: d["devices"][1].update(radio_settings={"5g": {"channel": 149}}), "like the others"),
    (lambda d: d["devices"][1].update(radio_settings={"5g": {"off": True}}), "has to be on"),
])
def test_what_would_part_them(tmp_path, change, words):
    site_with(tmp_path / "demo")
    with pytest.raises(ValueError, match=words):
        edit_site(tmp_path / "demo", change)


def test_a_device_that_goes(tmp_path):
    site_with(tmp_path / "demo", devices=["gw", "ap-hall"])
    edit_site(tmp_path / "demo", lambda d: sitedoc.remove(d, "devices", "ap-hall"))
    assert load_site(tmp_path / "demo", None).wifi.mesh is None


def test_who_has_to_change_at_once(tmp_path):
    d = tmp_path / "sites" / "demo"
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path / "sites"), "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True)   # noqa: E731
    (tmp_path / "sites").mkdir()
    git("init", "-q", "-b", "main")

    def stand(site, applied=()):
        git("add", ".")
        git("commit", "-qm", "x", "--allow-empty")
        if applied:
            state.record(d, list(applied), state.head(d))
        return site
    names = ["gw", "ap-hall"]
    stand(site_with(d, key=None), names)
    assert mesh.together(stand(site_with(d)), d, names, None) == []          # there is only the cable so far
    state.record(d, names, state.head(d))
    assert mesh.together(load_site(d, None), d, names, None) == []
    new = stand(site_with(d, key=KEY + "2"))
    assert mesh.together(new, d, names, None) == names
    with pytest.raises(ValueError, match="ap-hall has to get it in the same moment"):
        mesh.together(new, d, ["gw"], None)
    assert mesh.together(stand(site_with(d, key=None)), d, names, None) == names


# --- with the devices' own system -------------------------------------------------------

needs = pytest.mark.skipif(not boxes.ready(), reason="needs bwrap and the router's system: python -m tests.box.box")


def linked(b):
    w = b.read("etc/config/wireless") if b.path("etc/config/wireless") else ""
    return re.findall(r"option (?:key 'a-key.*'|mesh_id .*)|config wifi-device 'radio_5g'[^#]*?option channel '\d+'", w)


@pytest.fixture
def home(monkeypatch, tmp_path):
    """A router, and an access point that only answers while the router has the same link."""
    b = {"gw": boxes.Running(), "ap": boxes.Running()}
    b["cable"] = True

    def ssh(host, port, args, cmd, given=None, seconds=20):
        ap = host == "192.168.10.2"
        if ap and not b["cable"] and linked(b["gw"]) != linked(b["ap"]):
            raise transport.Unreachable("no route to host")
        got = b["ap" if ap else "gw"].ask(cmd, given, seconds)
        if got is None:
            raise transport.Unreachable("no route to host")
        return got
    monkeypatch.setattr(transport, "_ssh", ssh)
    monkeypatch.setattr(transport, "packages_of", lambda site, role: ([], []))
    real = bundle.script
    monkeypatch.setattr(bundle, "script", lambda n: "#!/bin/sh\n[ ! -e /etc/breaks ]\n" if n == "lcc-reload" else real(n))
    site = site_with(tmp_path / "demo")
    r = push(site, ["gw", "ap-hall"], FACTS, Ssh(), False)
    assert r.ok, r.log
    b["cable"] = False
    b["folder"] = tmp_path / "demo"
    yield b
    b["gw"].close()
    b["ap"].close()


def change(home, together=("gw", "ap-hall")):
    site = site_with(home["folder"], key="a-key-that-is-new-now")
    return push(site, ["gw", "ap-hall"], FACTS, Ssh(), False, together=list(together), ident="abc")


@needs
def test_a_new_key_for_all_of_them(home):
    assert linked(home["gw"]) == linked(home["ap"]) != []
    r = change(home)
    assert r.ok, r.log
    assert "a-key-that-is-new-now" in home["ap"].read("etc/config/wireless") and linked(home["gw"]) == linked(home["ap"])
    assert all(home[x].path("etc/lcc-apply/kept") for x in ("gw", "ap"))


@needs
def test_one_after_the_other_would_part_them(home):
    """What the whole thing is for."""
    r = change(home, together=())
    assert not r.ok and "ap-hall" in r.errors and linked(home["gw"]) != linked(home["ap"])


@needs
def test_it_does_not_work_for_one_of_them(home):
    was = linked(home["gw"])
    home["ap"].ask("touch /etc/breaks")
    r = change(home)
    assert not r.ok and set(r.errors) == {"gw", "ap-hall"} and ("did not work on ap-hall" in r.errors["gw"]
                                                                or "The old settings are back" in r.errors["gw"]), r.log       # or its own time was up first
    assert linked(home["gw"]) == linked(home["ap"]) == was


@needs
def test_one_of_them_is_off(home):
    was, home["ap"].down = linked(home["gw"]), True
    r = change(home)
    assert set(r.errors) == {"gw", "ap-hall"} and linked(home["gw"]) == was

    def ask(name):
        if name == "ap-hall":
            raise transport.Unreachable("no route to host")
        return FACTS.get(name)
    site = site_with(home["folder"], key="a-key-that-is-new-now")
    r = push(site, ["gw", "ap-hall"], ask, Ssh(), False, together=["gw", "ap-hall"])
    assert "Nothing was changed" in r.errors["gw"] and "ap-hall does not answer" in r.errors["gw"] and linked(home["gw"]) == was


@needs
def test_the_controller_is_stopped_while_they_wait(home):
    site = site_with(home["folder"], key="a-key-that-is-new-now")
    for n in ("gw", "ap-hall"):
        rc, said, _ = transport.remote(site, n, Ssh(), transport.SEND % "start", transport.package(site, n, FACTS.get(n), "abc", hold=True), 90)
        assert rc == 0, said
    r = resume(site, ["gw", "ap-hall"], Ssh(), "abc", together=["gw", "ap-hall"])
    assert r.ok and linked(home["gw"]) == linked(home["ap"]) and "a-key-that-is-new-now" in home["gw"].read("etc/config/wireless"), r.log
