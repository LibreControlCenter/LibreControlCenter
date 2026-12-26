"""A network gets another address: nobody in it is left with one that leads nowhere."""

import shutil
import subprocess
import types
from pathlib import Path

import pytest

from lcc import credentials, people, state
from lcc.load import _rt, dump_site, load_site
from lcc.server import Config, Result, create_app

DEMO = Path(__file__).parent.parent / "examples" / "demo"


def moved(tmp_path, change):
    """The demo's site after `change`, and what it was before."""
    d = tmp_path / "demo"
    shutil.copytree(DEMO, d)
    was = _rt().load((d / "site.yml").read_text())
    doc = _rt().load((d / "site.yml").read_text())
    change({n["name"]: n for n in doc["networks"]})
    (d / "site.yml").write_text(dump_site(doc))
    return was, load_site(d)


@pytest.mark.parametrize("change, nets", [
    (lambda n: None, set()),
    (lambda n: n["visitors"].update(address="172.20.5.1/24"), {"visitors"}),
    (lambda n: n["visitors"].update(address="192.168.30.1/23"), {"visitors"}),
    (lambda n: n["visitors"].update(title="Friends"), set())])
def test_which_networks_have_another_address(tmp_path, change, nets):
    assert people.readdressed(*moved(tmp_path, change)) == nets


def test_a_new_network_and_a_new_name_are_no_new_address(tmp_path):
    was, site = moved(tmp_path, lambda n: None)
    was["networks"] = [n for n in was["networks"] if n["name"] != "things"]
    next(n for n in was["networks"] if n["name"] == "visitors")["name"] = "guests"
    assert people.readdressed(was, site) == set()
    assert people.readdressed(None, site) == set()


def test_who_is_on_the_wifi_joins_again_and_a_cable_is_named(tmp_path, monkeypatch):
    was, site = moved(tmp_path, lambda n: n["visitors"].update(address="172.20.5.1/24"))
    air, cable, other = "02:c1:00:00:00:03", "02:00:00:00:00:77", "02:c1:00:00:00:01"
    clients = [{"mac": air, "network": "visitors", "via": {"device": "gw", "ssid": "x"}},
               {"mac": cable, "network": "visitors", "hostname": "printer", "via": {"device": "gw", "port": "lan3"}},
               {"mac": other, "network": "lan", "via": {"device": "gw", "ssid": "y"}}]
    sent, told = {}, []
    monkeypatch.setattr(people.actions, "shell", lambda s, dev, cmd, *a: sent.update({dev: cmd}) or "sent")
    ctl = types.SimpleNamespace(cfg=types.SimpleNamespace(ssh=None), monitor=types.SimpleNamespace(live=lambda *a: {"clients": clients}),
                                store=lambda n: types.SimpleNamespace(event=lambda *a, **k: told.append(a)))
    said = people.fetch_again(ctl, "demo", was, site)
    assert set(sent) == {d.name for d in site.devices if not d.is_switch}
    assert all(air in c and cable not in c and other not in c and '"ban_time":0' in c for c in sent.values())
    assert len(told) == 1 and told[0][1].endswith(": printer") and "1 on the Wi-Fi" in said
    sent.clear()
    assert people.fetch_again(ctl, "demo", _rt().load((tmp_path / "demo" / "site.yml").read_text()), site) == "" and not sent


@pytest.mark.parametrize("ok", [True, False])
def test_an_apply_looks_at_what_was_on_the_router_before(tmp_path, monkeypatch, ok):
    root = tmp_path / "sites"
    shutil.copytree(DEMO, root / "demo")
    git = lambda *a: subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True)      # noqa: E731
    git("init", "-q")
    git("add", ".")
    git("commit", "-qm", "start")
    ctl = create_app(Config(root, data=tmp_path / "data", monitor_interval=0)).state.controller
    d = root / "demo"
    ctl.mark_applied(d, ["gw"], state.head(d))
    doc = _rt().load((d / "site.yml").read_text())
    next(n for n in doc["networks"] if n["name"] == "visitors")["address"] = "172.20.5.1/24"
    (d / "site.yml").write_text(dump_site(doc))
    git("commit", "-qam", "moved")
    seen = []
    monkeypatch.setattr(credentials, "applied", lambda *a: {})
    monkeypatch.setattr(people, "fetch_again", lambda c, name, was, site: seen.append(people.readdressed(was, site)) or "asked\n")
    job = types.SimpleNamespace(log="", error=None, devices=["gw"], site="demo")
    errors = {} if ok else {"gw": "The old settings are back."}
    ctl._pushed(job, d, load_site(d), Result(ok, {"gw": {"write": ["/etc/config/network"], "reload": []}}, {"gw": 1}, "", errors), state.head(d), "anna")
    assert seen == ([{"visitors"}] if ok else []) and ("asked" in job.log) is ok
