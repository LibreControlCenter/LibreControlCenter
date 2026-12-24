"""Several changes in one commit, and what hangs on a name when it changes."""

import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lcc import demo
from lcc.load import load_facts, load_site
from lcc.render import render
from lcc.server import Config, create_app

DEMO = Path(__file__).parent.parent / "src" / "lcc" / "demo_site"


@pytest.fixture
def folder(tmp_path):
    root = tmp_path / "sites"
    shutil.copytree(DEMO, root / "s")
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "start"], check=True)
    return root


@pytest.fixture
def api(folder):
    with TestClient(create_app(Config(folder, monitor_interval=0))) as c:
        yield c


def change(api, *ops, message="Test"):
    return api.post("/api/sites/s/changes", json={"message": message, "ops": list(ops)})


def files(folder, device="gw"):
    s = load_site(folder / "s")
    return {f.dest: f.content for f in render(s, device, load_facts(folder / "s").get(device))}


def commits(folder):
    return subprocess.run(["git", "-C", str(folder), "log", "--format=%s"], capture_output=True,
                          text=True, check=True).stdout.splitlines()


def test_moving_the_management_network_needs_both_halves(api, folder):
    nets = {n["name"]: n for n in api.get("/api/sites/s/networks").json()}
    devs = {d["name"]: d for d in api.get("/api/sites/s/devices").json()}
    net = {"op": "put", "collection": "networks", "key": "lan",
           "value": nets["lan"] | {"address": "10.9.8.1/24"}}
    assert change(api, net).status_code == 422                 # the gateway is still at the old address
    assert commits(folder) == ["start"]
    r = change(api, net, *({"op": "put", "collection": "devices", "key": n, "value": devs[n] | {"address": a}}
                           for n, a in (("gw", "10.9.8.1"), ("ap-hall", "10.9.8.2"))), message="Move lan")
    assert r.status_code == 200, r.text
    assert commits(folder) == ["Move lan", "start"]
    assert load_site(folder / "s").client_ip("printer") == "10.9.8.20"


def test_rename_a_client_follows_into_the_rules(api, folder):
    change(api, {"op": "rename", "collection": "clients", "key": "printer", "to": "laser"}).raise_for_status()
    change(api, {"op": "rename", "collection": "clients", "key": "nas", "to": "server"}).raise_for_status()
    rules = {r["id"]: r for r in api.get("/api/sites/s/rules").json()}
    assert rules["visitors_print"]["dest_ip"] == ["@laser"]
    assert api.get("/api/sites/s").json()["integrations"]["homeassistant"]["client"] == "server"
    r = change(api, {"op": "rename", "collection": "clients", "key": "laser", "to": "server"})
    assert r.status_code == 422 and "taken" in r.json()["detail"]


def test_rename_a_network_everywhere(api, folder):
    before = files(folder)
    change(api, {"op": "rename", "collection": "networks", "key": "lan", "to": "staff"},
           {"op": "rename", "collection": "networks", "key": "things", "to": "iot"}).raise_for_status()
    s = load_site(folder / "s")
    assert s.management_network == "staff" and s.mdns_reflector == ["staff", "iot"]
    assert s.device("gw").ports["lan3"].tagged == ["iot", "visitors"] and s.device("gw").ports["lan2"].untagged == "iot"
    after = files(folder)
    text = "\n".join(c for k, c in after.items() if k in ("/etc/config/network", "/etc/config/firewall", "/etc/config/dhcp"))
    # 'lan' is the DNS domain too, and that stays
    assert "'things'" not in text and "interface 'lan'" not in text and "src 'lan'" not in text
    assert "interface 'staff'" in text and "192.168.20.1" in text
    assert before.keys() == after.keys()


def test_removing_a_client_takes_its_rules_along(api, folder):
    change(api, {"op": "remove", "collection": "clients", "key": "printer"}).raise_for_status()
    assert "visitors_print" not in {r["id"] for r in api.get("/api/sites/s/rules").json()}


def test_a_used_network_stays_an_empty_one_goes(api, folder):
    r = change(api, {"op": "remove", "collection": "networks", "key": "things"})
    assert r.status_code == 422 and "thermostat" in r.json()["detail"]
    change(api, {"op": "remove", "collection": "clients", "key": "thermostat"},
           {"op": "remove", "collection": "wlans", "key": "things"},
           {"op": "remove", "collection": "networks", "key": "things"}).raise_for_status()
    s = load_site(folder / "s")
    assert [n.name for n in s.networks] == ["lan", "visitors"]
    assert not s.integrations.homeassistant.counters and s.mdns_reflector == ["lan"]
    assert "things" not in "".join(files(folder).values())


@pytest.mark.parametrize("op", [{"op": "nope"}, {}, {"op": "put", "collection": "networks"}])
def test_bad_changes_are_refused(api, folder, op):
    assert change(api, op).status_code == 422
    assert commits(folder) == ["start"]


def test_demo_mode_simulates_any_site_in_the_folder(folder, monkeypatch):
    monkeypatch.setattr(demo, "DELAY", 0)
    text = (folder / "s" / "site.yml").read_text()
    (folder / "s" / "site.yml").write_text(text.replace("name: demo\n", "name: other\n", 1))
    with TestClient(create_app(Config(folder, demo=True, monitor_interval=30))) as c:
        m = c.app.state.controller.monitor
        m.poll_site("s")
        m.poll_site("s")
        live = c.get("/api/sites/s/live").json()
    assert live["wan"]["up"] and live["devices"]["ap-hall"]["reachable"]
    assert {x["name"] for x in live["clients"] if x["known"]} <= {"nas", "printer", "thermostat"}
    assert any(not x["known"] for x in live["clients"])
