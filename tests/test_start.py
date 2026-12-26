"""A site from nothing: on the page, over the API and with `lcc new`."""
import subprocess

import pytest
from fastapi.testclient import TestClient

from lcc import start
from lcc.cli import main
from lcc.load import load_site
from lcc.server import Config, create_app
from lcc.transport import Ssh

NEW = {"id": "office", "title": "Head office", "password": "correct horse", "address": "10.7.0.1/24", "country": "DE", "zonename": "Europe/Berlin",
       "timezone": "CET-1CEST,M3.5.0,M10.5.0/3", "ssid": "Office"}


@pytest.fixture
def key(tmp_path):
    f = tmp_path / "id"
    subprocess.run(["ssh-keygen", "-qt", "ed25519", "-N", "", "-f", str(f)], check=True)
    return f


def test_a_site_can_be_anywhere(tmp_path, key):
    """There were thirteen time zones to pick from, and whoever said no country got Germany's channels."""
    root = tmp_path / "sites"
    root.mkdir()
    with TestClient(create_app(Config(root, monitor_interval=0, ssh=Ssh(str(key))))) as api:
        zones = api.get("/api/zones").json()
        assert zones["Europe/Berlin"] == NEW["timezone"] and zones["America/Sao_Paulo"] == "<-03>3" and zones["UTC"] == "UTC" and len(zones) > 300
        r = api.post("/api/sites", json={k: v for k, v in NEW.items() if k != "country"})
        assert r.status_code >= 400 and "a Wi-Fi needs the country it is in" in r.text
        assert api.post("/api/sites", json={k: v for k, v in NEW.items() if k not in ("country", "ssid")}).status_code == 201


def log(root):
    return subprocess.run(["git", "-C", str(root), "log", "--format=%an %s"], capture_output=True, text=True).stdout.splitlines()


def test_the_first_site_of_an_empty_folder(tmp_path, key):
    root = tmp_path / "sites"
    root.mkdir()
    with TestClient(create_app(Config(root, monitor_interval=0, ssh=Ssh(str(key))))) as api:
        assert api.get("/api/sites").json() == []
        r = api.post("/api/sites", json=NEW)
        assert r.status_code == 201, r.text
        got = r.json()
        assert got["ssid"] == "Office" and len(got["key"]) == 19 and not got["read"] and got["wan"] == "wan"
        assert [(s["id"], s["name"]) for s in api.get("/api/sites").json()] == [("office", "Head office")]
        doc = api.get("/api/sites/office").json()
        assert doc["networks"][0]["address"] == "10.7.0.1/24" and doc["devices"][0]["ports"]["lan1"] == "lan"
        assert got["key"] not in api.get("/api/sites/office/files/site.yml").text and "correct horse" not in str(doc)
        assert (root / "office/secrets.yml").stat().st_mode & 0o77 == 0
        assert log(root) == ["local New site Head office"]
        # The same name again, and names that are none.
        assert "already" in api.post("/api/sites", json=NEW).text
        for bad in ({"id": "../x"}, {"id": ""}, {"id": "Office"}, {"password": "short"}, {"address": "10.7.0.0/24"}, {"address": "x"},
                    {"country": "Germany"}, {"host": "-oProxyCommand=x"}, {"surprise": 1}):
            r = api.post("/api/sites", json=NEW | {"id": "other"} | bad)
            assert r.status_code == 422, (bad, r.text)
        assert api.post("/api/sites", json=NEW | {"id": "other", "key": "short"}).status_code == 422
        assert sorted(p.name for p in root.iterdir() if p.name != ".git") == ["office"]      # nothing half made stays
        # And it is a site like any other from here on.
        assert api.put("/api/sites/office/clients/printer", json={"mac": "02:00:00:00:00:01", "host": 9, "network": "lan"}).status_code == 200


def test_without_a_key_for_the_devices_there_is_none(tmp_path):
    (tmp_path / "sites").mkdir()
    with TestClient(create_app(Config(tmp_path / "sites", monitor_interval=0))) as api:
        assert "--ssh-key" in api.post("/api/sites", json=NEW).text


def test_a_router_that_does_not_answer(tmp_path, key):
    (tmp_path / "sites").mkdir()
    with TestClient(create_app(Config(tmp_path / "sites", monitor_interval=0, ssh=Ssh(str(key))))) as api:
        r = api.post("/api/sites", json=NEW | {"host": "127.0.0.1", "port": 1})
        assert r.status_code == 422 and "answers there" in r.text
        assert api.get("/api/sites").json() == []


def test_what_the_router_says_about_itself(monkeypatch, tmp_path, key):
    """Its own ports and bands, and not those most routers have."""
    facts = {"board_json": {"model": {"id": "acme,box"}, "network": {"lan": {"ports": ["p1", "p2"]}, "wan": {"device": "eth1"}}},
             "netdevs": {"eth0": True, "eth1": True, "p1": True, "p2": True},
             "uci": {"wireless": {"radio0": {".type": "wifi-device", "band": "5g", "htmode": "HE160"}}}}
    monkeypatch.setattr(start, "read_fresh", lambda *a, **k: (facts, ""))
    (tmp_path / "sites").mkdir()
    with TestClient(create_app(Config(tmp_path / "sites", monitor_interval=0, ssh=Ssh(str(key))))) as api:
        got = api.post("/api/sites", json=NEW | {"host": "192.168.1.1"}).json()
        assert got["read"], got
        site = load_site(tmp_path / "sites/office", None)
        assert got["ports"] == list(site.devices[0].ports) == ["p1", "p2"] and got["wan"] == "eth1"
        assert site.wifi.wlans[0].bands == ["5g"] and site.wifi.radios["5g"].htmode == "HE160"


def test_on_the_command_line(tmp_path, key, monkeypatch, capsys):
    import io
    args = ["new", str(tmp_path / "sites"), "office", "--ssh-key", str(key), "--wifi", "Office", "--country", "DE", "--zone", "Europe/Berlin", "--password-stdin"]
    monkeypatch.setattr("sys.stdin", io.StringIO("correct horse\n"))
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "Wi-Fi Office: " in out and "lcc bootstrap" in out and "correct horse" not in out
    site = load_site(tmp_path / "sites/office", None)
    assert site.system.timezone.startswith("CET-1CEST") and log(tmp_path / "sites")[0].endswith("New site office")
    monkeypatch.setattr("sys.stdin", io.StringIO("correct horse\n"))
    assert main(args) == 1 and "already" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO("correct horse\n"))
    assert main([*args[:2], "other", *args[3:-3], "--zone", "../../etc/passwd", "--password-stdin"]) == 1


def test_somebody_with_one_site_makes_none(tmp_path, key):
    from lcc import access
    (tmp_path / "sites").mkdir()
    assert access.ROUTES["POST /api/sites"] == access.CONTROLLER


def test_a_router_that_comes_later_brings_its_own_ports(monkeypatch, tmp_path, key):
    """Prepared without it: what was set at a port stays at the one in its place."""
    from types import SimpleNamespace

    from lcc import server
    (tmp_path / "sites").mkdir()
    with TestClient(create_app(Config(tmp_path / "sites", monitor_interval=0, ssh=Ssh(str(key))))) as api:
        api.post("/api/sites", json=NEW)
        d = {k: v for k, v in api.get("/api/sites/office").json()["devices"][0].items() if k != "name"}
        assert api.put("/api/sites/office/networks/things", json={"vlan": 20, "address": "10.7.20.1/24"}).status_code == 200
        assert api.put("/api/sites/office/devices/router", json=d | {"ports": {"lan1": "lan", "lan2": "things", "lan3": "lan"}}).status_code == 200
        facts = {"board_json": {"model": {"id": "acme,box"}, "network": {"lan": {"ports": [f"p{i}" for i in range(1, 6)]}, "wan": {"device": "eth1"}}},
                 "netdevs": {n: True for n in ("p1", "p2", "p3", "p4", "p5", "eth1")}}
        seen = []
        monkeypatch.setattr(server, "read_fresh", lambda *a: (seen.append("read"), (facts, ""))[1])
        monkeypatch.setattr(server, "bootstrap", lambda site, *a: (seen.append(list(site.devices[0].ports)), SimpleNamespace(ok=True, log=""))[1])
        for _ in range(2):              # again, after a failure: it is read once only
            job = api.post("/api/sites/office/bootstrap", json={"device": "router"}).json()["id"]
            while (j := api.get(f"/api/jobs/{job}?log=1").json())["state"] == "running":
                pass
            assert j["state"] == "ok", j
        now = api.get("/api/sites/office").json()["devices"][0]
        assert now["ports"] == {"p1": "lan", "p2": "things", "p3": "lan", "p4": "lan", "p5": "lan"} and now["wan"]["port"] == "eth1" and now["hardware"] == "acme,box"
        assert seen == ["read", list(now["ports"]), list(now["ports"])]


def test_why_a_setup_did_not_work():
    from lcc.transport import _said
    assert _said("""TASK [x] ***
ok: [router]
fatal: [router]: FAILED! => 
    changed: false
    failed_when_result: true
    msg: 'Unable to create local directories b''/home/lcc/.ansible/cp'': [Errno 13] Permission
        denied'

PLAY RECAP ***
""") == "Unable to create local directories b'/home/lcc/.ansible/cp': [Errno 13] Permission denied"
    assert _said("fatal: [r]: UNREACHABLE! => \n    changed: false\n    msg: 'Connection timed out'\n    unreachable: true\n") == "Connection timed out"
    assert _said("[ERROR]: The role 'x' was not found in: /a\nOrigin: b\n") == "The role 'x' was not found in: /a"
    assert _said("") == "the setup did not work"


def test_a_setup_that_failed_says_so_in_words(monkeypatch, tmp_path):
    from lcc import transport
    site = load_site(__import__("pathlib").Path(__file__).parent.parent / "examples/demo")
    monkeypatch.setattr(transport, "_ssh", lambda *a, **k: (0, "ssh-ed25519 " + "A" * 68, ""))
    monkeypatch.setattr(transport, "_single", lambda *a: (4, "fatal: [gw]: FAILED! => \n    msg: No room\n"))
    r = transport.bootstrap(site, "gw", "192.168.1.1")
    assert not r.ok and r.errors == {"gw": "No room"}
