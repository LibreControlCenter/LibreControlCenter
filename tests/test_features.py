"""VPN, ad blocking, own names, routes, any other OpenWrt option, and actions."""

import io
import json
import tarfile
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import lcc.actions
from lcc import wireguard
from lcc.load import edit_site, load_facts, load_site
from lcc.render import packages, render
from lcc.server import Config, create_app
from lcc.transport import RELOAD_ORDER, package

DEMO = Path(__file__).parent.parent / "src" / "lcc" / "demo_site"


@pytest.fixture
def root(tmp_path):
    root = tmp_path / "sites"
    shutil.copytree(DEMO, root / "s")
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t"]
    for a in (["init", "-q"], ["add", "."], ["commit", "-qm", "start"]):
        subprocess.run([*git, *a], check=True)
    return root


@pytest.fixture
def api(root):
    with TestClient(create_app(Config(root, monitor_interval=0))) as c:
        yield c


def files(root, device="gw", change=None):
    if change:
        edit_site(root / "s", change)
    s = load_site(root / "s")
    return {f.dest: f for f in render(s, device, load_facts(root / "s").get(device))}


def test_nothing_new_without_asking_for_it(root):
    f = files(root)
    assert "/etc/config/adblock-fast" not in f
    text = f["/etc/config/network"].content + f["/etc/config/dhcp"].content
    assert "wireguard" not in text and "serversfile" not in text and "config route" not in text
    assert not f["/etc/config/network"].secret


def test_wireguard_keys():
    private, public = wireguard.keypair()
    assert wireguard.public(private) == public
    # What `wg pubkey` answers on OpenWrt 25.12.6
    assert wireguard.public("dwdtCnMYpX08FsFyUbJmRd9ML5nrwJkqwXf7pR25LCo=") == "o9TRDOEv3nsAn6G/ubUlwP82n/r7PdaaD6h6zjWHzic="


def test_vpn_from_nothing_to_a_phone(api, root):
    api.post("/api/sites/s/vpn", json={"endpoint": "home.example.org"}).raise_for_status()
    r = api.post("/api/sites/s/vpn/peers", json={"name": "Anna's phone", "everything": False})
    assert r.status_code == 200, r.text
    conf = r.json()["config"]
    assert "Endpoint = home.example.org:51820" in conf and "192.168.10.0/24" in conf
    private = next(x.split(" = ")[1] for x in conf.splitlines() if x.startswith("PrivateKey"))
    s = load_site(root / "s")
    assert s.vpn.peers[0].public_key == wireguard.public(private)
    # The peer's private key is nowhere: not in the files, not in the history.
    log = subprocess.run(["git", "-C", str(root), "log", "-p"], capture_output=True, text=True, check=True).stdout
    assert private not in log and private not in (root / "s" / "secrets.yml").read_text()
    f = files(root)
    net, fw = f["/etc/config/network"], f["/etc/config/firewall"].content
    assert net.secret and "config wireguard_vpn 'vpn_Anna_s_phone'" in net.content and "192.168.90.2/32" in net.content
    assert "config zone 'vpn'" in fw and "option dest_port '51820'" in fw and "config forwarding 'vpn_lan'" in fw
    assert "wireguard-tools" in packages(s, "gateway")[0] and "wireguard-tools" not in packages(s, "ap")[0]
    assert api.get("/api/sites/s/devices/gw/files").json()[0]["content"] is None
    assert api.post("/api/sites/s/vpn/peers", json={"name": "Anna's phone"}).status_code == 422
    api.post("/api/sites/s/changes", json={"ops": [{"op": "remove-vpn"}]}).raise_for_status()
    assert "vpn" not in files(root)["/etc/config/firewall"].content


def test_ad_blocking_names_servers_and_routes(root):
    def change(doc):
        doc["ad_blocking"] = {"enabled": True, "lists": ["https://example.org/list.txt"], "allowed": ["Good.example"]}
        doc["dns"]["names"] = [{"name": "paper.home.example", "client": "printer"}, {"name": "old", "address": "10.0.0.9"}]
        doc["dns"]["servers"] = ["9.9.9.9"]
        doc["routes"] = [{"target": "10.50.0.0/16", "gateway": "192.168.10.20", "network": "lan"}]
    f = files(root, change=change)
    dhcp, net, ab = (f[f"/etc/config/{n}"].content for n in ("dhcp", "network", "adblock-fast"))
    assert "option ip '192.168.10.20'" in dhcp.split("name_paper_home_example")[1]
    assert "list server '9.9.9.9'" in dhcp and "option noresolv '1'" in dhcp and "serversfile" in dhcp
    assert "option target '10.50.0.0/16'" in net and "list allowed_domain 'good.example'" in ab
    assert "/etc/config/adblock-fast" not in files(root, "ap-hall")


@pytest.mark.parametrize("change, words", [
    (lambda d: d.update(routes=[{"target": "10.5.0.0/16", "gateway": "10.9.9.9", "network": "lan"}]), "not in lan"),
    (lambda d: d["dns"].update(names=[{"name": "x", "client": "nobody"}]), "unknown client"),
    (lambda d: d["dns"].update(names=[{"name": "x"}]), "a client or an address"),
    (lambda d: d.update(vpn={"address": "192.168.10.9/24", "endpoint": "x", "private_key": wireguard.keypair()[0]}), "overlaps lan"),
])
def test_what_cannot_be_is_refused(root, change, words):
    with pytest.raises(ValueError, match=words):
        edit_site(root / "s", change)


def test_any_option_at_all(root):
    def change(doc):
        doc["devices"][0]["extra"] = {
            "dhcp": [{"type": "dnsmasq", "options": {"cachesize": 5000, "nonegcache": None}},
                     {"type": "dhcp", "name": "lan", "options": {"force": 1}}],
            "firewall": [{"type": "rule", "name": "mine", "options": {"src": "lan", "target": "DROP"}}],
            "vnstat": [{"type": "vnstat", "options": {"interface": ["wan"]}}]}
    f = files(root, change=change)
    dhcp = f["/etc/config/dhcp"]
    assert "option cachesize '5000'" in dhcp.content and "nonegcache" not in dhcp.content and dhcp.secret
    assert dhcp.content.count("config dnsmasq") == 1 and "option force '1'" in dhcp.content
    assert "config rule 'mine'" in f["/etc/config/firewall"].content
    own = f["/etc/lcc/uci.d/vnstat"]          # not ours: single options, the rest stays
    assert own.reload == ["uci:vnstat"] and json.loads(own.content)[0]["options"]["interface"] == ["wan"]
    s = load_site(root / "s")
    with tarfile.open(fileobj=io.BytesIO(package(s, "gw", json.loads((DEMO / "facts/gw.json").read_text()), "x"))) as t:
        assert t.extractfile("order").read().decode().split() == [*RELOAD_ORDER, "uci:vnstat"]


def test_actions_are_a_fixed_list_with_checked_arguments(api, root, monkeypatch):
    ran = []
    monkeypatch.setattr(lcc.actions, "run", lambda s, d, a, args, ssh: ran.append(lcc.actions.command(s, d, a, args)[0]) or "ok")
    do = lambda a, d="gw", **args: api.post(f"/api/sites/s/devices/{d}/do/{a}", json=args)   # noqa: E731
    assert do("ping", host="openwrt.org").json() == {"output": "ok"}
    assert ran == ["ping -c 4 -W 2 openwrt.org 2>&1"]
    for bad in ("a; reboot", "$(reboot)", "-f", "", "a b"):
        assert do("ping", host=bad).status_code == 422
    assert do("kick", mac="02:00:00:00:00:10'").status_code == 422
    assert do("sh").status_code == 422 and do("ping", d="nope", host="a").status_code == 404
    assert do("lookup", d="ap-hall", host="a").status_code == 422
    assert "not set up" in do("wake", client="nas").json()["detail"]
    edit_site(root / "s", lambda d: d.update(wake_on_lan=True))
    do("wake", client="nas").raise_for_status()
    assert ran[-1] == "etherwake -b -i br-lan.10 02:00:00:00:00:10; echo sent"
    api.app.state.controller.store("s").here(1000, 30, [{"mac": "02:00:00:00:00:10", "network": "things"}])          # it sleeps in another one
    do("wake", client="nas").raise_for_status()
    assert ran[-1] == "etherwake -b -i br-lan.10 02:00:00:00:00:10; etherwake -b -i br-lan.20 02:00:00:00:00:10; echo sent"
    assert "etherwake" in packages(load_site(root / "s"), "gateway")[0]


def test_lists_only_where_fw4_takes_them(root):
    def rule(**kw):
        return lambda d: d["firewall"]["rules"].insert(0, {"id": "x", "src": "things", "dest": "wan", "target": "REJECT"} | kw)
    f = files(root, change=rule(weekdays=["mon", "tue"], start_time="22:00", stop_time="06:00"))
    assert "option weekdays 'mon tue'" in f["/etc/config/firewall"].content
    with pytest.raises(ValueError, match="one value"):
        edit_site(root / "s", lambda d: d["firewall"]["redirects"].append(
            {"id": "y", "src": "wan", "src_dport": [80, 443], "dest_ip": "@nas", "target": "DNAT"}))
    f = files(root, change=lambda d: d["firewall"]["redirects"].append(
        {"id": "y", "src": "wan", "src_dport": [80], "dest_ip": ["@nas"], "target": "DNAT"}))
    assert "option src_dport '80'" in f["/etc/config/firewall"].content and "option dest_ip '192.168.10.10'" in f["/etc/config/firewall"].content
