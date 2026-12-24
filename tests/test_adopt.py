"""Adoption: a device's own description → its site.yml entry."""

import shutil
from pathlib import Path

import pytest

from lcc import adopt
from lcc.load import _rt, dump_site, edit_site, load_facts, load_site
from lcc.render import render

DEMO = Path(__file__).parent.parent / "examples" / "demo"

# What a GL.iNet GL-MT6000 reports (OpenWrt filogic board.d/02_network:
# lan1..lan5 behind the switch, eth1 the WAN port).
MT6000 = {
    "board_json": {"model": {"id": "glinet,gl-mt6000"},
                   "network": {"lan": {"ports": ["lan1", "lan2", "lan3", "lan4", "lan5"]},
                               "wan": {"device": "eth1"}}},
    "netdevs": {"eth0": True, "eth1": True, "lan1": True, "lan2": True, "lan3": True,
                "lan4": True, "lan5": True, "br-lan": False, "lo": False},
}
# An x86 box / VM: board.json names two NICs, the rest only exist.
X86 = {
    "board_json": {"model": {"id": "qemu"},
                   "network": {"lan": {"device": "eth0"}, "wan": {"device": "eth1"}}},
    "netdevs": {"eth0": True, "eth1": True, "eth10": True, "eth2": True, "hwsim0": False},
}


@pytest.fixture
def site():
    return load_site(DEMO)


def test_gateway_defaults(site):
    e = adopt.propose(site, MT6000, "gw2", "gateway")
    assert e["hardware"] == "glinet,gl-mt6000" and e["address"] == "192.168.10.1"
    assert dict(e["ports"]) == {f"lan{i}": "lan" for i in range(1, 6)}   # no DSA conduit
    assert e["wan"]["port"] == "eth1"


def test_extra_nics_without_a_switch(site):
    lan, wan = adopt.ports(X86)
    assert (lan, wan) == (["eth0", "eth2", "eth10"], ["eth1"])


def test_board_ports_that_do_not_exist_are_dropped(site):
    facts = {"board_json": X86["board_json"], "netdevs": {"eth0": True}}
    assert adopt.ports(facts) == (["eth0"], [])
    with pytest.raises(ValueError, match="no WAN"):
        adopt.propose(site, facts, "gw2", "gateway")


def test_ap_is_a_trunk_on_every_port(site):
    e = adopt.propose(site, MT6000, "ap2", "ap", "192.168.10.3")
    assert set(e["ports"]) == {"lan1", "lan2", "lan3", "lan4", "lan5", "eth1"}
    assert dict(e["ports"]["eth1"]) == {"untagged": "lan", "tagged": ["things", "visitors"]}
    assert "&" not in dump_site({"devices": [e]})          # no YAML anchors


def test_adopted_ap_renders_like_the_hand_written_one(site, tmp_path):
    """ap-hall, adopted from what it reports, gives the same files."""
    copy = tmp_path / "demo"
    shutil.copytree(DEMO, copy)
    facts = load_facts(DEMO)["gw"]          # its radios, as the device found them
    radios = {"wireless": {
        "radio0": {".type": "wifi-device", "path": "platform/soc/18000000.wifi", "band": "2g"},
        "radio1": {".type": "wifi-device", "path": "platform/soc/18000000.wifi+1", "band": "5g"}}}
    ap_facts = {"uci": facts["uci"] | radios, "board_json": {"network": {"lan": {"device": "lan"}}},
                "netdevs": {"lan": True}}

    def swap(doc):
        doc["devices"][:] = [d for d in doc["devices"] if d["name"] != "ap-hall"]
        adopt.add(doc, adopt.propose(site, ap_facts, "ap-hall", "ap", "192.168.10.2"))
    new = edit_site(copy, swap)
    a = {f.dest: f.content for f in render(site, "ap-hall", ap_facts)}
    b = {f.dest: f.content for f in render(new, "ap-hall", ap_facts)}
    assert a == b


def test_duplicate_name_is_refused(site):
    doc = _rt().load((DEMO / "site.yml").read_text())
    with pytest.raises(ValueError, match="already"):
        adopt.add(doc, adopt.propose(site, MT6000, "gw", "gateway"))


def test_site_file_round_trips_unchanged(tmp_path):
    shutil.copytree(DEMO, tmp_path / "demo")
    before = (tmp_path / "demo" / "site.yml").read_text()
    edit_site(tmp_path / "demo", lambda doc: None)
    assert (tmp_path / "demo" / "site.yml").read_text() == before


def test_invalid_edit_writes_nothing(tmp_path):
    shutil.copytree(DEMO, tmp_path / "demo")
    before = (tmp_path / "demo" / "site.yml").read_text()

    def broken(doc):
        doc["devices"][1]["address"] = "10.99.0.1"          # outside the management network
    with pytest.raises(ValueError):
        edit_site(tmp_path / "demo", broken)
    assert (tmp_path / "demo" / "site.yml").read_text() == before


def _radio_facts(sections):
    return {"uci": {"wireless": {n: {".type": "wifi-device", **s} for n, s in sections.items()}}}


def test_radio_lcc_named_wins(site):
    from lcc.render import Ctx, radio_paths
    facts = _radio_facts({"radio_2g": {"path": "a", "band": "2g"}, "radio_5g": {"path": "b", "band": "5g"},
                          "radio2": {"path": "c", "band": "2g", "disabled": "1"}})
    c = Ctx(site, site.device("gw"), facts["uci"])
    assert radio_paths(c) == {"2g": "a", "5g": "b"}


def test_two_radios_on_one_band_is_an_error(site):
    from lcc.render import Ctx, radio_paths
    facts = _radio_facts({"radio0": {"path": "a", "band": "2g"}, "radio1": {"path": "b", "band": "5g"},
                          "radio2": {"path": "c", "band": "5g"}})
    with pytest.raises(ValueError, match="several radios report 5g"):
        radio_paths(Ctx(site, site.device("gw"), facts["uci"]))


@pytest.mark.parametrize("now, line", [
    ({"proto": "dhcp", "device": "eth1"}, {"port": "eth1"}),
    ({"proto": "static", "device": "eth1", "ipaddr": "198.51.100.7", "netmask": "255.255.255.248", "gateway": "198.51.100.1", "dns": "9.9.9.9 1.1.1.1"},
     {"port": "eth1", "proto": "static", "address": "198.51.100.7/29", "gateway": "198.51.100.1", "dns": ["9.9.9.9", "1.1.1.1"]}),
    ({"proto": "static", "device": "eth1", "ipaddr": ["198.51.100.7/29"], "gateway": "198.51.100.1"},
     {"port": "eth1", "proto": "static", "address": "198.51.100.7/29", "gateway": "198.51.100.1"}),
    ({"proto": "static", "device": "eth1", "ipaddr": "198.51.100.7"}, {"port": "eth1"}),            # half of it is none
    ({"proto": "pppoe", "device": "eth1.7", "username": "me@isp"}, {"port": "eth1", "vlan": 7}),
])
def test_the_line_it_has_is_taken_over(site, now, line):
    facts = MT6000 | {"uci": {"network": {"wan": now}}}
    assert dict(adopt.propose(site, facts, "gw2", "gateway")["wan"]) == line
    assert adopt.dials(facts) == now.get("username")
