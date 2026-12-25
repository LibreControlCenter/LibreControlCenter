"""Rules of the firewall by who and where: a device of the VPN."""

import shutil
from pathlib import Path

import pytest

from lcc import doc as sitedoc
from lcc import older, wireguard
from lcc.advice import advice
from lcc.load import _rt, load_facts, load_site
from lcc.model import Site
from lcc.render import packages, render

DEMO = Path(__file__).parent.parent / "src" / "lcc" / "demo_site"
VPN = {"name": "vpn", "address": "192.168.90.1/24", "endpoint": "x.example.org", "private_key": wireguard.keypair()[0],
       "peers": [{"name": n, "host": h, "public_key": wireguard.keypair()[1]} for n, h in (("Phone", 2), ("Laptop", 3))]}


def raw(rules=(), groups=(), **more):
    s = load_site(DEMO).model_dump(mode="json", exclude_defaults=True)
    s["vpn"] = VPN
    s["firewall"]["rules"] = [*(s["firewall"].get("rules") or []), *rules]
    s["groups"] = [*(s.get("groups") or []), *groups]
    return s | more


def rule(**o):
    return {"id": "r1", "name": "R1", "src": "vpn", "dest": "lan", "proto": "tcp", "dest_port": 22, "target": "ACCEPT"} | o


def written(s):
    s = Site.model_validate(s)
    fw = next(f.content for f in render(s, "gw", load_facts(DEMO).get("gw")) if f.dest == "/etc/config/firewall")
    return fw.partition("config rule 'r1'")[2].partition("\nconfig ")[0]


def test_a_device_of_the_vpn_in_a_rule():
    r = written(raw([rule(src_ip=["@vpn:Phone"])]))
    assert "192.168.90.2" in r and "192.168.90.3" not in r


def test_in_a_group_with_a_client():
    name = load_site(DEMO).clients[0].name
    s = raw([rule(src="*", src_ip=["@mine"])], [{"name": "mine", "members": [name, "vpn:Laptop"]}])
    r = written(s)
    assert "192.168.90.3" in r and Site.model_validate(s).client_ip(name) in r
    assert advice(Site.model_validate(s)) == advice(load_site(DEMO))
    s["firewall"]["rules"][-1]["src"] = "lan"
    assert [a["id"] for a in advice(Site.model_validate(s)) if a["collection"] == "rules"] == ["r1"]


@pytest.mark.parametrize("change, why", [
    (dict(rules=[rule(src_ip=["@vpn:Nobody"])]), "names unknown client"),
    (dict(rules=[rule(src_mac=["@vpn:Phone"])]), "has no MAC address"),
    (dict(rules=[rule(src_mac=["@mine"])], groups=[{"name": "mine", "members": ["vpn:Phone"]}]), "has no MAC address"),
    (dict(rules=[rule(src="lan", src_ip=["@vpn:Phone"])]), "so src has to be vpn"),
    (dict(rules=[rule(src="lan", dest="wan", dest_ip="@vpn:Phone")]), "so dest has to be vpn"),
    (dict(groups=[{"name": "mine", "members": ["vpn:Nobody"]}]), "unknown client"),
    (dict(groups=[{"name": "vpn:x"}]), "is how a device of the VPN is called"),
    (dict(groups=[{"name": "mine", "members": ["vpn:Phone"]}], limits=[{"who": "@mine", "minutes": 5}]), "only rules of the firewall"),
    (dict(limits=[{"who": "@vpn:Phone", "minutes": 5}]), "only rules of the firewall"),
])
def test_what_would_not_work_is_refused(change, why):
    with pytest.raises(ValueError, match=why):
        Site.model_validate(raw(**change))


@pytest.fixture
def doc(tmp_path):
    shutil.copytree(DEMO, tmp_path / "s")
    d = _rt().load((tmp_path / "s" / "site.yml").read_text())
    sitedoc.apply(d, [{"op": "section", "section": "vpn", "value": VPN},
                      {"op": "put", "collection": "groups", "key": "mine", "value": {"name": "mine", "members": ["vpn:Phone", "vpn:Laptop"]}},
                      *({"op": "put", "collection": "rules", "key": i, "value": rule(id=i, src_ip=w)} for i, w in (("one", ["@vpn:Phone"]), ("two", ["@vpn:Phone", "@vpn:Laptop"]), ("own", "@vpn:Laptop")))])
    return d


def left(d):
    j = sitedoc.to_json(d)
    return ({r["id"]: r["src_ip"] for r in j["firewall"]["rules"] if r["id"] in ("one", "two", "own")},
            next(g["members"] for g in j["groups"] if g["name"] == "mine"))


def test_another_name_goes_along(doc):
    phone, laptop = VPN["peers"]
    sitedoc.set_section(doc, "vpn", VPN | {"peers": [phone, laptop | {"name": "Work"}]})
    assert left(doc) == ({"one": ["@vpn:Phone"], "two": ["@vpn:Phone", "@vpn:Work"], "own": "@vpn:Work"}, ["vpn:Phone", "vpn:Work"])


def test_who_is_gone_leaves_no_rights_behind(doc):
    sitedoc.set_section(doc, "vpn", VPN | {"peers": VPN["peers"][1:]})
    assert left(doc) == ({"two": ["@vpn:Laptop"], "own": "@vpn:Laptop"}, ["vpn:Laptop"])
    sitedoc.apply(doc, [{"op": "remove-vpn"}])
    assert left(doc) == ({}, [])


def test_an_older_version_does_not_know_them(doc):
    said = older.not_understood(sitedoc.to_json(doc), "0.6.0")
    assert {"rule one: a device of the VPN", "group mine: a device of the VPN"} <= set(said)


def by_name(**o):
    return {"id": "tv", "name": "TV", "src": "iot", "dest": "wan", "dest_name": ["example.org", "Video.Example.com"], "target": "ACCEPT"} | o


def config(s, name):
    s = Site.model_validate(s)
    return next((f.content for f in render(s, "gw", load_facts(DEMO).get("gw")) if f.dest == name), "")


def named(*rules):
    s = load_site(DEMO).model_dump(mode="json", exclude_defaults=True)
    s["firewall"]["rules"] += [r | {"src": s["networks"][0]["name"]} for r in rules]
    return s


def test_a_rule_by_the_names_of_websites():
    s = named(by_name(), by_name(id="also", name="Also", dest_name="cdn.example.org", family="ipv4"))
    fw = config(s, "/etc/config/firewall")
    six = fw.partition("config rule 'tv_V6'")[2].partition("\nconfig ")[0]
    assert "option ipset 'to_tv_6'" in six and "option family 'ipv6'" in six and "example" not in fw
    assert [n for n in ("to_tv_4", "to_tv_6", "to_also_4", "to_also_6") if f"config ipset '{n}'" in fw] == ["to_tv_4", "to_tv_6", "to_also_4"]
    # A name below another one's brings that one's sets along: dnsmasq takes the longest alone.
    dhcp = config(s, "/etc/config/dhcp")
    sets = {p.split("list domain '")[1].split("'")[0]: [x.split("'")[1] for x in p.splitlines() if "list name" in x] for p in dhcp.split("config ipset ")[1:]}
    assert sets == {"example.org": ["to_tv_4", "to_tv_6"], "video.example.com": ["to_tv_4", "to_tv_6"], "cdn.example.org": ["to_tv_4", "to_tv_6", "to_also_4"]}
    assert "ip6 daddr @to_tv_6 update @to_tv_6 { ip6 daddr }" in config(s, "/etc/lcc/names.nft")
    assert "nslookup" in config(s, "/etc/lcc/cut.sh") and "dnsmasq-full" in packages(Site.model_validate(s), "gateway")[0]


def test_nothing_of_it_without_names():
    s = load_site(DEMO).model_dump(mode="json", exclude_defaults=True)
    assert "config ipset 'to_" not in config(s, "/etc/config/dhcp") + config(s, "/etc/config/firewall") and "HUP" not in config(s, "/etc/lcc/cut.sh") and not config(s, "/etc/lcc/names.nft")


@pytest.mark.parametrize("change, why", [
    ({"target": "REJECT"}, "only for what is allowed"), ({"dest": None}, "needs dest"), ({"dest_ip": "192.0.2.1"}, "either names or dest_ip"), ({"dest_name": "no name"}, "not a host")])
def test_names_where_they_would_not_work(change, why):
    r = {k: v for k, v in (by_name() | change).items() if v is not None}
    with pytest.raises(ValueError, match=why):
        Site.model_validate(named(r))


def test_an_older_version_does_not_know_names():
    assert older.not_understood({"firewall": {"rules": [by_name()]}}, "0.6.0") == ["rule tv: the names of websites"]
