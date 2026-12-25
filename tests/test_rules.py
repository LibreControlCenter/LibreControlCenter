"""Rules of the firewall by who and where: a device of the VPN."""

import gzip
import ipaddress
import json
import shutil
import time
from pathlib import Path

import pytest

from lcc import doc as sitedoc
from lcc import apps, health, lists, older, signed_in, unused, wireguard
from lcc.advice import advice
from lcc.load import _rt, load_facts, load_site
from lcc.model import Site
from lcc.render import choices, dns_views, packages, reads, render
from lcc.store import Store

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
    said = older.not_understood(sitedoc.to_json(doc), "0.5.6")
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
    assert older.not_understood({"firewall": {"rules": [by_name()]}}, "0.5.6") == ["rule tv: the names of websites"]


# --- lists of addresses --------------------------------------------------------------------

EU = {"name": "eu", "countries": ["DE", "AT"]}


def listed(*rules, lists_=(EU,)):
    s = load_site(DEMO).model_dump(mode="json", exclude_defaults=True)
    s["firewall"]["rules"] += rules
    s["firewall"]["lists"] = [*lists_]
    return s


def test_a_rule_by_countries():
    net = load_site(DEMO).networks[0].name
    s = listed(rule(src="wan", dest=net, src_list="eu"), rule(id="r2", src=net, dest="wan", dest_list=["eu"], src_ip="@" + load_site(DEMO).clients[0].name))
    fw = config(s, "/etc/config/firewall")
    one = lambda i: fw.partition(f"config rule '{i}'")[2].partition("\nconfig ")[0]        # noqa: E731
    assert "option ipset 'list_eu_4 src'" in one("r1") and "option ipset 'list_eu_6 src'" in one("r1_V6") and "option ipset 'list_eu_4 dest'" in one("r2")
    assert not one("r2_V6") and "config ipset 'list_eu_6'" in fw and "src_list" not in fw           # a client is known by its IPv4 address
    assert config(s, "/etc/lcc/sets").splitlines()[1:] == ["eu"] and "sets.sh fill" in config(s, "/etc/lcc/cut.sh")
    s["firewall"]["rules"] = s["firewall"]["rules"][:-2]
    assert "list_eu" not in config(s, "/etc/config/firewall") and not config(s, "/etc/lcc/sets") and "sets.sh" not in config(s, "/etc/lcc/cut.sh")


def test_a_port_for_a_country_only():
    s = load_site(DEMO)
    d = listed()
    d["firewall"]["redirects"] = [*d["firewall"].get("redirects", []), {"id": "web", "name": "Web", "src": "wan", "src_dport": 443, "dest": s.networks[0].name, "dest_ip": "@" + s.clients[0].name, "proto": "tcp", "src_list": "eu", "target": "DNAT"}]
    got = config(d, "/etc/config/firewall").partition("config redirect 'web'")[2].partition("\nconfig ")[0]
    assert "option ipset 'list_eu_4 src'" in got and "option family 'ipv4'" in got


@pytest.mark.parametrize("change, why", [
    ({"rules": [rule(src="wan", dest=None, src_list="us")]}, "there is no list"), ({"rules": [rule(src_list="eu", dest_list="eu")]}, "can have one list"),
    ({"rules": [rule(src_list="eu", dest_name="example.org")]}, "either names or"), ({"rules": [rule(src_list="eu", ipset="x")]}, "can have one list"),
    ({"lists_": [EU, EU]}, "the same name"), ({"lists_": [{"name": "x"}]}, "an address or countries"), ({"lists_": [EU | {"url": "https://example.org/x"}]}, "an address or countries"),
    ({"lists_": [{"name": "x", "url": "http://example.org/x"}]}, "url"), ({"lists_": [{"name": "x", "countries": ["de"]}]}, "countries")])
def test_lists_that_would_not_work(change, why):
    s = listed(*[{k: v for k, v in r.items() if v is not None} | {"src": "wan"} for r in change.get("rules", [])], lists_=change.get("lists_", (EU,)))
    with pytest.raises(ValueError, match=why):
        Site.model_validate(s)


def test_a_list_that_is_used_stays():
    d = _rt().load("firewall: {rules: [{id: a, src: wan, src_list: eu}], lists: [{name: eu, countries: [DE]}, {name: us, countries: [US]}]}")
    sitedoc.remove(d, "lists", "us")
    with pytest.raises(ValueError, match="used by a"):
        sitedoc.remove(d, "lists", "eu")


def test_what_stands_in_a_list():
    assert lists.read("# x\n192.0.2.7\n198.51.100.0/24 ; SBL1\n\n2001:DB8::/32,x\n0.0.0.0/0\n::/0\nnothing\n203.0.113.9/24\n") == ["192.0.2.7/32", "198.51.100.0/24", "2001:db8::/32", "203.0.113.0/24"]


def test_nobody_in_here_is_on_a_list(tmp_path):
    there = {"DE": ["9.0.0.0/8", "10.0.0.0/8", "192.0.0.0/8", "2a00::/16"], "AT": ["9.9.9.0/24", "fd00::/8", "10.1.2.3/32"]}
    got = lists.Lists(tmp_path, there.__getitem__)
    s = Site.model_validate(listed(rule(src="wan", src_list="eu", dest=load_site(DEMO).networks[0].name)))
    x = s.firewall.used[0]
    assert got.of(s, x) == ("", b"", "") and got.state(s, {}) == [{"name": "eu", "at": 0, "why": "", "there": ""}]
    now = time.time()
    assert got.kept.renew("DE", now) and got.kept.renew("AT", now)
    digest, packed, why = got.of(s, x)
    nets = [ipaddress.ip_network(n) for n in gzip.decompress(packed).decode().split()]
    assert not why and len(digest) == 16 and ipaddress.ip_network("9.0.0.0/8") in nets and ipaddress.ip_network("9.9.9.0/24") not in nets
    inside = lambda a: any(ipaddress.ip_address(a) in n for n in nets)     # noqa: E731
    assert [inside(a) for a in ("9.9.9.9", "192.5.5.5", "2a00::1", "192.168.1.1", "10.1.2.3", "fd00::1", "192.168.10.1")] == [True, True, True, False, False, False, False]
    assert got.of(s, x)[0] == digest


def test_a_list_that_cannot_be_fetched_is_told(tmp_path):
    def get(what):
        raise RuntimeError("the server answers 500")
    got = lists.Lists(tmp_path, get)
    s = Site.model_validate(listed(rule(src="wan", src_list="eu", dest=load_site(DEMO).networks[0].name)))
    now = time.time()
    got.kept.renew("DE", now)
    up = {"system": {"uptime": 9999}}
    said = lambda there: [(d["ok"], d["why"]) for d in health.detectors(s, up | {"address_lists": there}, now) if d["id"] == "addresses:eu"]     # noqa: E731
    assert said(got.state(s, {})) == [(False, "the server answers 500")]
    assert said([{"name": "eu", "at": now, "why": "", "there": "ab"}]) == [(True, "")]
    assert said([{"name": "eu", "at": now, "why": "", "there": ""}]) == [(False, "it is not on the router yet")]
    # One that is there and was fetched the day before yesterday still counts.
    assert said([{"name": "eu", "at": now - 2 * 86400, "why": "the server answers 500", "there": "ab"}]) == [(True, "")]
    assert said([{"name": "eu", "at": now - 9 * 86400, "why": "the server answers 500", "there": "ab"}]) == [(False, "the server answers 500")]


# --- rules nobody uses ---------------------------------------------------------------------

def test_a_rule_nobody_uses(tmp_path):
    day, store = 86400, Store(tmp_path / "s.db")
    net = load_site(DEMO).networks[0].name
    s = Site.model_validate(listed(rule(id="old", name="Old", src=net), rule(id="busy", name="Busy", src=net), rule(id="no", name="No", src=net, target="REJECT"), rule(id="off", name="Off", src=net, enabled=0)))
    ours = lambda: sorted(a["id"] for a in unused.unused(s, store) if a["id"] in ("old", "busy", "no", "off"))         # noqa: E731
    count = lambda d, **n: unused.settle(s, store, dict.fromkeys(("Old", "Busy", "No", "Off"), 0) | n, 1000 * day + d * day)      # noqa: E731
    count(0, Old=3)
    for d in range(1, 90):
        count(d, Busy=d % 7)
    assert ours() == []
    count(90, Busy=0)
    assert ours() == ["old"] and "for 90 days" in next(a["text"] for a in unused.unused(s, store) if a["id"] == "old")
    # Days on which nobody asked the router say nothing.
    s2 = Site.model_validate(listed(rule(id="new", name="New", src=net)))
    unused.settle(s2, store, {"New": 0}, 1000 * day)
    unused.settle(s2, store, {"New": 0}, 1200 * day)
    assert not [a for a in unused.unused(s2, store) if a["id"] == "new"]


def test_another_rule_begins_anew(tmp_path):
    day, store = 86400, Store(tmp_path / "s.db")
    net = load_site(DEMO).networks[0].name
    one, two, called = (Site.model_validate(listed(rule(id="r", src=net) | x)) for x in ({}, {"dest_port": 23}, {"name": "Other"}))
    for d in range(95):
        unused.settle(one, store, {"R1": 0}, 1000 * day + d * day)
    left = lambda s: [a["id"] for a in unused.unused(s, store) if a["id"] == "r"]      # noqa: E731
    assert left(one) == left(called) == ["r"] and left(two) == []


# --- users ---------------------------------------------------------------------------------

def _net():
    return load_site(DEMO).networks[0].name


def test_a_rule_for_a_user():
    s = raw([rule(src=_net(), dest="wan", src_user=["anna", "ben"])])
    assert "option ipset 'who_r1'" in written(s) and "anna" not in written(s)
    fw = next(f.content for f in render(Site.model_validate(s), "gw", load_facts(DEMO).get("gw")) if f.dest == "/etc/config/firewall")
    one = fw.partition("config ipset 'who_r1'")[2].partition("\nconfig ")[0]
    assert "src_mac" in one and "'600'" in one
    assert older.not_understood(s, "0.5.6") and not older.not_understood(s, "0.7.0")


@pytest.mark.parametrize("change, why", [
    ({"target": "REJECT"}, "only for what is allowed"), ({"src": None}, "needs src"), ({"src_mac": ["02:00:00:00:00:01"]}, "either users or src_mac"),
    ({"dest_name": ["example.org"]}, "either"), ({"src_user": ["an na"]}, "not the name of a user"), ({"src_user": ["x }; flush ruleset"]}, "not the name of a user")])
def test_users_where_they_would_not_work(change, why):
    o = {k: v for k, v in (rule(src=_net(), dest="wan", src_user=["anna"]) | change).items() if v is not None}
    with pytest.raises(ValueError, match=why):
        Site.model_validate(raw([o]))


def test_who_is_signed_in():
    s = Site.model_validate(raw([rule(src=_net(), dest="wan", src_user=["anna"])]))
    a, b = "02:00:00:00:00:0a", "02:00:00:00:00:0b"
    seen = lambda **who: {"clients": [{"mac": m, **({"login": {"name": n, "kind": k}} if n else {})} for m, (n, k) in who.items()]}      # noqa: E731
    say = lambda there, *who: signed_in.told(s, {"clients": [x for w in who for x in seen(**{w[0]: w[1:]})["clients"]]}, there)      # noqa: E731
    assert say({}, (a, "anna", "login")) == ""                                     # not applied yet
    assert say({"r1": {}}, (a, "anna", "login"), (b, "ben", "login")) == f"flush set inet fw4 who_r1\nadd element inet fw4 who_r1 {{ {a} timeout 600s }}\n"
    assert say({"r1": {}}, (a, "anna", "certificate"))
    # A password somebody called anna, and the word of another server, are not her.
    assert say({"r1": {}}, (a, "anna", "password")) == say({"r1": {}}, (a, "anna", "external")) == ""
    assert say({"r1": {a: 400}}, (a, "anna", "login")) == ""
    assert "600s" in say({"r1": {a: 200}}, (a, "anna", "login"))
    # Seen without the login: out. Not seen: what is left of it.
    assert say({"r1": {a: 500}}, (a, None, None)) == say({"r1": {a: 500}}, (a, "ben", "login")) == "flush set inet fw4 who_r1\n"
    assert say({"r1": {a: 500}}) == ""
    assert f"{a} timeout 77s" in say({"r1": {a: 77}}, (b, "anna", "login"))


def test_a_rule_for_a_user_who_is_gone(tmp_path):
    s = Site.model_validate(raw([rule(src=_net(), dest="wan", src_user=["anna", "ben"])]))
    class Kept:
        def credentials(self):
            return [{"name": "anna", "kind": "login"}, {"name": "ben", "kind": "password"}]
    assert [x["text"] for x in signed_in.missing(s, Kept())] == ["The rule R1 names the user ben, and there is no such login."]


# --- apps and kinds of websites ------------------------------------------------------------

SERVICES = b"""{"blocked_services": [
 {"id": "clips", "name": "Clips", "group": "streaming", "rules": ["||clips.example^", "||www.clips.example^", "|cdn.example^", "||old.example", "||p16-*.example^", "||aws.example^$dnstype=~CNAME", "||clips^"]},
 {"id": "chat", "name": "Chat", "group": "messenger", "rules": ["||chat.example^$denyallow=wx.chat.example|other.example", "/_x._tcp.local/"]},
 {"id": "relay", "name": "Relay", "group": "privacy", "rules": ["||mask.example^$dnsrewrite=NXDOMAIN;;"]},
 {"id": "gone", "name": "Gone", "group": "gaming", "rules": ["||a-*.example^"]}], "groups": []}"""


def some(tmp_path, *special, **more):
    d = raw(**more)
    d["dns"] = (d.get("dns") or {}) | {"special": list(special)}
    got = apps.Apps(tmp_path, lambda w: apps.read(SERVICES) if w == apps.APPS else [f"{w.rpartition('/')[2].partition('-only')[0]}.list.example"])
    return Site.model_validate(d), got


def names_of(got, s, key):
    choice = choices(s)[key]
    for w in got.sources(choice):
        got.kept.renew(w, time.time())
    digest, packed, why = got.of(s, key, choice)
    return gzip.decompress(packed).decode().splitlines(), why


def test_adguards_list_as_dnsmasq_knows_it():
    x = {a["id"]: a for a in map(json.loads, apps.read(SERVICES))}
    assert x["clips"]["no"] == ["clips.example", "www.clips.example", "cdn.example", "old.example", "clips"] and "gone" not in x
    assert (x["chat"]["no"], x["chat"]["but"]) == (["chat.example"], ["wx.chat.example", "other.example"]) and x["relay"]["no"] == ["mask.example"]
    for wrong in (b"", b"[]", b'{"blocked_services": []}', b'{"blocked_services": [{"id": "x"}]}', b"<html>"):
        with pytest.raises(RuntimeError, match="no list of apps"):
            apps.read(wrong)


def test_what_a_group_does_not_get(tmp_path):
    who = load_site(DEMO).clients[0].name
    s, got = some(tmp_path, {"who": "@Kids", "apps": ["clips", "chat"], "categories": ["adult"], "blocked": ["Bad.example"], "allowed": ["ok.bad.example"]}, groups=[{"name": "Kids", "members": [who]}])
    (key,) = choices(s)
    lines, why = names_of(got, s, key)
    # The shortest name is enough, and the ways around are blocked with it.
    assert not why and {"local=/clips.example/", "local=/cdn.example/", "local=/bad.example/", "local=/nsfw.list.example/", "local=/doh-vpn-proxy-bypass.list.example/", "local=/use-application-dns.net/"} <= set(lines)
    assert "local=/www.clips.example/" not in lines and {"server=/wx.chat.example/#", "server=/ok.bad.example/#"} <= set(lines)
    out = {f.dest: f for f in render(s, "gw", load_facts(DEMO).get("gw"))}
    at = f"/tmp/lcc-apps/view_5301.{key}"
    assert f"view_5301 {at} {key}\n" in out["/etc/lcc/apps"].content and f"option confdir '{at}'" in out["/etc/config/dhcp"].content
    fw = out["/etc/config/firewall"].content
    tls = fw.partition("config rule 'dns_tls_of__kids_in_")[2].partition("\nconfig ")[0]
    assert "'853'" in tls and "REJECT" in tls and s.client(who).mac in tls and "DNS-of-Kids-in-" in fw
    assert "dhcp" in out["/etc/config/dhcp"].reload and out["/etc/lcc/apps"].reload == ["apps"]


def test_the_same_choice_is_sent_once_and_another_has_another_folder(tmp_path):
    a, b = (n.name for n in load_site(DEMO).networks[:2])
    s, _ = some(tmp_path, {"who": a, "apps": ["clips", "chat"]}, {"who": b, "apps": ["chat", "clips"]})
    assert len(choices(s)) == 1 and len(dns_views(s)) == 1
    s, _ = some(tmp_path, {"who": a, "apps": ["clips"]}, {"who": b, "apps": ["chat"]})
    assert len(choices(s)) == len(dns_views(s)) == 2 and len({d for d, _ in reads(s).values()}) == 2


def test_without_it_nothing_changes(tmp_path):
    s, _ = some(tmp_path)
    assert not choices(s) and not reads(s) and not [f.dest for f in render(s, "gw", load_facts(DEMO).get("gw")) if "apps" in f.dest]


def test_an_app_that_is_not_in_the_list_any_more(tmp_path):
    net = load_site(DEMO).networks[0].name
    s, got = some(tmp_path, {"who": net, "apps": ["clips", "myspace"]})
    (key,) = choices(s)
    lines, why = names_of(got, s, key)
    assert "local=/clips.example/" in lines and why == "there is no app myspace in the list any more"
    now, up = time.time(), {"system": {"uptime": 9999}}
    said = lambda there: [(d["id"], d["ok"], d["why"]) for d in health.detectors(s, up | {"app_lists": got.state(s, there)}, now) if d["id"].startswith("apps:")]     # noqa: E731
    assert said({}) == said({key: "ab"}) == [(f"apps:{net}", False, why)]
    s, got = some(tmp_path, {"who": net, "apps": ["clips"]})
    (key,) = choices(s)
    names_of(got, s, key)
    assert said({key: "ab"}) == [(f"apps:{net}", True, "")] and said({}) == [(f"apps:{net}", False, "it is not on the router yet")]


@pytest.mark.parametrize("special, why", [
    ({"allowed": ["x.example"]}, "nothing is blocked"), ({"apps": ["You Tube"]}, "pattern"), ({"categories": ["news"]}, "Input should be"),
    ({"blocked": ["a b"]}, "not a host"), ({"blocked": ["x/\nserver=/y"]}, "not a host")])
def test_what_cannot_be_blocked(tmp_path, special, why):
    with pytest.raises(ValueError, match=why):
        some(tmp_path, {"who": load_site(DEMO).networks[0].name} | special)


def test_an_app_that_goes_first(tmp_path):
    s, got = some(tmp_path, priority={"first": ["app:clips"], "last": ["app:chat"]}, rules=[rule(src="lan", dest="wan", dest_name=["example"])])
    if not s.ranked:
        s.gateway.wan.sqm = type(s.gateway.wan).model_fields["sqm"].annotation.__args__[0](download=50000, upload=20000)
    (key,) = choices(s)
    lines, _ = names_of(got, s, key)
    assert "nftset=/clips.example/4#inet#lcc#app_first_4,6#inet#lcc#app_first_6,4#inet#fw4#to_r1_4,6#inet#fw4#to_r1_6" in lines
    assert "nftset=/chat.example/4#inet#lcc#app_last_4,6#inet#lcc#app_last_6,4#inet#fw4#to_r1_4,6#inet#fw4#to_r1_6" in lines
    out = {f.dest: f.content for f in render(s, "gw", load_facts(DEMO).get("gw"))}
    cut = out["/etc/lcc/cut.sh"]
    assert "add set inet lcc app_first_4" in cut and "ip6 daddr @app_last_6 ct mark set" in cut and "dnsmasq-full" in packages(s, "gateway")[0]
    assert f"confdir '/tmp/lcc-apps/main.{key}'" in out["/etc/config/dhcp"] and "config dnsmasq 'main'" in out["/etc/config/dhcp"]


def test_an_older_version_does_not_know_apps():
    d = raw(priority={"first": ["app:clips"]})
    d["dns"] = {"special": [{"who": "lan", "apps": ["clips"], "categories": ["adult"]}]}
    assert len(older.not_understood(d, "0.5.6")) == 3 and not older.not_understood(d, "0.7.0")


def test_blocking_is_inherited_until_somebody_says_otherwise(tmp_path):
    """Its own setting for ads does not take a child out of what its group is not to reach. `open` does, and then nothing of it is left."""
    d = load_site(DEMO)
    net = d.networks[0].name
    one, two = [c for c in d.clients if c.network == net][:2]
    group = [{"name": "Kids", "members": [one.name, two.name]}]
    ads = {"enabled": True, "lists": ["https://x.example/l"]}
    s, _ = some(tmp_path, {"who": "@Kids", "apps": ["clips"]}, {"who": f"@{one.name}", "ads": False}, groups=group, ad_blocking=ads)
    (key,) = choices(s)
    assert [(v.ads, v.no) for v in dns_views(s)] == [(True, key), (False, key)]
    s, _ = some(tmp_path, {"who": net, "apps": ["clips"]}, {"who": f"@{one.name}", "open": True}, groups=group, ad_blocking=ads)
    assert [(v.ads, v.no) for v in dns_views(s)] == [(True, key)]
    fw = next(f.content for f in render(s, "gw", load_facts(DEMO).get("gw")) if f.dest == "/etc/config/firewall")
    part = lambda kind, name: fw.partition(f"config {kind} '{name}'")[2].partition("\nconfig ")[0]     # noqa: E731
    assert f"list src_mac '!{one.mac}'" in part("rule", f"dns_tls_of_{net}_in_{net}") and two.mac not in part("rule", f"dns_tls_of_{net}_in_{net}")
    mine = part("redirect", f"dns_of_{one.name}_in_{net}".replace("-", "_"))
    assert "option dest_port '53'" in mine and one.mac in mine
    with pytest.raises(ValueError, match="either open or"):
        some(tmp_path, {"who": net, "apps": ["clips"], "open": True})
