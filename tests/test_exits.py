"""The way out through a VPN provider."""
import re

import pytest

from lcc import checks, exits, wireguard
from lcc.load import edit_site, load_secrets, load_site
from lcc.monitor import _ways
from test_features import api, files, root  # noqa: F401
from test_links import section

KEYS = {k: wireguard.keypair() for k in "ab"}
FILE = f"""[Interface]
# Device: Happy Fox
PrivateKey = {KEYS['a'][0]}
Address = 10.64.7.9/32,fc00:bbbb::7:9/128
DNS = 10.64.0.1, fc00::1
PostUp = rm -rf /

[Peer]
PublicKey = {KEYS['b'][1]}
AllowedIPs = 0.0.0.0/0,::0/0
Endpoint = 185.65.134.66:51820
"""


def exit_(**more):
    return {"name": "sweden", "addresses": ["10.64.7.9/32"], "private_key": KEYS["a"][0], "public_key": KEYS["b"][1],
            "endpoint": "185.65.134.66", "dns": ["10.64.0.1"], **more}


def of(root, *entries, **more):
    def change(d):
        d["exits"] = [dict(e) for e in entries]
        for k, v in more.items():
            d[k] = v
    return files(root, change=change)


def macs(root, *names):
    s = load_site(root / "s")
    return {m for n in names for m in s.client(n).all_macs}


def marks(cut):
    """{address or interface: number of the way, or None for straight out}"""
    out = {}
    for line in cut.splitlines():
        if line.startswith("add rule inet lcc ways"):
            i = re.search(r"mark set 0x(\w+)", line)
            for k in re.findall(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|br-lan\.\d+", line):
                out.setdefault(k, int(i[1], 16) >> 16 if i else None)
    return out


def test_nothing_without_it(root):
    f = files(root)
    cut = f["/etc/lcc/cut.sh"].content
    assert "add chain inet lcc ways" not in cut and "mark" not in cut and "rule" not in f["/etc/config/network"].content.replace("config rule", "rule ") .split("wireguard")[0][:0]
    assert "config rule" not in f["/etc/config/network"].content


def test_out_and_no_other_way(root):
    f = of(root, exit_(who=["things"]))
    net = f["/etc/config/network"]
    assert net.secret
    e, peer = section(net.content, "interface", "sweden"), section(net.content, "wireguard_sweden", "sweden_provider")
    assert e["ip4table"] == e["ip6table"] == "501" and e["nohostroute"] == "1" and peer["allowed_ips"] == ["0.0.0.0/0"] and peer["route_allowed_ips"] == "1"
    for kind, six in (("rule", ""), ("rule6", "6")):
        home, out, shut = (section(net.content, kind, f"sweden{six}_{n}") for n in ("home", "out", "shut"))
        assert home["mark"] == out["mark"] == shut["mark"] == "0x10000/0xff0000"
        assert int(home["priority"]) < int(out["priority"]) < int(shut["priority"]) < 32766
        assert home["suppress_prefixlength"] == "0" and out["lookup"] == "501" and shut["action"] == "prohibit"


def test_what_is_said_about_the_internet_holds_there_too(root):
    f = of(root, exit_(who=["things"]), limits=[{"who": "@nas", "minutes": 60, "down_kbit": 5000}])
    cut = f["/etc/lcc/cut.sh"].content
    assert "wan='{ \"eth0\", \"sweden\" }'" in cut or re.search(r"wan='\{ .*\"sweden\" \}'", cut)
    assert "sweden" in section(f["/etc/config/firewall"].content, "zone", "wan")["network"]
    assert "sweden" in section(f["/etc/config/banip"].content, "banip", "global")["ban_dev"]
    lock = [x for x in cut.splitlines() if x.endswith("drop") and "0xff0000" in x]
    assert len(lock) == 1 and "sweden" not in lock[0]


def test_a_clients_own_way_then_its_groups_then_its_networks(root):
    s = load_site(root / "s")
    c = next(c for c in s.clients if c.network == "things")
    edit_site(root / "s", lambda d: d["clients"].append({"name": "washer", "network": "things", "host": 77, "mac": "02:00:00:00:00:77"}))
    other = load_site(root / "s").client("washer")
    vlan = s.network("things").vlan
    two = exit_(name="japan", dns=["10.64.0.1"], who=[f"@{c.name}"])
    m = marks(of(root, exit_(who=["things"], without=[f"@{other.name}"]), two)["/etc/lcc/cut.sh"].content)
    assert m[f"br-lan.{vlan}"] == 1 and all(m[a] == 2 for a in c.all_macs) and all(m[a] is None for a in other.all_macs)
    s = load_site(root / "s")
    assert s.exit_of(s.client(c.name)).name == "japan" and s.exit_of(s.client(other.name)) is None


def test_names_are_asked_there(root):
    """Of two providers with the same DNS address each gets its own questions."""
    s = load_site(root / "s")
    a, b = [c.name for c in s.clients if c.network == "lan"][:2]
    f = of(root, exit_(who=["@" + a]), exit_(name="japan", who=["@" + b, "things"]))
    dhcp, fw, cut = (f[n].content for n in ("/etc/config/dhcp", "/etc/config/firewall", "/etc/lcc/cut.sh"))
    asked = re.findall(r"list server '(198\.18\.53\.\d+)'", dhcp)
    assert sorted(set(asked)) == ["198.18.53.1", "198.18.53.3"]
    assert "ip daddr 198.18.53.3 meta mark set 0x20000" in cut and "ip daddr 198.18.53.3 dnat ip to 10.64.0.1" in cut
    names = re.findall(r"config redirect '(dns_out.*?)'", fw)
    assert len(names) == 3
    port = {n: section(fw, "redirect", n)["dest_port"] for n in names}
    assert port["dns_out_of_things"] != next(p for n, p in port.items() if n != "dns_out_of_things" and set(section(fw, "redirect", n)["src_mac"]) == macs(root, a))


def test_ads_stay_as_they_were_said(root):
    s = load_site(root / "s")
    a = next(c.name for c in s.clients if c.network == "things")
    dns = {"special": [{"who": "@" + a, "ads": False}]}
    f = of(root, exit_(who=["things"]), ad_blocking={"enabled": True, "lists": ["https://example.org/l.txt"]}, dns=dns)
    views = re.split(r"\nconfig dnsmasq '", f["/etc/config/dhcp"].content)[1:]
    out = {("serversfile" in v.split("\nconfig ")[0]) for v in views if "198.18.53.1" in v}
    assert out == {True, False}
    fw = f["/etc/config/firewall"].content
    who = [section(fw, "redirect", n) for n in re.findall(r"config redirect '(dns_out.*?)'", fw)]
    assert len({r["dest_port"] for r in who if macs(root, a) <= set(r.get("src_mac", []))}) == 1


def test_a_provider_that_is_down_does_not_stop_an_apply(root):
    of(root, exit_(who=["things"]))
    s = load_site(root / "s")
    assert "internet" not in checks.meant(s, s.network("things")) and "internet" in checks.meant(s, s.network("lan"))


def test_switched_off_is_straight_out(root):
    f = of(root, exit_(who=["things"], enabled=False))
    assert "config interface 'sweden'" not in f["/etc/config/network"].content and "mark" not in f["/etc/lcc/cut.sh"].content


@pytest.mark.parametrize("entries, words", [
    ([exit_(who=["nowhere"])], "no 'nowhere'"), ([exit_(name="lan")], "taken"), ([exit_(), exit_()], "taken"),
    ([exit_(who=["things"]), exit_(name="japan", who=["things"])], "both sweden and japan"),
    ([exit_(who=["things"], without=["things"])], "both in it"), ([exit_(dns=[])], "dns"), ([exit_(addresses=["fc00::1/128"])], "IPv4")])
def test_what_cannot_be(root, entries, words):
    with pytest.raises(ValueError, match=words):
        of(root, *entries)


def test_the_providers_file(api, root):
    r = api.post("/api/sites/s/exits", json={"name": "Sweden", "file": FILE})
    assert r.status_code == 200, r.text
    e = load_site(root / "s").exits[0]
    assert (e.name, e.endpoint, e.port, [str(d) for d in e.dns]) == ("sweden", "185.65.134.66", 51820, ["10.64.0.1"]) and e.private_key == KEYS["a"][0]
    text = (root / "s" / "site.yml").read_text()
    assert KEYS["a"][0] not in text and "PostUp" not in text and "exit_sweden_private_key" in load_secrets(root / "s" / "secrets.yml")
    # A new file for the same one keeps who uses it.
    api.put("/api/sites/s/sections/exits", json=[api.get("/api/sites/s").json()["exits"][0] | {"who": ["things"]}]).raise_for_status()
    api.post("/api/sites/s/exits", json={"name": "sweden", "file": FILE.replace("134.66", "134.99")}).raise_for_status()
    e = load_site(root / "s").exits[0]
    assert e.who == ["things"] and e.endpoint == "185.65.134.99"


@pytest.mark.parametrize("change, words", [
    (("DNS = 10.64.0.1, fc00::1\n", ""), "No DNS server"), (("[Peer]", "[Peer]\nPublicKey = x\n[Peer]"), "more than one server"),
    (("0.0.0.0/0,::0/0", "10.0.0.0/8"), "not out"), (("PrivateKey", "Nothing"), "No private key"), ((":51820", ""), "no port")])
def test_a_file_that_is_none(change, words):
    with pytest.raises(ValueError, match=words) as e:
        exits.read(FILE.replace(*change))
    assert KEYS["a"][0] not in str(e.value)


def test_ipv6_of_the_provider():
    assert exits.read(FILE)["addresses"] == ["10.64.7.9/32", "fc00:bbbb::7:9/128"]
    assert exits.read(FILE.replace(",::0/0", ""))["addresses"] == ["10.64.7.9/32"]


def test_a_client_with_another_name_keeps_its_way(api, root):
    edit_site(root / "s", lambda d: d["clients"].append({"name": "washer", "network": "things", "host": 77, "mac": "02:00:00:00:00:77"}))
    c = "washer"
    of(root, exit_(who=["@" + c, "things"]))
    api.post("/api/sites/s/changes", json={"ops": [{"op": "rename", "collection": "clients", "key": c, "to": "other"}, {"op": "rename", "collection": "networks", "key": "things", "to": "stuff"}]}).raise_for_status()
    assert load_site(root / "s").exits[0].who == ["@other", "stuff"]
    assert (r := api.post("/api/sites/s/changes", json={"ops": [{"op": "remove", "collection": "clients", "key": "other"}]})).status_code == 200, r.text
    assert load_site(root / "s").exits[0].who == ["stuff"]


def test_up_and_down(root):
    of(root, exit_())
    s = load_site(root / "s")
    assert _ways(s, {"wg": {"sweden": {KEYS["b"][1]: {"ago": 10}}}})["sweden"]["up"] and not _ways(s, {"wg": {"sweden": {}}})["sweden"]["up"] and _ways(s, {"wg": {}}) == {} and _ways(s, {}) == {}
