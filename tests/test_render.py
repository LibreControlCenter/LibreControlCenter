import copy
import json
import re
from pathlib import Path

import pytest
from pydantic import ValidationError
from ruamel.yaml import YAML

import lcc
from lcc.load import _resolve, _yaml, load_facts, load_secrets, load_site
from lcc.model import Site
from lcc.render import packages, packages_of, render

DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo"


@pytest.fixture(scope="module")
def site():
    return load_site(DEMO)


@pytest.fixture(scope="module")
def files(site):
    facts = load_facts(DEMO)
    return {d.name: {f.dest: f for f in render(site, d.name, facts.get(d.name))} for d in site.devices}


def raw():
    doc = _yaml().load((DEMO / "site.yml").read_text())
    return _resolve(doc, load_secrets(DEMO / "secrets.yml"))


def test_gateway_and_ap_files(files):
    gw, ap = files["gw"], files["ap-hall"]
    for dest in ["/etc/config/dhcp", "/etc/config/sqm", "/etc/config/banip",
                 "/etc/avahi/avahi-daemon.conf", "/etc/hotplug.d/dhcp/90-lcc"]:
        assert dest in gw and dest not in ap
    assert "masq" not in ap["/etc/config/firewall"].content
    assert "option forward 'REJECT'" in ap["/etc/config/firewall"].content


def test_secret_files_are_marked(files):
    secret = {d for d, f in files["gw"].items() if f.secret}
    assert secret == {"/etc/config/wireless", "/etc/config/rpcd", "/etc/lcc/radius/radiusd.conf",
                      "/etc/lcc/mqtt/mosquitto_pub", "/etc/lcc/mqtt/mosquitto_sub"}


def test_client_references_resolve(files):
    fw = files["gw"]["/etc/config/firewall"].content
    assert "list dest_ip '192.168.10.20'" in fw          # @printer
    assert "list src_mac '02:00:00:00:00:30'" in fw      # @thermostat
    assert "@" not in fw


def test_ap_address_and_bridge(files):
    net = files["ap-hall"]["/etc/config/network"].content
    assert "list ipaddr '192.168.10.2/24'" in net
    assert "option gateway '192.168.10.1'" in net
    assert "list ports 'lan:t'" in net
    dhcp = files["gw"]["/etc/config/dhcp"].content
    assert "config domain 'node_ap_hall'" in dhcp


def test_radios_from_facts_and_unused_kept_off(files):
    wl = files["gw"]["/etc/config/wireless"].content
    assert "config wifi-device 'radio2'" in wl and "option disabled '1'" in wl
    # runtime toggle: the device's value wins, the initial value applies otherwise
    v2g = wl.split("config wifi-iface 'wifi_visitors_2g'")[1].split("config ")[0]
    v5g = wl.split("config wifi-iface 'wifi_visitors_5g'")[1]
    assert "option disabled '0'" in v2g and "option disabled '1'" in v5g


def test_device_sections_pass_through(files):
    assert "config led 'led_wan'" in files["gw"]["/etc/config/system"].content


def test_counters_come_from_rules(files):
    import json
    bridge = json.loads(files["gw"]["/etc/lcc/bridge.json"].content)
    assert bridge["counters"] == [{"topic": "things_wan_drops", "chain": "forward_things",
                                   "comment": "!fw4: Things-Drop-WAN",
                                   "log_prefix": "things-wan-drop"}]
    ap = json.loads(files["ap-hall"]["/etc/lcc/bridge.json"].content)
    assert ap["counters"] == [] and ap["gateway"] is False and ap["blocking"] is False
    assert bridge["toggles"] == [{"name": "visitors_wifi",
                                  "sections": ["wifi_visitors_2g", "wifi_visitors_5g"]}]
    assert bridge["report_unknown"] == ["lan", "things"]


DIAL = {"port": "eth1", "proto": "pppoe", "username": "me@isp", "password": "it's secret", "vlan": 7}


def lined(wan, **more):
    d = copy.deepcopy(raw())
    d["devices"][0]["wan"] = wan
    d |= more
    return Site.model_validate(d)


def test_pppoe(files):
    site = lined(DIAL | {"mac": "02:00:00:00:00:aa", "mtu": 1480, "dns": ["9.9.9.9"], "sqm": {"enabled": True, "download_kbit": 9000, "upload_kbit": 900}})
    got = {f.dest: f for f in render(site, "gw", load_facts(DEMO)["gw"])}
    net = got["/etc/config/network"]
    wan, wan6 = (net.content.split(f"config interface '{n}'")[1].split("config ")[0] for n in ("wan", "wan6"))
    for x in ("device 'eth1.7'", "proto 'pppoe'", "username 'me@isp'", "password 'it'\\''s secret'", "mtu '1480'", "ipv6 '1'", "peerdns '0'"):
        assert f"option {x}" in wan
    assert "list dns '9.9.9.9'" in wan and "option device '@wan'" in wan6 and "option peerdns '0'" in wan6
    assert net.secret and "mtu" not in net.content.split("'wan_port'")[1].split("config ")[0]      # taken off twice else
    # Everything that watches the way out watches the line, not the port.
    assert "wan='\"pppoe-wan\"'" in got["/etc/lcc/cut.sh"].content and 'oifname "pppoe-wan"' in got["/etc/lcc/fw4-forward-pre.nft"].content
    assert "'pppoe-wan'" in got["/etc/config/banip"].content and "interface 'pppoe-wan'" in got["/etc/config/sqm"].content
    assert not [n for n, f in got.items() if "eth1" in f.content and n != "/etc/config/network"]
    assert "ppp-mod-pppoe" in packages(site, "gateway")[0] and "ppp-mod-pppoe" not in packages(lined({"port": "eth1"}), "gateway")[0]
    assert "ipv6 '0'" in {f.dest: f.content for f in render(lined(DIAL | {"ipv6": False}), "gw", load_facts(DEMO)["gw"])}["/etc/config/network"]


def test_a_line_with_a_tag_and_its_own_dns():
    net = {f.dest: f.content for f in render(lined({"port": "eth1", "vlan": 7, "mtu": 1500, "dns": ["9.9.9.9"]}), "gw", load_facts(DEMO)["gw"])}["/etc/config/network"]
    wan, wan6 = (net.split(f"config interface '{n}'")[1].split("config ")[0] for n in ("wan", "wan6"))
    assert "device 'eth1.7'" in wan and "peerdns '0'" in wan and "list dns '9.9.9.9'" in wan and "device 'eth1.7'" in wan6
    assert "name 'eth1'" in net.split("'wan_port'")[1].split("config ")[0]


SECOND = {"port": "lan5", "proto": "pppoe", "username": "b", "password": "c"}


def two(second=SECOND, wan=None):
    d = copy.deepcopy(raw())
    d["devices"][0] |= {"wan": wan or {"port": "eth1"}, "wan2": second}
    return Site.model_validate(d)


def switched(**sw):
    """The demo site with a switch that carries one of the other networks."""
    doc = raw()
    doc["devices"].append({"name": "sw", "role": "switch", "address": "192.168.10.4",
                           "ports": {"lan1": {"untagged": "lan", "tagged": ["things"]}, "lan2": "things"}} | sw)
    return doc


def test_a_switch():
    from lcc.checks import checks
    site = Site.model_validate(switched())
    got = {f.dest: f for f in render(site, "sw", {})}
    net = got["/etc/config/network"].content
    assert set(got) == {"/etc/config/network", "/etc/config/system", "/etc/config/dropbear", "/etc/dropbear/authorized_keys", "/etc/config/firewall",
                        "/etc/lcc/own", "/etc/sysupgrade.conf"}
    # An address where it is managed, and nothing of its own in the others.
    assert net.count("option proto 'static'") == 2 and "br-lan.20" not in net and net.count("option local '0'") == 2
    assert "list ports 'lan1:t'" in net and "list ports 'lan2:u*'" in net
    # Nothing on it opens anything: whoever carries it off has learned nothing.
    text, ha = "".join(f.content for f in got.values()), site.integrations.homeassistant
    assert not [s for s in [*(w.key for w in site.wifi.wlans), ha.mqtt_password, site.radius and site.radius.secret] if s and s in text]
    assert packages(site, "switch") == (["ucode-mod-rtnl"], [])
    assert [x.split()[1] for x in checks(site, site.device("sw")).splitlines() if x.startswith("net ")] == ["lan", "things"]
    assert "ap-sw" not in "".join(f.content for f in render(site, "gw", load_facts(DEMO)["gw"]))


@pytest.mark.parametrize("sw, says", [({"radios": {"2g": {"path": "x"}}}, "a switch has no Wi-Fi"), ({"wan": {"port": "lan3"}}, "a gateway has a wan"),
                                      ({"ports": {"lan1": "things"}}, "no port carries lan untagged")])
def test_switches_that_cannot_be(sw, says):
    with pytest.raises(ValidationError, match=says):
        Site.model_validate(switched(**sw))


def test_a_switch_sends_no_wifi():
    doc = switched()
    doc["wifi"]["wlans"][0]["devices"] = ["sw"]
    with pytest.raises(ValidationError, match="sends no Wi-Fi"):
        Site.model_validate(doc)


def test_two_lines():
    site = two(SECOND | {"sqm": {"enabled": True, "download_kbit": 9000, "upload_kbit": 900}})
    got = {f.dest: f.content for f in render(site, "gw", load_facts(DEMO)["gw"])}
    net = got["/etc/config/network"]
    one, other = (net.split(f"config interface '{n}'")[1].split("config ")[0] for n in ("wan", "wan2"))
    assert "metric '10'" in one and "metric '20'" in other and "ipv6 '1'" in other
    six = net.split("config interface 'wan26'")[1].split("config ")[0]
    assert "device '@wan2'" in six and "auto '0'" in six and "option auto" not in net.split("config interface 'wan6'")[1].split("config ")[0]
    assert "list network 'wan26'" in got["/etc/config/firewall"] and "list ban_ifv6 'wan26'" in got["/etc/config/banip"]
    assert "list network 'wan2'" in got["/etc/config/firewall"] and "option interface 'wan2'" in got["/etc/config/dhcp"]
    assert """wan='{ "eth1", "pppoe-wan2" }'""" in got["/etc/lcc/cut.sh"] and 'oifname { "eth1", "pppoe-wan2" }' in got["/etc/lcc/fw4-forward-pre.nft"]
    assert "list ban_dev 'pppoe-wan2'" in got["/etc/config/banip"] and "interface 'pppoe-wan2'" in got["/etc/config/sqm"]
    assert got["/etc/lcc/lines"].splitlines()[1:] == ["probe 9.9.9.9", "probe 1.1.1.1", "line wan", "line wan2"]
    assert "/etc/rc.d/S21lcc-lines" in got["/etc/sysupgrade.conf"] and "file /etc/init.d/lcc-lines" in got["/etc/lcc/own"]
    # A line's own connections find back over it; new ones all go over the one in use.
    cut = got["/etc/lcc/cut.sh"]
    assert "iifname \"pppoe-wan2\" ct state new ct mark set ct mark | 0x200" in cut and "jhash" not in cut and "split)" not in cut
    assert "option mark '0x200/0x300'" in net and "option lookup '802'" in net
    # With one line none of it is there, and the line has no metric.
    alone = {f.dest: f.content for f in render(lined({"port": "eth1"}), "gw", load_facts(DEMO)["gw"])}
    assert not [n for n in alone if "lines" in n] and "metric" not in alone["/etc/config/network"]
    assert "0x300" not in alone["/etc/config/network"] + alone["/etc/lcc/cut.sh"] and " lines own stays split first second;" in alone["/etc/lcc/cut.sh"]


@pytest.mark.parametrize("share, dealt", [(1, "0-98 : goto first, 99 : goto second"), (30, "0-69 : goto first, 70-99 : goto second"), (99, "0 : goto first, 1-99 : goto second")])
def test_both_lines_at_once(share, dealt):
    got = {f.dest: f.content for f in render(two(SECOND | {"share": share}), "gw", load_facts(DEMO)["gw"])}
    cut = got["/etc/lcc/cut.sh"]
    assert f"mod 100 seed 0x6c6363 vmap {{ {dealt} }}" in cut and "split)" in cut and got["/etc/lcc/lines"].splitlines()[-1] == f"share {share}"
    # Who goes out through a VPN is not dealt to a line.
    assert cut.index("lines meta mark & 0xff0000 != 0 return") < cut.index("jump split")


def test_apart_in_one_network():
    doc = switched()
    doc["networks"][1]["apart"], doc["networks"][2]["apart"] = "rules", "on"
    site = Site.model_validate(doc)
    things, guests = site.networks[1], site.networks[2]
    got = {d.name: {f.dest: f.content for f in render(site, d.name, load_facts(DEMO).get(d.name))} for d in site.devices}
    for name in ("gw", "ap-hall", "sw"):
        rules = got[name]["/etc/lcc/alone.nft"]
        assert f"vlan id {{ {things.vlan}, {guests.vlan} }}" in rules and "delete table bridge" not in rules
        # The router passes nothing on; the others only what is from it or to it.
        assert ("meta mark 1 drop" in rules) == (name == "gw") == ("@router" not in rules) == ("table inet" in rules)
        assert "kmod-nft-bridge" in packages(site, site.device(name).role)[0] and "file /etc/lcc/alone.nft" in got[name]["/etc/lcc/own"]
        assert "/etc/lcc/alone.nft" in got[name]["/etc/config/firewall"]
    # A cable of its own is kept apart by the switch chip too, one that leads on never is.
    net = got["sw"]["/etc/config/network"]
    assert "config device 'alone_lan2'\n\toption name 'lan2'\n\toption isolate '1'" in net and "alone_lan1" not in net
    assert 'iifname "lan2"' in got["sw"]["/etc/lcc/alone.nft"] and "phy" not in got["sw"]["/etc/lcc/alone.nft"] and 'oifname "phy*"' in got["ap-hall"]["/etc/lcc/alone.nft"]
    # Only with `rules` the router answers for the others, and only with `on` nobody gets through it.
    assert got["gw"]["/etc/sysctl.d/21-lcc-alone.conf"].count("proxy_arp_pvlan=1") == 1 and f"br-lan.{things.vlan}." in got["gw"]["/etc/sysctl.d/21-lcc-alone.conf"]
    assert f'iifname "br-lan.{guests.vlan}" oifname "br-lan.{guests.vlan}" reject' in got["gw"]["/etc/lcc/alone.nft"] and f'iifname "br-lan.{things.vlan}"' not in got["gw"]["/etc/lcc/alone.nft"]
    assert "21-lcc-alone" not in "".join(got["sw"]) + "".join(got["ap-hall"])
    off = {f.dest: f.content for f in render(Site.model_validate(switched()), "gw", load_facts(DEMO)["gw"])}
    assert not [x for x in off if "alone" in x] and "isolate '1'" not in off["/etc/config/network"]
    # The devices themselves have to be reached; and a rule inside `on` would never count.
    doc["networks"][0]["apart"] = "on"
    with pytest.raises(ValidationError, match="cannot be kept apart"):
        Site.model_validate(doc)
    doc["networks"][0].pop("apart")
    rule = {"id": "inside", "name": "Inside", "src": things.name, "dest": things.name, "target": "ACCEPT"}
    doc["firewall"]["rules"].append(rule)
    Site.model_validate(doc)
    doc["firewall"]["rules"][-1] = (rule | {"src": guests.name, "dest": guests.name})
    with pytest.raises(ValidationError, match="nobody reaches anybody"):
        Site.model_validate(doc)


def test_where_they_may_still_reach_each_other():
    from lcc.advice import _together
    doc = switched(ports={"lan1": {"untagged": "lan", "tagged": ["things"]}, "lan2": "things"})
    doc["networks"][1]["apart"] = "on"
    said = lambda: [x["text"] for x in _together(Site.model_validate(doc))]        # noqa: E731
    alone = said()
    gw = next(d for d in doc["devices"] if d["role"] == "gateway")
    gw["ports"]["spare1"] = "things"
    gw["ports"]["spare2"] = {"untagged": "things", "tagged": [doc["networks"][2]["name"]]}
    got = said()
    assert len(got) == len(alone) + 2 or len(alone) == 1, (alone, got)
    assert any("Port spare2 of gw has things and" in x for x in got) and any("on a cable at gw may still reach those on a cable at sw" in x for x in got)


def test_only_our_dhcp():
    doc = switched()
    doc.setdefault("firewall", {})["only_our_dhcp"] = True
    doc["networks"][-1]["dhcp"] = None
    site = Site.model_validate(doc)
    for name in ("gw", "ap-hall", "sw"):
        got = {f.dest: f.content for f in render(site, name, load_facts(DEMO).get(name))}
        rules = got["/etc/lcc/guard.nft"]
        # Where the router gives out nothing, somebody else may.
        assert f"{site.networks[0].router_ip}, " in rules and str(site.networks[-1].address.network) in rules
        assert "option position 'ruleset-append'" in got["/etc/config/firewall"] and "file /etc/lcc/guard.nft" in got["/etc/lcc/own"]
        # The router's own calls pass an access point, but nobody's from the air.
        assert ('iifname "phy*" icmpv6' in rules) == (name != "gw")
        # The router's address belongs to nobody else. An access point only knows that of what comes from the air.
        assert (f'iifname "phy*" arp saddr ip {{ ' in rules) == (name != "gw") and rules.count("arp saddr ip") == (4 if name == "gw" else 2)
        assert ("hook input" in rules) == (name == "gw") and all(n.router_ip in rules.split("arp saddr ip")[1] for n in site.networks)
        assert "kmod-nft-bridge" in packages(site, site.device(name).role)[0]
    assert "guard" not in "".join(f.dest for f in render(Site.model_validate(raw()), "gw", load_facts(DEMO)["gw"]))


def test_several_cables_as_one():
    doc = switched(ports={"lan1": {"untagged": "lan", "tagged": ["things"], "beside": ["lan2"]}, "lan3": "things"})
    site = Site.model_validate(doc)
    net = next(f for f in render(site, "sw", {}) if f.dest == "/etc/config/network").content
    bundle = net.split("config device 'bundle_lan1'")[1].split("config ")[0]
    assert "option name 'lag-lan1'" in bundle and "option policy '802.3ad'" in bundle and "list ports 'lan2'" in bundle
    assert "list ports 'lag-lan1:u*'" in net and "list ports 'lag-lan1:t'" in net and "list ports 'lan1:" not in net
    assert "kmod-bonding" in packages_of(site, "sw")[0] and "kmod-bonding" not in packages_of(site, "gw")[0]


def test_a_login_at_a_port():
    """On a switch: the whole hostapd, the list of users, and the port in no network by itself."""
    doc = switched(ports={"lan1": "lan", "lan3": {"untagged": "lan", "login": True, "others": "visitors"}, "lan4": "things"})
    site = Site.model_validate(doc)
    files = {f.dest: f.content for f in render(site, "sw", None)}
    door = json.loads(files["/etc/lcc/ports.json"])["ports"][0]
    assert (door["port"], door["vlan"], door["others"], door["own"], door["server"]) == ("lan3", 10, 30, True, "192.168.10.1"), door
    net = files["/etc/config/network"]
    assert "option auth '1'" in net and "lan3:" not in net and "lan4:u*" in net
    install, remove = packages_of(site, "sw")
    assert {"wpad-mbedtls", "hostapd-utils"} <= set(install) and "wpad-basic-mbedtls" in remove
    assert "/etc/lcc/credentials.uc" in files and "file /etc/lcc/ports.json" in files["/etc/lcc/own"]
    gw = {f.dest: f.content for f in render(site, "gw", load_facts(DEMO)["gw"])}
    sw = str(site.device("sw").address)
    assert sw in gw["/etc/lcc/radius/radiusd.conf"] and sw in gw["/etc/config/firewall"]


@pytest.mark.parametrize("port, says", [({"untagged": "lan", "tagged": ["things"], "login": True}, "one untagged network"), ({"login": True}, "one untagged network"),
                                        ({"untagged": "lan", "others": "visitors"}, "only makes sense"),
                                        ({"untagged": "lan", "login": True, "others": "nowhere"}, "unknown network"), ({"untagged": "lan", "login": True, "radius": "x"}, "unknown RADIUS")])
def test_a_login_at_a_port_that_cannot_be(port, says):
    with pytest.raises(ValidationError, match=says):
        Site.model_validate(switched(ports={"lan1": "lan", "lan3": port}))


@pytest.mark.parametrize("ports, says", [({"lan1": {"untagged": "lan", "beside": ["lan2"]}, "lan2": "things"}, "lan2 cannot run together with lan1"),
                                         ({"lan1": {"untagged": "lan", "beside": ["lan1"]}}, "lan1 cannot run together with lan1")])
def test_cables_that_are_taken(ports, says):
    with pytest.raises(ValidationError, match=says):
        Site.model_validate(switched(ports=ports))


def test_a_share_is_a_part():
    for share in (0, 100):
        with pytest.raises(ValidationError):
            two(SECOND | {"share": share})


@pytest.mark.parametrize("second, wan, message", [
    ({"port": "eth1"}, None, "port or VLAN of its own"),
    ({"port": "lan1"}, None, "lan1 is taken"),
    ({"port": "eth1", "vlan": 8, "mac": "02:00:00:00:00:01"}, None, "belong to the port"),
    ({"port": "lan5"}, {"port": "eth1", "nat": False}, "both need NAT"),
])
def test_second_lines_that_cannot_be(second, wan, message):
    with pytest.raises(ValidationError, match=message):
        two(second, wan)


@pytest.mark.parametrize("gone", ["username", "password"])
def test_pppoe_needs_both(gone):
    with pytest.raises(ValidationError, match="user name and a password"):
        lined({k: v for k, v in DIAL.items() if k != gone})


def test_sysupgrade_keeps_own_files(files):
    keep = files["gw"]["/etc/sysupgrade.conf"].content.splitlines()[1:]
    assert keep == sorted(keep)
    assert "/etc/lcc/" in keep and "lcc-apply" not in keep
    assert "/etc/init.d/lcc-bridge" in keep and "/etc/hotplug.d/dhcp/90-lcc" in keep
    assert not any(k.startswith("/etc/config/") or k.startswith("/etc/lcc/b") for k in keep)


def test_render_is_deterministic(site):
    facts = load_facts(DEMO)
    a = [f.content for f in render(site, "gw", facts.get("gw"))]
    b = [f.content for f in render(site, "gw", facts.get("gw"))]
    assert a == b


def test_missing_radio_is_an_error(site):
    with pytest.raises(ValueError, match="no radio"):
        render(site, "gw", {"uci": {}})


@pytest.mark.parametrize("change, message", [
    (lambda d: d["clients"].append(dict(d["clients"][0], network="nope")), "unknown network"),
    (lambda d: d["firewall"]["rules"].append({"id": "x", "src": "dmz", "target": "ACCEPT"}), "unknown zone"),
    (lambda d: d["firewall"]["rules"].append({"id": "x", "src_mac": ["@ghost"]}), "unknown client"),
    (lambda d: d["firewall"]["rules"].append({"id": "x", "colour": "red"}), "unknown option"),
    (lambda d: d["firewall"]["rules"].append(dict(d["firewall"]["rules"][0])), "unique"),
    (lambda d: d["devices"][1].update(role="gateway"), "gateway has a wan"),
    (lambda d: d["devices"][1].update(wan={"port": "eth1"}, role="gateway"), "exactly one gateway"),
    (lambda d: d["integrations"]["homeassistant"]["counters"].append({"topic": "t", "rule": "nope"}), "no rule"),
])
def test_validation(change, message):
    d = copy.deepcopy(raw())
    change(d)
    with pytest.raises(ValidationError, match=message):
        Site.model_validate(d)


def test_unresolved_secret():
    doc = _yaml().load((DEMO / "site.yml").read_text())
    with pytest.raises(KeyError, match="wifi_main"):
        _resolve(doc, {})


@pytest.mark.parametrize("change, message", [
    (lambda d: d["clients"].append(dict(d["clients"][0], name="nas2")), "MAC used twice"),
    (lambda d: d["clients"].append(dict(d["clients"][0], name="x", mac="02:00:00:00:00:99")), "already client nas"),
    (lambda d: d["clients"].append({"name": "x", "mac": "02:00:00:00:00:99", "network": "lan", "host": 1}), "already the gateway"),
    (lambda d: d["clients"].append({"name": "x", "mac": "02:00:00:00:00:99", "network": "things", "host": 120}), "DHCP pool"),
    (lambda d: d["devices"][1].update(address="192.168.20.5"), "not a host address in lan"),
    (lambda d: d["devices"][1].update(address="192.168.10.10"), "already client nas"),
    (lambda d: d["devices"][0].update(address="192.168.10.9"), "router address"),
    (lambda d: d["devices"][1].update(ports={"lan": {"untagged": "things"}}), "no port carries lan"),
])
def test_address_checks(change, message):
    d = copy.deepcopy(raw())
    change(d)
    with pytest.raises(ValidationError, match=message):
        Site.model_validate(d)


def sized(address, dhcp=None, host=30, **more):
    """The demo site with its things in a network of another size."""
    d = copy.deepcopy(raw())
    net = next(n for n in d["networks"] if n["name"] == "things")
    net |= {"address": address, "dhcp": dhcp} | more
    next(c for c in d["clients"] if c["network"] == "things")["host"] = host
    d["clients"] = [c for c in d["clients"] if c["network"] != "things" or c["host"] == host]
    return d


@pytest.mark.parametrize("address, dhcp, host, ip, pool", [
    ("10.20.0.1/22", {"start": 256, "limit": 700}, 1000, "10.20.3.232", ("10.20.1.0", "10.20.3.187")),
    ("192.168.20.129/25", {"start": 60}, 20, "192.168.20.148", ("192.168.20.188", "192.168.20.254")),       # longer than the network: ends with it
    ("192.168.20.17/28", {"start": 6, "limit": 9}, 3, "192.168.20.19", ("192.168.20.22", "192.168.20.30")),
])
def test_networks_of_any_size(address, dhcp, host, ip, pool):
    site = Site.model_validate(sized(address, dhcp, host))
    name = next(c.name for c in site.clients if c.network == "things")
    assert site.client_ip(name) == ip and tuple(map(str, site.network("things").pool)) == pool
    facts = {n: load_facts(DEMO).get(n) for n in ("gw", "ap-hall")}
    files = {f.dest: f.content for f in render(site, "gw", facts["gw"])}
    assert f"'{address}'" in files["/etc/config/network"] and ip in files["/etc/config/dhcp"]
    assert f"{site.network('things').address.network} things" in json.loads(files["/etc/lcc/bridge.json"])["networks"]


@pytest.mark.parametrize("doc, message", [
    (sized("192.168.20.17/28", {}, 3), "DHCP pool is not in 192.168.20.16/28"),
    (sized("192.168.20.17/28", None, 15), "not a host address in things"),
    (sized("192.168.20.16/28", None, 3), "not an address a router can have"),
    (sized("192.168.0.1/19", None, 30), "overlaps"),
    (sized("10.20.0.1/22", {"start": 256, "limit": 700}, 300), "10.20.1.44 is in the DHCP pool"),
])
def test_what_does_not_fit_a_network(doc, message):
    with pytest.raises(ValidationError, match=message):
        Site.model_validate(doc)


def test_ssh_keys_are_a_managed_file(files, site):
    f = files["gw"]["/etc/dropbear/authorized_keys"]
    assert f.mode == "0600" and f.content == site.access.ssh_keys[0] + "\n"
    assert "/etc/dropbear/authorized_keys" in files["gw"]["/etc/sysupgrade.conf"].content


def test_facts_lose_secrets(tmp_path):
    import json
    from lcc.transport import _write_facts
    p = tmp_path / "d.json"
    _write_facts(p, {"uci": {"wireless": {"w": {".type": "wifi-iface", "key": "s3cret", "disabled": "1"}}}})
    assert p.stat().st_mode & 0o777 == 0o600 and [x.name for x in tmp_path.iterdir()] == ["d.json"]
    assert "s3cret" not in p.read_text() and '"disabled": "1"' in p.read_text()


def _with_extra_mac():
    d = copy.deepcopy(raw())
    for c in d["clients"]:
        if c["name"] == "thermostat":
            c["macs"] = ["02:00:00:00:00:31", "02:00:00:00:00:32"]
    return Site.model_validate(d)


def test_a_client_with_several_macs():
    s = _with_extra_mac()
    fw = {f.dest: f for f in render(s, "gw", load_facts(DEMO).get("gw"))}
    dhcp = fw["/etc/config/dhcp"].content
    for m in ("02:00:00:00:00:30", "02:00:00:00:00:31", "02:00:00:00:00:32"):
        assert f"list mac '{m}'" in dhcp
        assert f"list src_mac '{m}'" in fw["/etc/config/firewall"].content   # @thermostat
    assert '"02:00:00:00:00:31"' in fw["/etc/lcc/clients.json"].content


def test_one_mac_renders_as_before(files):
    assert "option mac '02:00:00:00:00:30'" in files["gw"]["/etc/config/dhcp"].content


def test_a_mac_belongs_to_one_client():
    d = copy.deepcopy(raw())
    d["clients"][0]["macs"] = [d["clients"][1]["mac"].upper()]
    with pytest.raises(ValidationError, match="client MAC used twice"):
        Site.model_validate(d)
    d = copy.deepcopy(raw())
    d["clients"][0]["macs"] = ["nope"]
    with pytest.raises(ValidationError, match="not a MAC"):
        Site.model_validate(d)


def test_a_listener_never_refuses_who_joins():
    """hostapd takes the last listener's answer when somebody wants to join.
    A ucode function that returns nothing answers "no data", which refuses."""
    seen = 0
    for path in (Path(lcc.__file__).parent / "files").rglob("*.uc"):
        for part in path.read_text().split(".subscriber(")[1:]:
            body = part[:part.index("\n\t},")]
            seen += 1
            assert not re.search(r"\breturn\s*;", body), path
            assert body.rstrip().endswith("return 0;"), path
    assert seen


def test_the_check_keeps_its_addresses(files):
    """Else the first apply after a while waits three seconds for each network."""
    gw = files["gw"]
    assert "02:6c:63:*:*:*,infinite" in gw["/etc/lcc/dhcp-hosts"].content
    assert "option dhcphostsfile '/etc/lcc/dhcp-hosts'" in gw["/etc/config/dhcp"].content


def test_a_network_does_not_take_a_name_of_the_router():
    doc = json.loads(json.dumps(raw(), default=str).replace('"things"', '"wan26"'))
    with pytest.raises(ValidationError, match="cannot be called wan26"):
        Site.model_validate(doc)


@pytest.mark.parametrize("rule,everywhere", [
    ({"src": "wan", "proto": "tcp", "dest_port": 22, "target": "ACCEPT"}, True),
    ({"src": "wan", "dest_port": ["80", "20-30"], "target": "ACCEPT"}, True),
    ({"src": "wan", "proto": ["udp"], "dest_port": 22, "target": "ACCEPT"}, False),
    ({"src": "wan", "proto": "tcp", "dest_port": 22, "target": "REJECT"}, False),
    ({"src": "wan", "proto": "tcp", "dest_port": 22, "target": "ACCEPT", "enabled": 0}, False),
    ({"src": "wan", "dest": "lan", "proto": "tcp", "dest_port": 22, "target": "ACCEPT"}, False),
    ({"src": "lan", "proto": "tcp", "dest_port": 22, "target": "ACCEPT"}, False),
    ({"src": "wan", "proto": "tcp", "dest_port": 443, "target": "ACCEPT"}, False)])
def test_ssh_listens_where_a_rule_lets_somebody_in(rule, everywhere):
    doc = raw()
    doc["firewall"]["rules"].append({"id": "ssh_in"} | rule)
    site = Site.model_validate(doc)
    said = {d.name: next(f for f in render(site, d.name, load_facts(DEMO).get(d.name)) if f.dest == "/etc/config/dropbear").content for d in site.devices}
    assert ("Interface" not in said["gw"]) == everywhere and "Interface 'lan'" in said["ap-hall"]


def test_a_rule_may_not_take_the_name_of_a_section_of_ours(tmp_path):
    """uci refuses the whole file then, and fw4 closes everything."""
    from lcc.uci import to_uci
    with pytest.raises(ValueError, match="lan_iot: this name is already taken by a forwarding"):
        to_uci([{"type": "forwarding", "name": "lan_iot"}, {"type": "rule", "name": "lan_iot"}])
    assert to_uci([{"type": "rule"}, {"type": "rule"}]).count("config rule\n") == 2


def test_what_home_assistant_reads_on_the_router_has_no_password_in_it():
    """`network.wireless status` answers with the keys of the Wi-Fis, and so does LuCI's list of them."""
    import json
    from lcc import render as r
    ctx = type("C", (), {"site": type("S", (), {"integrations": type("I", (), {"homeassistant": type("H", (), {"rpcd_user": "ha"})})})})
    may = json.loads(r.acl_json(ctx))["ha"]
    assert "write" not in may and "network.wireless" not in may["read"]["ubus"] and "getWirelessDevices" not in may["read"]["ubus"]["luci-rpc"]
    assert not {"network", "wireless", "rpcd", "lcc", "ddns"} & set(may["read"]["uci"]) and "file" not in may["read"]["ubus"]
