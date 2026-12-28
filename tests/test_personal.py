"""Names, groups, other answers for some, who may be here, own files."""
import datetime as dt

import pytest
from fastapi.testclient import TestClient

import lcc.actions
from lcc.alerts import Watch, quiet
from lcc.inside import from_text, parse
from lcc.load import edit_site, load_facts, load_site
from lcc.model import Quiet
from lcc.render import render
from lcc.server import Config, create_app
from lcc.store import Store
from test_features import files, root  # noqa: F401


def text(f):
    return {k: v.content for k, v in f.items()}


def test_a_group_in_a_rule(root):
    def change(d):
        d["groups"] = [{"name": "Kids", "icon": "pad", "members": ["nas", "printer"]}, {"name": "Nobody", "members": []}]
        d["firewall"]["rules"] += [{"id": "kids", "name": "Kids", "src": "*", "dest": "wan", "src_mac": ["@Kids"], "target": "REJECT"},
                                   {"id": "none", "name": "None", "src": "*", "dest": "wan", "src_mac": ["@Nobody"], "target": "REJECT"}]
    fw = files(root, change=change)["/etc/config/firewall"].content
    rule = fw.split("config rule 'kids'")[1].split("config ")[0]
    assert rule.count("list src_mac") == 2
    assert "config rule 'none'" not in fw            # it would have been a rule for everybody
    with pytest.raises(ValueError, match="already called"):
        edit_site(root / "s", lambda d: d["groups"].append({"name": "nas", "members": []}))


def test_a_client_goes_everywhere(root):
    from lcc import doc
    s = root / "s"

    def change(d):
        d["groups"] = [{"name": "Kids", "members": ["nas"]}]
        d.setdefault("dns", {})["special"] = [{"who": "@nas", "ads": False}, {"who": "@Kids", "servers": ["1.1.1.3"]}]
        d["alerts"] = {"watch": [{"who": "@nas"}]}
    edit_site(s, change)
    site = edit_site(s, lambda d: (doc.rename(d, "clients", "nas", "box"), doc.rename(d, "groups", "Kids", "Children")))
    assert site.groups[0].members == ["box"] and [x.who for x in site.dns.special] == ["@box", "@Children"] and site.alerts.watch[0].who == "@box"
    edit_site(s, lambda d: d.get("integrations", {}).pop("homeassistant", None))
    site = edit_site(s, lambda d: doc.remove(d, "clients", "box"))
    assert site.groups[0].members == [] and [x.who for x in site.dns.special] == ["@Children"] and not site.alerts.watch
    w = site.wifi.wlans[0].id
    edit_site(s, lambda d: next(x for x in d["wifi"]["wlans"] if x["id"] == w).update(only=["@printer"]))
    with pytest.raises(ValueError, match="only one who may join"):
        edit_site(s, lambda d: doc.remove(d, "clients", "printer"))


def test_other_answers_for_some(root):
    def change(d):
        d["ad_blocking"] = {"enabled": True, "lists": ["https://x.example/l"]}
        d["groups"] = [{"name": "Kids", "members": ["printer"]}]
        d.setdefault("dns", {}).update(servers=["9.9.9.9"], special=[
            {"who": "things", "ads": False}, {"who": "@Kids", "servers": ["1.1.1.3"]}, {"who": "@nas", "ads": False}, {"who": "lan"}])
    f = text(files(root, change=change))
    dhcp, fw = f["/etc/config/dhcp"], f["/etc/config/firewall"]
    assert dhcp.count("config dnsmasq") == 3 and "config dnsmasq 'main'" in dhcp and dhcp.count("option instance 'main'") == 3
    free, kids = dhcp.split("config dnsmasq 'view_5301'")[1].split("config ")[0], dhcp.split("config dnsmasq 'view_5302'")[1].split("config ")[0]
    assert "serversfile" not in free and "9.9.9.9" in free and "serversfile" in kids and "1.1.1.3" in kids and "9.9.9.9" not in kids
    at = [fw.index(f"config redirect '{n}'") for n in ("dns_of_nas_in_lan", "dns_of_kids_in_lan", "dns_of_things")]
    assert at == sorted(at)                          # the closest one wins
    assert "list dnsmasq_instance 'main'" in f["/etc/config/adblock-fast"]


def test_only_for_one(root):
    """Everybody without, one with: the one has to find back to the first dnsmasq."""
    def change(d):
        d["ad_blocking"] = {"enabled": True, "lists": ["https://x.example/l"]}
        d.setdefault("dns", {})["special"] = [{"who": n["name"], "ads": False} for n in d["networks"]] + [{"who": "@nas"}]
    fw = files(root, change=change)["/etc/config/firewall"].content
    mine = fw.split("config redirect 'dns_of_nas_in_lan'")[1].split("config ")[0]
    assert "option dest_port '53'" in mine and fw.index("'dns_of_nas_in_lan'") < fw.index("'dns_of_lan'")


def test_everybody_asks_the_router_and_the_router_asks_in_private(root):
    f = files(root, change=lambda d: d.setdefault("dns", {}).update(force=True, https=["https://dns.quad9.net/dns-query"]))
    assert "DNS-forced-lan" in f["/etc/config/firewall"].content and "option dest_port '853'" in f["/etc/config/firewall"].content
    assert "list server '127.0.0.1#5401'" in f["/etc/config/dhcp"].content
    assert "option listen_port '5401'" in f["/etc/config/https-dns-proxy"].content
    with pytest.raises(ValueError, match="DNS address"):
        edit_site(root / "s", lambda d: d["dns"].update(https=["dns.quad9.net"]))


def test_a_radio_of_its_own_and_who_may_join(root):
    def change(d):
        ap = next(x for x in d["devices"] if x["role"] == "ap")
        ap["radio_settings"] = {"2g": {"channel": 11, "power": 12}, "5g": {"off": True}}
        d["wifi"]["wlans"][0].update(only=["@nas"], max_clients=20, enabled=False)
        d["wifi"]["wlans"][1].update(devices=["gw"])
        d["banned"] = [{"mac": "02:AA:AA:AA:AA:AA", "name": "Somebody"}]
    ap, gw = files(root, "ap-hall", change)["/etc/config/wireless"].content, files(root)["/etc/config/wireless"].content
    r2 = ap.split("'radio_2g'")[1].split("config ")[0]
    assert "channel '11'" in r2 and "txpower '12'" in r2 and "channel '11'" not in gw
    assert "option disabled '1'" in ap.split("'radio_5g'")[1].split("config ")[0]
    ids = [w.id for w in load_site(root / "s").wifi.wlans]
    assert f"wifi_{ids[1]}_" in gw and f"wifi_{ids[1]}_" not in ap
    assert "option disabled '1'" in gw.split(f"wifi_{ids[0]}_")[1].split("config ")[0]
    assert "macfilter 'allow'" in gw and "macfilter 'deny'" in gw and "02:aa:aa:aa:aa:aa" in gw.split(f"wifi_{ids[1]}_")[1]


def test_own_files_and_services(root):
    def change(d):
        d["devices"][0].update(files=[{"path": "/etc/crontabs/root", "content": "0 4 * * 1 reboot"}, {"path": "/usr/bin/hi", "content": "#!/bin/sh\necho hi\n", "executable": True}],
                               services={"uhttpd": False})
        d["wifi"]["wlans"] = [w for w in d["wifi"]["wlans"] if w["id"] in ("main", "things")]
        d.pop("radius")
    f = files(root, change=change)
    assert f["/etc/crontabs/root"].reload == ["service:cron"] and f["/usr/bin/hi"].mode == "0755"
    assert f["/etc/lcc/own"].content == "file /etc/crontabs/root\nfile /etc/init.d/lcc-asks\nfile /etc/init.d/lcc-lists\nfile /etc/lcc/asks\nfile /etc/lcc/asks.sh\nfile /etc/lcc/lists.sh\nfile /usr/bin/hi\nservice adblock-fast off\nservice ddns off\nservice https-dns-proxy off\nservice nlbwmon off\nservice radiusd off\nservice uhttpd off\n"
    assert "/etc/crontabs/root" in f["/etc/sysupgrade.conf"].content
    for bad in ("/etc/config/network", "/etc/lcc/own", "/etc/../etc/shadow", "relative", "/etc/shadow"):
        with pytest.raises(ValueError):
            edit_site(root / "s", lambda d, b=bad: d["devices"][0].update(files=[{"path": b, "content": ""}]))


def test_a_feature_brings_what_it_needs_and_takes_it_along(root):
    """Settings alone do nothing if the program is not there, or goes on without them."""
    from lcc.render import packages
    f = files(root)
    got = packages(load_site(root / "s"), "gateway")[0]
    assert {"banip", "sqm-scripts", "avahi-nodbus-daemon"} <= set(got) and "sqm off" not in f["/etc/lcc/own"].content

    def off(d):
        d["mdns_reflector"], d["threat_blocking"]["enabled"] = [], False
        d["devices"][0]["wan"].pop("sqm")
    f = files(root, change=off)
    assert not {"banip", "sqm-scripts", "avahi-nodbus-daemon"} & set(packages(load_site(root / "s"), "gateway")[0])
    assert {"service sqm off", "service avahi-daemon off"} <= set(f["/etc/lcc/own"].content.splitlines())
    assert "ban_enabled '0'" in f["/etc/config/banip"].content


# --- who may be here -----------------------------------------------------------------

def test_kick_ban_and_let_in_again(root, monkeypatch):
    ran = []
    monkeypatch.setattr(lcc.actions, "shell", lambda s, d, cmd, sec, ssh: ran.append((d, cmd)) or "sent\ndone")
    c = TestClient(create_app(Config(root, monitor_interval=0, data=root.parent / "data")))
    do = lambda **b: c.post("/api/sites/s/who", json=b)   # noqa: E731
    m = "02:c1:00:00:00:09"
    assert do(do="kick", macs=[m], minutes=5).json()["now"] and {d for d, _ in ran} == {"gw", "ap-hall"} and '"ban_time":300000' in ran[0][1]
    ran.clear()
    assert do(do="ban", macs=[m], name="Odd one").json()["words"] == "Odd one is banned"
    assert any(d == "gw" and f"/etc/lcc/cut.sh ban {m}" in cmd for d, cmd in ran)       # they run side by side
    assert load_site(root / "s").banned[0].name == "Odd one"
    assert m in {f.dest: f for f in render(load_site(root / "s"), "gw", load_facts(root / "s").get("gw"))}["/etc/lcc/cut.sh"].content
    assert do(do="free", macs=[m]).json()["now"] and not load_site(root / "s").banned
    assert do(do="pause", macs=[m], minutes=30).json()["now"] and "cut.sh pause 1800 " + m in ran[-1][1]
    assert do(do="ban", macs=["x; reboot"]).status_code == 422 and do(do="shoot", macs=[m]).status_code == 422
    monkeypatch.setattr(lcc.actions, "shell", lambda *a: (_ for _ in ()).throw(RuntimeError("gw did not answer in time")))
    r = do(do="ban", macs=[m]).json()
    assert not r["now"] and "gw" in r["failed"] and load_site(root / "s").banned       # it is in the site all the same


def test_new_ones_wait(root):
    sh = files(root, change=lambda d: d["networks"][0].update(new_devices="wait"))["/etc/lcc/cut.sh"].content
    assert 'iifname "br-lan.10" ether saddr != @known drop' in sh and sh.count("!= @known") == 4 and sh.index('forward iifname "br-lan.10" ether saddr != @known limit') < sh.index('forward iifname "br-lan.10" ether saddr != @known drop')


# --- telling ----------------------------------------------------------------------------

def test_somebody_goes_and_comes_back(root):
    site = edit_site(root / "s", lambda d: d.update(alerts={"webhook": "http://x/y", "watch": [{"who": "@nas", "minutes": 5}]}))
    w, store = Watch(lambda *a: None), Store()
    view = lambda *names: {"clients": [{"mac": "02:00:00:00:00:10", "known": True, "name": n} for n in names], "wan": None,   # noqa: E731
                           "devices": {"gw": {"polled": True, "reachable": True}}}
    look = lambda t, *n: [e["text"] for e in w.look(site, store, view(*n), [], False, t)]   # noqa: E731
    assert look(1000, "nas") == [] and look(1200) == [] and look(1301) == ["nas has gone"] and look(1400) == []
    assert look(1000 + 7200, "nas") == ["nas is here again after 2 h"]


def test_quiet_hours(root):
    site = edit_site(root / "s", lambda d: (d.update(alerts={"webhook": "http://x/y", "quiet": {"start": "22:00", "stop": "07:00"}}), d.setdefault("system", {}).update(zonename="UTC")))
    at = lambda h: dt.datetime(2026, 5, 5, h, tzinfo=dt.timezone.utc).timestamp()   # noqa: E731
    assert quiet(site, at(23)) and quiet(site, at(3)) and not quiet(site, at(12))
    sent = []
    w = Watch(lambda url, m: sent.append(m["message"]))
    e = lambda t, level: {"kind": "new", "text": t, "level": level, "at": 0}   # noqa: E731
    w.tell(site, [e("a phone", "info"), e("fire", "bad")], at(23))
    assert sent == ["fire"]
    for half in range(18):                     # it looks twice a minute, all night long
        w.tell(site, [], at(23) + half * 1800)
        assert quiet(site, at(23) + half * 1800) == (len(sent) == 1)
    assert sent == ["fire", "a phone"]
    assert Quiet(start="22:00", stop="07:00").urgent


# --- inside a device ----------------------------------------------------------------------

def test_inside(tmp_path):
    got = parse('c\tuhttpd\t{"values":{"main":{".type":"uhttpd",".name":"main",".index":0,".anonymous":false,"home":"/www","key":"/etc/k"},"cfg1":{".type":"cert",".name":"cfg1",".index":1,".anonymous":true,"days":"90"}}}\ns\tcron\t1\t0\np\tnano\n')
    assert got["configs"]["uhttpd"][0]["options"] == {"home": "/www", "key": {"$hidden": True}} and got["configs"]["uhttpd"][1]["name"] is None
    assert got["services"] == [{"name": "cron", "enabled": True, "running": False}] and got["packages"] == ["nano"]
    assert from_text("config a 'b'\n\tlist x '1'\n\tlist x '2'\n")[0]["options"] == {"x": ["1", "2"]}
    with TestClient(create_app(Config(tmp_path / "x", demo=True, monitor_interval=30))) as c:
        i = c.get("/api/sites/demo/devices/gw/inside").json()
        assert "network" in i["ours"] and "uhttpd" in i["configs"] and "uhttpd" not in i["ours"]
        assert "$hidden" in str(i["configs"]["wireless"]) and "demo-pass" not in str(i["configs"])
        assert c.get("/api/sites/demo/devices/gw/packages?q=top").json() == ["htop", "iftop"]
        assert c.get("/api/sites/demo/devices/gw/packages?q=;x").status_code == 422
