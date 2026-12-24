"""Sites connected over the internet."""
import re
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

from lcc import wireguard
from lcc.load import edit_site, load_facts, load_secrets, load_site
from lcc.monitor import _tunnels
from lcc.render import packages, render
from lcc.server import Config, create_app
from test_features import DEMO, files, root  # noqa: F401


@pytest.fixture
def two(root):
    """`s` and `b`, which has other addresses and another domain."""
    shutil.copytree(DEMO, root / "b")
    f = root / "b" / "site.yml"
    f.write_text(f.read_text().replace("192.168.", "172.20."))

    def change(d):
        d["title"] = "Berlin"
        d["dns"]["domain"] = "berlin.example"
    edit_site(root / "b", change)
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "two"], check=True)
    with TestClient(create_app(Config(root, monitor_interval=0))) as c:
        c.root = root
        yield c


def join(api, **more):
    return api.post("/api/sites/s/links", json={"to": {"site": "b", "share": ["lan"]}, "share": ["lan"], "endpoint": "s.example.org"} | more)


def out(root, site):
    s = load_site(root / site)
    return s, {f.dest: f for f in render(s, "gw", load_facts(root / site).get("gw"))}


def section(text, kind, name):
    body = re.split(r"\nconfig ", text.split(f"config {kind} '{name}'")[1])[0]
    got = {}
    for line in body.strip().splitlines():
        what, k, v = line.split(None, 2)
        if what == "list":
            got.setdefault(k, []).append(v.strip("'"))
        else:
            got[k] = v.strip("'")
    return got


def test_both_ends_fit_together(two):
    r = join(two)
    assert r.status_code == 200, r.text
    assert set(r.json()["commits"]) == {"s", "b"}
    (s, fs), (b, fb) = out(two.root, "s"), out(two.root, "b")
    ns, nb = fs["/etc/config/network"], fb["/etc/config/network"]
    assert ns.secret and nb.secret and "wireguard-tools" in packages(s, "gateway")[0]
    at_s, at_b = section(ns.content, "wireguard_sites", "sites_1_Berlin"), section(nb.content, "wireguard_sites", f"sites_1_{re.sub('[^A-Za-z0-9]', '_', b.links.peers[0].name)}")
    mine, theirs = section(ns.content, "interface", "sites"), section(nb.content, "interface", "sites")
    assert at_s["public_key"] == wireguard.public(theirs["private_key"]) and at_b["public_key"] == wireguard.public(mine["private_key"])
    assert at_s["preshared_key"] == at_b["preshared_key"]
    assert at_s["allowed_ips"] == [str(b.network("lan").address.network)] and at_b["allowed_ips"] == [str(s.network("lan").address.network)]
    # Only one end can be called: the other one calls, at the port the first listens on.
    assert "endpoint_host" not in at_s and (at_b["endpoint_host"], at_b["endpoint_port"]) == ("s.example.org", mine["listen_port"])
    # The router asks with an address the other end expects.
    assert mine["addresses"] == [f"{s.network('lan').router_ip}/32"]
    assert "/etc/lcc/dial.sh" in fb and "/etc/lcc/dial.sh" not in fs
    assert "file /etc/init.d/lcc-dial" in fb["/etc/lcc/own"].content            # and gone when it is not needed any more
    assert fb["/etc/lcc/dial"].content.splitlines()[1] == f"sites {at_b['public_key']} s.example.org {mine['listen_port']}"


def test_the_firewall_lets_through_what_takes_part(two):
    join(two)
    fw = out(two.root, "s")[1]["/etc/config/firewall"].content
    pairs = {(section(fw, "forwarding", n)["src"], section(fw, "forwarding", n)["dest"]) for n in re.findall(r"config forwarding '(.*?)'", fw)}
    assert {p for p in pairs if "sites" in p} == {("lan", "sites"), ("sites", "lan")}
    zone = section(fw, "zone", "sites")
    assert zone["input"] == zone["forward"] == "REJECT" and "masq" not in zone
    assert section(fw, "rule", "wan_links")["dest_port"] == "51821" and section(fw, "rule", "links_dns")["src"] == "sites"


def test_names_of_the_other_site(two):
    join(two)
    s, f = out(two.root, "s")
    main = f["/etc/config/dhcp"].content.split("config dhcp")[0]
    router = load_site(two.root / "b").network("lan").router_ip
    assert f"list server '/berlin.example/{router}'" in main and "list rebind_domain 'berlin.example'" in main and "option localservice '0'" in main
    # The other way round, its names end like nobody else's too.
    assert s.dns.domain in out(two.root, "b")[1]["/etc/config/dhcp"].content


def test_two_with_the_same_ending_do_without_names(two):
    edit_site(two.root / "b", lambda d: d["dns"].__setitem__("domain", load_site(two.root / "s").dns.domain))
    assert join(two).status_code == 200
    assert load_site(two.root / "s").links.peers[0].domain is None


def test_the_same_addresses_are_refused_and_nothing_is_written(two):
    f = two.root / "b" / "site.yml"
    f.write_text(f.read_text().replace("172.20.", "192.168."))
    before = [(two.root / n / "site.yml").read_bytes() for n in "sb"]
    r = join(two)
    assert r.status_code == 422 and "One of the two needs other addresses" in r.text
    assert before == [(two.root / n / "site.yml").read_bytes() for n in "sb"]
    assert not any("link" in k for k in load_secrets(two.root / "s" / "secrets.yml"))


def test_somebody_has_to_be_reachable(two):
    assert "reachable" in join(two, endpoint=None).text


def test_who_may_not_change_the_other_site(two):
    from lcc.access import Person
    from lcc.links import Sites
    ctl = two.app.state.ctl if hasattr(two.app.state, "ctl") else None
    who = Person("anna", {"s": "everything", "b": "everyday"})
    with pytest.raises(PermissionError, match="b"):
        Sites(ctl or type("C", (), {"site_names": lambda _: ["s", "b"]})(), who)["b"]
    with pytest.raises(KeyError):
        Sites(ctl or type("C", (), {"site_names": lambda _: ["s", "b"]})(), Person("eve", {"s": "everything"}))["b"]


def test_another_network_takes_part_and_the_other_end_hears_of_it(two):
    join(two)
    s = load_site(two.root / "s")
    more = next(n.name for n in s.networks if n.name != "lan")
    assert two.put("/api/sites/s/links/share", json={"share": ["lan", more], "endpoint": "new.example.org"}).status_code == 200
    peer = load_site(two.root / "b").links.peers[0]
    assert peer.networks == [s.network(n).address.network for n in ("lan", more)] and peer.endpoint == "new.example.org"
    assert two.put("/api/sites/s/links/share", json={"share": [more], "endpoint": "new.example.org"}).status_code == 200
    assert {(f.src, f.dest) for f in load_site(two.root / "s").firewall.forwardings if "sites" in (f.src, f.dest)} == {(more, "sites"), ("sites", more)}


def test_connecting_again_changes_nothing(two):
    join(two)
    assert join(two).json()["commits"] == {}


def test_the_end_of_it(two):
    before = [(two.root / n / "site.yml").read_text() for n in "sb"]
    had = [load_secrets(two.root / n / "secrets.yml") for n in "sb"]
    join(two)
    assert two.post("/api/sites/s/links/end", json={"name": "Berlin"}).status_code == 200
    assert [load_secrets(two.root / n / "secrets.yml") for n in "sb"] == had
    for n, was in zip("sb", before):
        s = load_site(two.root / n)
        assert s.links is None and not any("sites" in (f.src, f.dest) for f in s.firewall.forwardings)
    assert two.post("/api/sites/s/links/end", json={"name": "Berlin"}).status_code == 404


FAR = {"name": "Tax office", "public_key": wireguard.keypair()[1], "endpoint": "vpn.example.net", "port": 51820, "networks": ["10.99.0.0/24"], "preshared_key": wireguard.preshared()}


def test_a_place_of_somebody_else(two):
    r = two.post("/api/sites/s/links", json={"to": FAR, "share": ["lan"], "endpoint": "s.example.org"})
    assert r.status_code == 200, r.text
    s = load_site(two.root / "s")
    assert r.json()["ours"] == {"public_key": wireguard.public(s.links.private_key), "endpoint": "s.example.org", "port": 51821, "networks": [str(s.network("lan").address.network)]}
    assert FAR["preshared_key"] not in (two.root / "s" / "site.yml").read_text()


@pytest.mark.parametrize("change, words", [
    ({"networks": ["0.0.0.0/0"]}, "not the whole internet"), ({"networks": ["192.168.10.0/28"]}, "our network lan"),
    ({"public_key": "nonsense"}, "public_key"), ({"domain": "tax.example"}, "both the domain"), ({"networks": []}, "networks")])
def test_what_cannot_be(two, change, words):
    r = two.post("/api/sites/s/links", json={"to": FAR | change, "share": ["lan"], "endpoint": "s.example.org"})
    assert r.status_code == 422 and words in r.text, r.text


def test_nothing_of_it_without_links(root):
    f = files(root)
    assert "/etc/lcc/dial" not in f and "option localservice '1'" in f["/etc/config/dhcp"].content


def test_a_line_that_is_heard(two):
    join(two)
    s = load_site(two.root / "s")
    key = s.links.peers[0].public_key
    gw = lambda ago: {"wg": {"sites": {key: {"ago": ago, "rx": 5, "tx": 6}}}}   # noqa: E731
    assert _tunnels(s, gw(20)) == {"sites": {"Berlin": {"ago": 20, "rx": 5, "tx": 6, "up": True}}}
    assert not _tunnels(s, gw(900))["sites"]["Berlin"]["up"] and not _tunnels(s, gw(None))["sites"]["Berlin"]["up"] and _tunnels(s, {}) == {}


def test_a_network_with_another_name_still_takes_part(two):
    join(two)
    assert two.post("/api/sites/s/changes", json={"ops": [{"op": "rename", "collection": "networks", "key": "lan", "to": "office"}]}).status_code == 200
    assert load_site(two.root / "s").links.share == ["office"]


def test_a_phone_with_a_name_that_was_used_before(two):
    """The old one keeps its password, and neither takes the other's place."""
    two.post("/api/sites/s/vpn", json={"endpoint": "s.example.org"}).raise_for_status()
    for name in ("Anna phone", "Anna-phone"):
        two.post("/api/sites/s/vpn/peers", json={"name": name}).raise_for_status()
    v = load_site(two.root / "s").vpn
    assert v.peers[0].preshared_key != v.peers[1].preshared_key
    net = out(two.root, "s")[1]["/etc/config/network"].content
    assert len(set(re.findall(r"config wireguard_vpn '(.*)'", net))) == 2
