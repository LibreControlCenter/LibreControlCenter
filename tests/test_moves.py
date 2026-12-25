"""Known clients under a new MAC address: what the controller makes of what it
sees, and what the router is told. The router's own part is in tests/lab."""
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from lcc import apart, credentials, findings, moves
from lcc.load import edit_site, load_site
from lcc.server import Config, create_app
from lcc.store import Store
from test_credentials import one
from test_features import files, root  # noqa: F401

PHONE, NEW, NEXT = "02:11:11:11:11:01", "02:22:22:22:22:01", "02:22:22:22:22:02"


class Ctl:
    def __init__(self):
        self.s, self.together = Store(), {}

    def store(self, name):
        return self.s


def phone(d, network="visitors", **more):
    d["clients"].append({"name": "phone", "mac": PHONE, "network": network, "host": 50} | more)


def seen(*clients):
    return {"clients": [{"known": False, "network": "visitors"} | c for c in clients]}


def came(mac, **more):
    return {"mac": mac, "login": {"id": "p1", "name": "Anna", "kind": "password"}} | more


@pytest.fixture
def there(root):   # noqa: F811
    site, ctl = edit_site(root / "s", phone), Ctl()
    ctl.s.put_credential(one("p1", wlan="visitors", name="Anna") | {"made": 1, "client": "phone"})
    return site, ctl


def test_a_new_address_with_its_own_password(there):
    site, ctl = there
    got = seen(came(NEW, hostname="Annas-Phone"))
    assert moves.take(ctl, "s", site, got, {}, 1000) == []
    c = got["clients"][0]
    assert c["known"] and c["name"] == "phone" and c["moved"]
    assert site.macs_of(site.client("phone")) == [PHONE, NEW] and site.client("phone").all_macs == [PHONE]
    text = credentials.listing(site, site.gateway.name, ctl.s.credentials(), ctl.s)
    assert "mine p1 phone\n" in text and f"is {NEW} phone password\n" in text


def test_what_the_router_did_alone(there):
    site, ctl = there
    moves.take(ctl, "s", site, seen(), {site.gateway.name: {"moves": [f"{NEW} phone 900 p1", f"{NEXT} phone 950 other", "rubbish"]}}, 1000)
    assert [x["mac"] for x in ctl.s.learned()] == [NEW]


def test_an_address_the_device_was_built_with_is_another_device(there):
    site, ctl = there
    got = seen(came("00:00:5e:00:53:01"))
    moves.take(ctl, "s", site, got, {}, 1000)
    assert not got["clients"][0]["known"] and ctl.s.learned() == []


def test_two_at_once_are_not_one(there):
    site, ctl = there
    both = lambda: seen(came(NEW), came(NEXT))     # noqa: E731
    assert moves.take(ctl, "s", site, both(), {}, 1000) == [] and ctl.s.learned() == []
    e = moves.take(ctl, "s", site, both(), {}, 1000 + moves.TWICE + 1)
    assert "Two devices" in e[0]["text"] and ctl.s.credentials()[0]["client"] == ""
    # Told once, and not guessed again.
    assert moves.take(ctl, "s", site, both(), {}, 3000) == [] and ctl.s.credentials()[0]["client"] == ""


def test_the_router_saw_two_at_once(there):
    site, ctl = there
    e = moves.take(ctl, "s", site, seen(), {site.gateway.name: {"moves": ["two p1 990"]}}, 1000)
    assert len(e) == 1 and ctl.s.credentials()[0]["client"] == ""


def test_another_name_is_another_device(there):
    site, ctl = there
    moves.take(ctl, "s", site, seen(came(NEW, hostname="Annas-Phone")), {}, 1000)
    got = seen(came(NEXT, hostname="Tablet"))
    e = moves.take(ctl, "s", site, got, {}, 2000)
    assert "Tablet" in e[0]["text"] and not got["clients"][0]["known"]
    assert {x["mac"]: x["how"] for x in ctl.s.learned()} == {NEW: "password", NEXT: "not"}
    assert ctl.s.credentials()[0]["client"] == ""


def test_that_is_not_it(there):
    site, ctl = there
    ctl.s.put_learned([{"mac": NEW, "client": "phone", "how": "not", "at": 1, "last": 1, "says": ""}])
    got = seen(came(NEW))
    moves.take(ctl, "s", site, got, {site.gateway.name: {"moves": [f"{NEW} phone 900 p1"]}}, 1000)
    assert not got["clients"][0]["known"] and f"not {NEW} phone\n" in credentials.listing(site, site.gateway.name, ctl.s.credentials(), ctl.s)


def test_by_its_name_only_if_nothing_depends_on_it(there):
    site, ctl = there
    ctl.s.drop_credential("p1")
    stranger = {"mac": NEW, "hostname": "phone", "maybe": "phone"}
    got = seen(stranger)
    moves.take(ctl, "s", site, got, {}, 1000)
    assert got["clients"][0]["known"] and ctl.s.learned()[0]["how"] == "name"
    for wrong in ({"mac": "00:00:5e:00:53:01"}, {"network": "lan"}, {"banned": True}):
        ctl.s.forget_learned([NEW])
        got = seen(stranger | wrong)
        moves.take(ctl, "s", site, got, {}, 1000)
        assert not got["clients"][0]["known"], wrong
    got = seen(stranger, stranger | {"mac": NEXT})       # two that say they are
    moves.take(ctl, "s", site, got, {}, 1000)
    assert ctl.s.learned() == []


@pytest.mark.parametrize("where, change", [
    ("firewall", lambda d: d["firewall"].setdefault("rules", []).append({"id": "r", "options": {"name": "r", "src": "visitors", "src_mac": "@phone", "target": "ACCEPT"}})),
    ("firewall", lambda d: (d.setdefault("groups", []).append({"name": "kids", "members": ["phone"]}),
                            d["firewall"].setdefault("rules", []).append({"id": "r", "options": {"name": "r", "src": "visitors", "src_mac": "@kids", "target": "ACCEPT"}}))),
    ("limits", lambda d: d.setdefault("limits", []).append({"who": "@phone", "minutes": 60})),
    ("banned", lambda d: d.setdefault("banned", []).append({"mac": PHONE})),
])
def test_what_depends_on_a_client(root, where, change):   # noqa: F811
    site = edit_site(root / "s", lambda d: (phone(d), change(d)))
    assert where in moves.rights(site, site.client("phone"))
    ctl, got = Ctl(), seen({"mac": NEW, "hostname": "phone", "maybe": "phone"})
    moves.take(ctl, "s", site, got, {}, 1000)
    assert not got["clients"][0]["known"] and where in got["clients"][0]["rights"]


def test_nothing_depends_on_it(there):
    site, _ = there
    assert moves.rights(site, site.client("phone")) == []


def test_whose_password_it_is_is_found_out(there):
    site, ctl = there
    ctl.s.put_credential(ctl.s.credentials()[0] | {"client": ""})
    got = seen(came(PHONE, known=True, name="phone"))
    e = moves.take(ctl, "s", site, got, {}, 1000)
    assert "belongs to phone" in e[0]["text"] and ctl.s.credentials()[0]["client"] == "phone"


def test_but_not_if_something_depends_on_it(root):   # noqa: F811
    site, ctl = edit_site(root / "s", lambda d: (phone(d), d.setdefault("limits", []).append({"who": "@phone", "minutes": 60}))), Ctl()
    ctl.s.put_credential(one("p1", wlan="visitors", name="Anna") | {"made": 1})
    got = seen(came(PHONE, known=True, name="phone"))
    assert moves.take(ctl, "s", site, got, {}, 1000) == [] and ctl.s.credentials()[0]["client"] == ""
    moves.hints(site, ctl.s, got["clients"])
    assert got["clients"][0]["password_of"] == "p1"


def test_what_the_router_gets(root):   # noqa: F811
    was = files(root)
    assert "/etc/lcc/moves.uc" not in was and "/var/run/lcc-hosts" not in was["/etc/config/dhcp"].content
    f = files(root, change=lambda d: (phone(d, options=["3,10.0.0.9"]), d.setdefault("limits", []).append({"who": "@phone", "down_kbit": 9000}),
              d["firewall"].setdefault("rules", []).append({"id": "r", "options": {"name": "r", "src": "visitors", "src_mac": ["@phone", "02:33:33:33:33:33"], "target": "ACCEPT"}})))
    assert f"phone " in f["/etc/lcc/movers"].content and f"own_phone {PHONE}\n" in f["/etc/lcc/movers"].content
    dhcp, fw, cut = (f[x].content for x in ("/etc/config/dhcp", "/etc/config/firewall", "/etc/lcc/cut.sh"))
    assert "config domain 'host_phone'" in dhcp and "config host 'host_phone'" not in dhcp and "option dhcphostsfile '/var/run/lcc-hosts'" in dhcp
    assert PHONE not in dhcp and "config host 'host_" in dhcp                  # the others as before
    assert fw.count(f"list entry '{PHONE}'") == 1 and "list entry '02:33:33:33:33:33'" in fw and f"src_mac '{PHONE}'" not in fw
    assert f"ether saddr {{ {PHONE} }}" not in cut and "ether saddr @mac_" in cut and "moves.uc sets" in cut
    assert "file /etc/init.d/lcc-moves" in f["/etc/lcc/own"].content and "/etc/rc.d/S18lcc-moves" in f["/etc/sysupgrade.conf"].content


def test_all_but_it(root):   # noqa: F811
    """A rule for everybody except one follows that one, too."""
    fw = files(root, change=lambda d: (phone(d), d["firewall"].setdefault("rules", []).append(
        {"id": "r", "options": {"name": "r", "src": "visitors", "src_mac": [f"!{PHONE}", "!02:33:33:33:33:33"], "target": "REJECT"}})))["/etc/config/firewall"].content
    assert fw.count(f"list entry '{PHONE}'") == 1 and "option ipset '!mac_" in fw and "src_mac '!" not in fw


def test_what_was_said_about_it_goes_with_it(root):   # noqa: F811
    site = edit_site(root / "s", lambda d: (phone(d), d.setdefault("detection", {}).update(fine=[{"kind": "scan", "who": PHONE}])))
    s, f = Store(), {"whose": NEW, "ip": None, "kind": "scan", "subject": "x"}
    assert not findings.fine(moves.overlay(site, s), f) and apart.macs_of(site, NEW) == [NEW]
    s.put_learned([{"mac": NEW, "client": "phone", "how": "password", "at": 1, "last": 1, "says": ""}])
    assert findings.fine(moves.overlay(site, s), f) and apart.macs_of(site, NEW) == apart.macs_of(site, PHONE) == [PHONE, NEW]


def test_what_is_said_now_counts_for_the_next_address(root):   # noqa: F811
    edit_site(root / "s", phone)
    for args in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "start"]):
        subprocess.run(["git", "-C", str(root), *args], check=True)
    app = create_app(Config(root, monitor_interval=0, demo=True))
    api, ctl = TestClient(app), app.state.controller
    s = ctl.store("s")
    s.put_learned([{"mac": NEW, "client": "phone", "how": "password", "at": 1, "last": 1, "says": ""}])
    now = int(time.time())
    findings.book(ctl.running("s"), s, [findings._hit("scan", "probing", "ports", "likely", now, "suspect", NEW, "192.0.2.9", "phone", "192.0.2.10")])
    assert api.post(f"/api/sites/s/findings/{s.findings('1 = 1')[0]['id']}/fine").status_code == 200
    assert [x.who for x in ctl.running("s").detection.fine] == [PHONE]
    # Isolated under one address and again under the next: it is once, and one tap ends it.
    for mac in (PHONE, NEW):
        assert api.post("/api/sites/s/isolated", json={"mac": mac}).status_code == 200
    assert [x["macs"] for x in apart.listed(ctl, "s", ctl.running("s"))] == [[PHONE, NEW]]
    assert api.delete(f"/api/sites/s/isolated/{NEW}").status_code == 200 and apart.listed(ctl, "s", ctl.running("s")) == []


def test_a_client_elsewhere_changes_nothing(root):   # noqa: F811
    f = files(root, change=lambda d: phone(d, network="lan"))
    assert "/etc/lcc/moves.uc" not in f and "config host 'host_phone'" in f["/etc/config/dhcp"].content


def test_a_controller_that_takes_over_learns_it_from_the_router(there):
    site, ctl = there
    moves.take(ctl, "s", site, seen(came(NEW)), {}, 1000)
    text, fresh = credentials.listing(site, site.gateway.name, ctl.s.credentials(), ctl.s), Store()
    credentials.learn(fresh, site, {site.gateway.name: text})
    assert fresh.credentials()[0]["client"] == "phone" and [(x["mac"], x["how"]) for x in fresh.learned()] == [(NEW, "password")]


def test_a_rename_takes_it_along(there):
    _, ctl = there
    ctl.s.put_learned([{"mac": NEW, "client": "phone", "how": "password", "at": 1, "last": 1, "says": ""}])
    ctl.s.renamed("phone", "annas-phone")
    assert ctl.s.learned()[0]["client"] == "annas-phone" == ctl.s.credentials()[0]["client"]


def test_while_an_access_point_is_the_router(root):   # noqa: F811
    site = edit_site(root / "s", phone)
    s = Store()
    s.put_learned([{"mac": NEW, "client": "phone", "how": "password", "at": 1, "last": 1, "says": ""}])
    moves.overlay(site, s)
    if site.spare:
        assert NEW in site.stood_in().macs_of(site.client("phone"))
