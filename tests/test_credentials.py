"""Logins for the Wi-Fi: individual passwords, users and certificates, on the
devices, in the API and in what the page sees."""
import base64
import plistlib
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12
from fastapi.testclient import TestClient

import lcc.actions
from lcc import credentials, pki
from lcc.load import edit_site, load_site
from lcc.render import packages
from lcc.server import Config, create_app
from lcc.store import Store
from test_features import files, root  # noqa: F401


def wlan(d, wid="visitors"):
    return next(w for w in d["wifi"]["wlans"] if w["id"] == wid)


def ppsk_off(d):
    wlan(d).pop("ppsk")


def all_off(d):
    ppsk_off(d)
    d["wifi"]["wlans"] = [w for w in d["wifi"]["wlans"] if w["id"] != "office"]
    d.pop("radius")


def one(cid, kind="password", wlan="", name="x", key="k", network="", vlan=0, until=0, serial=""):
    return {"id": cid, "kind": kind, "wlan": wlan, "name": name, "key": key, "network": network, "vlan": vlan, "until": until, "serial": serial}


def test_what_the_devices_get(root):
    f = files(root)
    wifi = f["/etc/config/wireless"].content
    assert wifi.count("option wpa_psk_file '/var/run/lcc-visitors.psk'") == 2             # both bands
    assert "option encryption 'wpa3-mixed'" in wifi and "option auth_server '127.0.0.1'" in wifi
    own = f["/etc/lcc/own"].content
    assert f["/etc/lcc/credentials.sh"].mode == "0755" and "file /etc/init.d/lcc-credentials" in own and "radiusd off" not in own
    assert f["/etc/lcc/radius/radiusd.conf"].secret and "/etc/rc.d/S18lcc-credentials" in f["/etc/sysupgrade.conf"].content
    ap = files(root, "ap-hall")
    assert "/etc/lcc/radius/radiusd.conf" not in ap and "option auth_server '192.168.10.1'" in ap["/etc/config/wireless"].content
    f = files(root, change=all_off)
    assert "wpa_psk_file" not in f["/etc/config/wireless"].content and "/etc/lcc/credentials.sh" not in f and "/etc/lcc/radius/radiusd.conf" not in f
    assert "credentials" not in f["/etc/lcc/own"].content                                 # so they go from the device


def test_packages(root):
    site = load_site(root / "s")
    gw, ap = packages(site, "gateway"), packages(site, "ap")
    assert {"wpad-mbedtls", "hostapd-utils", "freeradius3"} <= set(gw[0]) and "wpad-basic-mbedtls" in gw[1]
    assert "wpad-mbedtls" in ap[0] and "freeradius3" not in ap[0]
    site = edit_site(root / "s", all_off)
    assert not {"hostapd-utils", "freeradius3"} & set(packages(site, "gateway")[0])


def test_only_where_the_wifi_is_sent(root):
    site = edit_site(root / "s", lambda d: (wlan(d).update(devices=["ap-hall"]), wlan(d, "office").update(devices=["ap-hall"])))
    have = [one("p1", wlan="visitors", key="kk"), one("p2", wlan="visitors", key="k2", until=50), one("p3", wlan="gone"),
            one("c1", "certificate", name="anna", key="", network="things", vlan=20), one("l1", "login", name="ben", key="secret'\\x")]
    gw, ap = credentials.listing(site, "gw", have, Store()), credentials.listing(site, "ap-hall", have)
    assert ap.startswith("key visitors 0 0 p1 kk\nkey visitors 50 0 p2 k2\neap wifi_office_5g\nuser 0 20 c1")
    assert "secret" not in ap                                                             # an access point does not need it
    assert "key " not in gw and "+users ben Cleartext-Password := 'secret\\'\\\\x'" in gw and '+users \tTunnel-Type = VLAN' in gw
    assert "+ca.pem -----BEGIN X509 CRL-----" in gw


def test_a_network_that_was_renamed_or_is_gone(root):
    site = load_site(root / "s")
    line = lambda **k: [x for x in credentials.listing(site, "ap-hall", [one("c1", "certificate", name="anna", key="", **k)]).splitlines() if x.startswith("user")]  # noqa: E731
    assert line(network="was_things", vlan=20)[0].startswith("user 0 20 c1")              # known by its VLAN
    assert line(network="gone", vlan=99) == []                                            # never into another one instead


def test_a_renewal_is_told_apart(root):
    site, mark = load_site(root / "s"), lambda **k: credentials.listing(site, "ap-hall", [one("c1", "certificate", name="a", **k)]).split("user ")[1].split()[2]  # noqa: E731
    assert mark(serial="1") != mark(serial="2") and mark(serial="1") == mark(serial="1", until=5)


@pytest.mark.parametrize("wid,change,says", [
    ("visitors", {"encryption": "sae-mixed"}, "need WPA2"), ("visitors", {"only": ["@nas"]}, "either an allow list"),
    ("visitors", {"bands": ["6g"]}, "6 GHz"), ("main", {"assign_network": True}, "network per user"),
    ("main", {"radius": "x"}, "only decides with 802.1X"), ("office", {"radius": "nobody"}, "no RADIUS server")])
def test_what_does_not_go_together(root, wid, change, says):
    with pytest.raises(ValueError, match=says):
        edit_site(root / "s", lambda d: wlan(d, wid).update(change))


def test_enterprise_needs_a_server(root):
    with pytest.raises(ValueError, match="RADIUS"):
        edit_site(root / "s", lambda d: d.pop("radius"))


def test_a_server_elsewhere(root):
    def change(d):
        d["wifi"]["radius_servers"] = [{"name": "HQ", "address": "10.9.0.5", "secret": d["radius"]["secret"]}]
        wlan(d, "office")["radius"] = "HQ"
        d.pop("radius")
    f = files(root, change=change)
    assert "option auth_server '10.9.0.5'" in f["/etc/config/wireless"].content and "/etc/lcc/radius/radiusd.conf" not in f
    assert "freeradius3" not in packages(load_site(root / "s"), "gateway")[0]


def test_what_the_camera_reads(root):
    w = next(w for w in load_site(root / "s").wifi.wlans if w.id == "visitors").model_copy(update={"ssid": 'Pub; "1:2"', "hidden": True})
    assert credentials.wifi_text(w, "a,b") == 'WIFI:T:WPA;S:Pub\\; \\"1\\:2\\";P:a\\,b;H:true;;'
    keys = {credentials.make_key() for _ in range(200)}
    assert len(keys) == 200 and all(len(k) == 14 and not set(k) & set("il1o0") for k in keys)


@pytest.fixture
def house(root, monkeypatch):
    """The API with devices that keep their list. `lists` is what they have."""
    lists, down = {}, set()

    def shell(site, dev, cmd, seconds, ssh, given=None, **k):
        if dev in down:
            raise RuntimeError(f"{dev} did not answer in time")
        if "/etc/lcc/credentials" in cmd:
            assert not any(x.split()[5] in cmd for x in given.splitlines() if x.startswith("key"))     # no password on a command line
            lists[dev] = given
        else:
            lists["cut"] = cmd
        return "done\n"
    monkeypatch.setattr(lcc.actions, "shell", shell)
    app = create_app(Config(sites=root, monitor_interval=0, data=root / "data"))
    app.state.lists, app.state.down = lists, down
    return app


S = "/api/sites/s"


def new(api, **k):
    r = api.post(f"{S}/credentials", json={"minutes": 0, **k})
    return r.json() if r.status_code == 200 else r


def test_a_password_comes_and_goes(house):
    api, lists = TestClient(house), house.state.lists
    anna = new(api, kind="password", wlan="visitors", name=" Anna ", minutes=2880)
    ben = new(api, kind="password", wlan="visitors", name="Ben")
    assert anna["name"] == "Anna" and anna["qr"].startswith("<svg") and anna["failed"] == {} and anna["password"] != ben["password"]
    assert base64.b64decode(anna["png"]).startswith(b"\x89PNG")          # for a chat, which takes no SVG
    assert set(lists) == {"gw", "ap-hall"} and all(anna["password"] in t and ben["password"] in t for t in lists.values())
    for bad in ({"wlan": "visitors", "name": "anna"}, {"wlan": "main", "name": "Eve"}, {"wlan": "visitors", "name": "Eve", "password": ben["password"]},
                {"wlan": "visitors", "name": "Eve", "network": "nowhere"}):
        assert new(api, kind="password", **bad).status_code == 422, bad
    got = api.get(f"{S}/credentials").json()
    assert [g["name"] for g in got] == ["Anna", "Ben"] and "key" not in got[0] and abs(got[0]["until"] - time.time() - 172800) < 5 and got[1]["until"] == 0
    assert api.post(f"{S}/credentials/{anna['id']}/show").json()["password"] == anna["password"]
    assert api.patch(f"{S}/credentials/{ben['id']}", json={"name": "Benno", "minutes": 60}).json()["until"] > time.time()
    assert api.delete(f"{S}/credentials/{anna['id']}").json() == {"name": "Anna", "failed": {}}
    assert all(anna["password"] not in t and ben["password"] in t for t in lists.values())
    assert api.post(f"{S}/credentials/{anna['id']}/show").status_code == 404
    site = "".join(p.read_text(errors="replace") for p in house.state.controller.site_dir("s").rglob("*") if p.is_file())
    assert ben["password"] not in site and "Benno" not in site                 # never part of the site


def test_a_certificate(house):
    api, lists, store = TestClient(house), house.state.lists, house.state.controller.store("s")
    anna = new(api, kind="certificate", name="anna.meyer", network="things")
    key, cert, more = pkcs12.load_key_and_certificates(base64.b64decode(anna["p12"]), anna["password"].encode())
    ca = x509.load_pem_x509_certificate(anna["ca"].encode())
    cert.verify_directly_issued_by(ca)
    assert cert.subject.rfc4514_string() == "CN=anna.meyer" and more[0] == ca and anna["ssids"] == ["Demo-Office"]
    parts = plistlib.loads(base64.b64decode(anna["profile"]))["PayloadContent"]
    assert any(p.get("SSID_STR") == "Demo-Office" and p["EAPClientConfiguration"]["TLSTrustedServerNames"] == ["radius.lan"] for p in parts)
    again = api.post(f"{S}/credentials/{anna['id']}/show").json()
    assert "p12" not in again and "profile" not in again                       # its key is not kept anywhere
    assert " 20 " in next(x for x in lists["ap-hall"].splitlines() if x.endswith(" anna.meyer"))
    assert new(api, kind="certificate", name="Anna Meyer").status_code == 422 and new(api, kind="login", name="ANNA.meyer").status_code == 422

    crl = lambda: x509.load_pem_x509_crl(store.note("crl").encode())          # noqa: E731
    before = lists["ap-hall"]
    renewed = api.post(f"{S}/credentials/{anna['id']}/renew", json={}).json()
    assert renewed["p12"] != anna["p12"] and crl().get_revoked_certificate_by_serial_number(cert.serial_number)
    assert lists["ap-hall"] != before                                          # so whoever has the old one is out
    second = pkcs12.load_key_and_certificates(base64.b64decode(renewed["p12"]), renewed["password"].encode())[1]
    assert not crl().get_revoked_certificate_by_serial_number(second.serial_number)
    api.delete(f"{S}/credentials/{anna['id']}")
    assert len(list(crl())) == 2 and "anna.meyer" not in lists["gw"]
    assert api.get(f"{S}/credentials/authority").json() == {"ca": anna["ca"], "fingerprint": pki.fingerprint(anna["ca"]), "server": "radius.lan", "revoked": 2}


def test_a_user(house):
    api, lists = TestClient(house), house.state.lists
    carl = new(api, kind="login", name="carl", password="it's \"x\\y")
    assert "+users carl Cleartext-Password := 'it\\'s \"x\\\\y'" in lists["gw"] and carl["password"] not in lists["ap-hall"]
    profile = plistlib.loads(base64.b64decode(carl["profile"]))["PayloadContent"]
    assert any((p.get("EAPClientConfiguration") or {}).get("UserPassword") == carl["password"] for p in profile)
    assert new(api, kind="login", name="new\nline").status_code == 422 and new(api, kind="login", name="dora", password="ten\ncharacters").status_code == 422


def test_the_list_stays_the_same(house):
    """A poll compares it: another one each time would mean sending it for ever."""
    ctl, api = house.state.controller, TestClient(house)
    x = new(api, kind="certificate", name="anna")
    new(api, kind="certificate", name="ben")
    api.delete(f"{S}/credentials/{x['id']}")
    site, store = load_site(ctl.site_dir("s")), ctl.store("s")
    assert len({credentials.listing(site, "gw", store.credentials(), store) for _ in range(3)}) == 1


def test_a_box_that_was_away_catches_up(house):
    ctl, api, lists = house.state.controller, TestClient(house), house.state.lists
    g = new(api, kind="password", wlan="visitors", name="Anna")
    house.state.down.add("ap-hall")
    assert list(api.delete(f"{S}/credentials/{g['id']}").json()["failed"]) == ["ap-hall"]
    assert g["password"] in lists["ap-hall"] and g["password"] not in lists["gw"]
    house.state.down.clear()
    site, digest = load_site(ctl.site_dir("s")), credentials.digest
    right = digest(lists.pop("gw"))
    credentials.settle(ctl, "s", site, {"clients": []}, {"ap-hall": {"credentials": digest(lists["ap-hall"])}, "gw": {"credentials": right}}, time.time())
    assert set(lists) == {"ap-hall"} and g["password"] not in lists["ap-hall"]            # and the other one is left alone
    lists.clear()
    credentials.settle(ctl, "s", site, {"clients": []}, {"ap-hall": {}, "gw": {"credentials": right}}, time.time())
    assert lists == {}                                                         # never applied: nothing to send it to


def test_running_out_and_no_waiting(house):
    ctl, api = house.state.controller, TestClient(house)
    a = new(api, kind="password", wlan="visitors", name="Anna", minutes=60)
    new(api, kind="password", wlan="visitors", name="Ben")
    c = new(api, kind="certificate", name="scanner", minutes=60)
    assert "Expiration := " in house.state.lists["gw"]
    site, store = load_site(ctl.site_dir("s")), ctl.store("s")
    seen = {"clients": [{"mac": "02:00:00:00:00:99", "waiting": True, "login": {"id": a["id"], "name": "Anna"}}, {"mac": "02:00:00:00:00:98", "waiting": True}]}
    credentials.settle(ctl, "s", site, seen, {}, time.time())
    assert "allow 02:00:00:00:00:99 " in house.state.lists["cut"] and "98" not in house.state.lists["cut"]
    assert [bool(x["seen"]) for x in store.credentials()] == [True, False, False]
    credentials.settle(ctl, "s", site, {"clients": []}, {}, time.time() + 3700)
    assert {g["name"]: bool(g["paused"]) for g in store.credentials()} == {"Anna": True, "Ben": False, "scanner": True} and not store.revoked() and c["id"]
    assert "has run out and is paused" in store.events()[0]["text"]
    many = len(store.events())
    credentials.settle(ctl, "s", site, {"clients": []}, {}, time.time() + 7200)
    assert len(store.events()) == many                                         # said once
    for x in store.credentials():
        if x["name"] != "Ben":
            store.drop_credential(x["id"])
    credentials.applied(ctl, "s", edit_site(ctl.site_dir("s"), ppsk_off), ["gw"])
    assert [g["name"] for g in store.credentials()] == ["Ben"]                 # switched off, so still there
    credentials.applied(ctl, "s", edit_site(ctl.site_dir("s"), lambda d: d["wifi"].update(wlans=[w for w in d["wifi"]["wlans"] if w["id"] != "visitors"])), ["gw"])
    assert store.credentials() == []                                           # they go with their Wi-Fi


def crl_of(store):
    return {r.serial_number for r in x509.load_pem_x509_crl(store.note("crl").encode())}


@pytest.mark.parametrize("kind", ["password", "login", "certificate"])
def test_paused_nobody_gets_in_and_resumed_it_is_the_same_one(house, kind):
    api, lists, store = TestClient(house), house.state.lists, house.state.controller.store("s")
    more = {"wlan": "visitors"} if kind == "password" else {}
    new(api, kind=kind, name="ben", **more)                                    # somebody else, who notices nothing
    anna = new(api, kind=kind, name="anna", **more)
    before, url = dict(lists), f"{S}/credentials/{anna['id']}"
    stored = lambda: next(c for c in store.credentials() if c["name"] == "anna")                      # noqa: E731
    said = lambda: next(c for c in api.get(f"{S}/credentials").json() if c["name"] == "anna")           # noqa: E731
    was = stored()
    inside = lambda: any(x.startswith(("key ", "user ", "+users ")) and (anna["id"] in x or "anna" in x) for t in (lists["gw"], lists["ap-hall"]) for x in t.splitlines())  # noqa: E731
    assert inside()

    r = api.patch(url, json={"paused": True}).json()
    assert r["paused"] > 0 and r["failed"] == {} and not inside() and "was paused" in store.events()[0]["text"]
    assert all(f"off {anna['id']}\n" in lists[d] for d in ("gw", "ap-hall")) and (kind == "certificate" or was["key"] not in lists["gw"] + lists["ap-hall"])
    assert "key" not in (g := said()) and g["paused"] == r["paused"]
    if kind == "certificate":                                                  # it is still a good one, so the server has to be told
        assert crl_of(store) == {int(was["serial"], 16)} and store.revoked() == []
    api.patch(url, json={"paused": True, "name": None})
    assert said()["paused"] == r["paused"]      # since when does not move
    assert len([e for e in store.events() if "was paused" in e["text"]]) == 1

    assert api.patch(url, json={"paused": False}).json()["paused"] == 0
    assert stored() == was and "was resumed" in store.events()[0]["text"]
    part = lambda t: [x for x in t.splitlines() if not x.startswith("+ca.pem")]                    # noqa: E731
    assert {d: part(t) for d, t in lists.items()} == {d: part(t) for d, t in before.items()}
    if kind == "certificate":
        assert crl_of(store) == set()
    api.patch(url, json={"paused": True})
    api.delete(url)
    assert f"off {anna['id']}" not in lists["gw"] and len(store.credentials()) == 1
    if kind == "certificate":                                                  # and revoked it stays
        assert crl_of(store) == {int(was["serial"], 16)}


def test_resumed_after_its_time(house):
    ctl, api = house.state.controller, TestClient(house)
    a = new(api, kind="password", wlan="visitors", name="Anna", minutes=60)
    url, store = f"{S}/credentials/{a['id']}", ctl.store("s")
    store.put_credential(store.credentials()[0] | {"until": int(time.time()) - 5})
    credentials.settle(ctl, "s", load_site(ctl.site_dir("s")), {"clients": []}, {}, time.time())
    r = api.patch(url, json={"paused": False})
    assert r.status_code == 422 and "its time is over" in r.text and store.credentials()[0]["paused"]
    assert api.patch(url, json={"paused": False, "minutes": 60}).json()["until"] > time.time() and a["password"] in house.state.lists["gw"]
    api.patch(url, json={"paused": True})
    assert api.patch(url, json={"minutes": 0}).json()["paused"]                # another end is not a yes
    assert api.post(url + "/renew", json={}).json()["password"] not in house.state.lists["gw"]


def test_paused_ones_do_not_count(house, monkeypatch):
    monkeypatch.setitem(credentials.MOST, "password", 1)
    api = TestClient(house)
    a = new(api, kind="password", wlan="visitors", name="Anna")
    assert "pause or revoke one" in new(api, kind="password", wlan="visitors", name="Ben").text
    api.patch(f"{S}/credentials/{a['id']}", json={"paused": True})
    assert new(api, kind="password", wlan="visitors", name="Ben")["name"] == "Ben"
    assert api.patch(f"{S}/credentials/{a['id']}", json={"paused": False}).status_code == 422


def test_paused_for_a_controller_that_takes_over(house):
    """What the first one did last only the devices know. Paused is not revoked,
    and what is paused here is not let in by a device that was away."""
    api, lists, first = TestClient(house), house.state.lists, house.state.controller.store("s")
    site = load_site(house.state.controller.site_dir("s"))
    ids = {n: new(api, kind="password", wlan="visitors", name=n)["id"] for n in ("Anna", "Ben", "Clara")}
    second = Store()
    for c in first.credentials():
        second.put_credential(c | ({"paused": 7} if c["name"] == "Clara" else {}))
    api.patch(f"{S}/credentials/{ids['Anna']}", json={"paused": True})
    api.delete(f"{S}/credentials/{ids['Ben']}")
    assert credentials.learn(second, site, {d: lists[d] for d in ("gw", "ap-hall")}) == (1, 1)
    got = {c["name"]: c["paused"] for c in second.credentials()}
    assert set(got) == {"Anna", "Clara"} and got["Anna"] > 7 and got["Clara"] == 7
    assert credentials.learn(second, site, {d: lists[d] for d in ("gw", "ap-hall")}) == (0, 0)


def test_paused_in_a_backup(house):
    api, store, other, old = TestClient(house), house.state.controller.store("s"), Store(), Store()
    a = new(api, kind="password", wlan="visitors", name="Anna")
    api.patch(f"{S}/credentials/{a['id']}", json={"paused": True})
    got = credentials.pack(store)
    assert credentials.unpack(other, got) and other.credentials() == store.credentials() and other.credentials()[0]["paused"]
    was = {**got, "list": [{k: v for k, v in c.items() if k != "paused"} for c in got["list"]]}       # from before there was a pause
    assert credentials.unpack(old, was) and old.credentials()[0]["paused"] == 0
    with pytest.raises(ValueError):
        credentials.unpack(Store(), {**got, "list": [got["list"][0] | {"paused": "no"}]})


def test_whose_login_it_came_with():
    store = Store()
    for c in (one("p1", name="Anna"), one("c1", "certificate", name="anna"), one("l1", "login", name="ben")):
        store.put_credential(c | {"made": 1, "seen": 0})
    came = [{"mac": "a", "login": {"key": "p1"}}, {"mac": "b", "login": {"key": "p9"}}, {"mac": "c"}, {"mac": "d", "login": {"user": "anna"}},
            {"mac": "e", "login": {"user": "dora", "external": True}}]
    credentials.name_them(store, came)
    assert [c.get("login") for c in came] == [{"id": "p1", "name": "Anna", "kind": "password"}, None, None, {"id": "c1", "name": "anna", "kind": "certificate"}, {"name": "dora", "kind": "external"}]


def test_into_a_new_controller_but_never_over_one(house):
    api, store, other = TestClient(house), house.state.controller.store("s"), Store()
    x = new(api, kind="certificate", name="anna")
    new(api, kind="password", wlan="visitors", name="Ben")
    api.delete(f"{S}/credentials/{x['id']}")
    got = credentials.pack(store)
    assert credentials.unpack(other, got) and other.credentials() == store.credentials() and other.revoked() == store.revoked()
    assert other.note("ca_key") == store.note("ca_key") and not credentials.unpack(other, got)
