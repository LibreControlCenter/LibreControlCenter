"""An access point is gone, and with it everything it knew."""
import subprocess

import pytest
from fastapi.testclient import TestClient

from lcc import state, stolen
from lcc.load import edit_site, load_facts, load_secrets, load_site
from lcc.render import render
from test_credentials import S, house, new, wlan  # noqa: F401
from test_features import root  # noqa: F401

URL = f"{S}/devices/ap-hall/stolen"


def commit(root, what="more"):
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", what], check=True)
    return state.head(root / "s")


def two(d):
    """A second access point, and what makes it less simple: one password for
    two Wi-Fis, one in plain text, one Wi-Fi each has for itself."""
    d["devices"].append({"name": "ap-attic", "role": "ap", "address": "192.168.10.3", "ports": {"lan": "lan"},
                         "radios": {"2g": {"path": "a"}, "5g": {"path": "b"}}})
    d["wifi"]["wlans"] += [
        {"id": "hall", "ssid": "Only-Hall", "network": "lan", "bands": ["2g"], "encryption": "sae", "key": "in-plain-text-1", "devices": ["ap-hall"]},
        {"id": "attic", "ssid": "Only-Attic", "network": "lan", "bands": ["2g"], "encryption": "sae", "key": "never-in-the-hall", "devices": ["ap-attic"]},
        {"id": "same", "ssid": "Same-Password", "network": "lan", "bands": ["2g"], "encryption": "sae", "key": "in-plain-text-1", "devices": ["ap-attic"]}]


def on(root, device):
    s = load_site(root / "s")
    return "\n".join(f.content for f in render(s, device, load_facts(root / "s").get(device)))


def test_the_hash_is_the_one_openwrt_reads():
    # What `openssl passwd -6 -salt SALT PASSWORD` answers
    assert stolen.crypt("Hello world!", "saltstring") == "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
    a, b = stolen.crypt("x"), stolen.crypt("x")
    assert a != b and a.startswith("$6$") and len(a) == 3 + 16 + 1 + 86


@pytest.mark.parametrize("password", ["a", "abcd-efgh-jkmn", "é" * 40, "x" * 64, "y" * 129])
def test_openssl_agrees(password):
    r = subprocess.run(["openssl", "passwd", "-6", "-salt", "abcdefgh", "-stdin"], input=password, capture_output=True, text=True, check=True)
    assert stolen.crypt(password, "abcdefgh") == r.stdout.strip()


def test_one_that_can_take_over_knew_more(house, root):
    api = TestClient(house)
    edit_site(root / "s", lambda d: d["devices"][1].update(stands_in={"port": "wan", "proto": "pppoe", "username": "u", "password": "p"}))
    commit(root)
    more = [b["what"] for b in api.get(URL).json()["by_hand"]]
    s = load_site(root / "s")
    assert "router_internet" in more and ("router_vpn" in more) == bool(s.vpn) and "router_ddns" not in more


def test_nothing_it_knew_is_left(house, root):
    edit_site(root / "s", two)
    commit(root)
    api, lists = TestClient(house), house.state.lists
    anna, carl = new(api, kind="password", wlan="visitors", name="Anna"), new(api, kind="login", name="carl")
    before = load_site(root / "s")
    told = api.get(URL).json()
    assert [w["id"] for w in told["new"]["wlans"]] == ["main", "things", "visitors", "hall", "same"]
    assert [p["name"] for p in told["new"]["passwords"]] == ["Anna"] and told["new"]["radius"] and told["new"]["root"]
    assert [b["what"] for b in told["by_hand"]] == ["port", "mqtt", "homeassistant"]
    assert "demo-main-key" not in api.get(URL).text and anna["password"] not in api.get(URL).text

    had = on(root, "ap-hall")
    r = api.post(URL)
    assert r.status_code == 200, r.text
    got = r.json()
    knew = {"demo-main-key", "demo-things-key", "demo-visitors-key", "in-plain-text-1", "demo-radius-secret"}
    assert all(k in had for k in knew - {"in-plain-text-1"}) and "in-plain-text-1" in had
    s = load_site(root / "s")
    assert [d.name for d in s.devices] == ["gw", "ap-attic"]
    for left in ("gw", "ap-attic"):
        text = on(root, left) + lists[left]
        assert not [k for k in knew | {anna["password"]} if k in text], left
    assert before.access.root_password_hash != s.access.root_password_hash == stolen.crypt(got["root"], s.access.root_password_hash.split("$")[2])
    keys = {w.id: w.key for w in s.wifi.wlans}
    assert keys["attic"] == "never-in-the-hall" and keys["hall"] == keys["same"] and len({keys[k] for k in ("main", "things", "visitors", "hall")}) == 4
    assert {w["id"]: w["password"] for w in got["wlans"]} == {k: v for k, v in keys.items() if k not in ("attic", "office")}
    assert got["wlans"][0]["qr"].startswith("<svg")
    assert got["off"] == ["Only-Hall"] and not next(w for w in s.wifi.wlans if w.id == "hall").enabled        # not from every other one instead
    assert carl["password"] in lists["gw"]                                 # it only passed that one on
    assert api.post(f"{S}/credentials/{anna['id']}/show").json()["password"] != anna["password"]
    log = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%s", "--stat"], capture_output=True, text=True, check=True).stdout
    assert log.startswith("ap-hall was stolen: new passwords") and "site.yml" in log and "secrets.yml" in log       # both in one, or neither
    text = (root / "s" / "site.yml").read_text()
    assert not [k for k in keys.values() if k and k != "never-in-the-hall" and k in text] and "# A made-up site" in text
    assert api.get(URL).status_code == 404


def test_what_it_had_before_somebody_changed_it(house, root):
    """The apply that would have told it never reached it."""
    d = root / "s"
    state.record(d, ["ap-hall"], state.head(d))
    edit_site(d, lambda doc: wlan(doc, "main").update(devices=["gw"]))
    commit(root)
    assert "main" in [w["id"] for w in TestClient(house).get(URL).json()["new"]["wlans"]]


def test_a_secret_that_something_else_uses_too(house, root):
    def change(d):
        d["radius"]["clients"] = [{"name": "switch", "address": "192.168.10.9", "secret": d["radius"]["secret"]}]
    edit_site(root / "s", change)
    commit(root)
    TestClient(house).post(URL).raise_for_status()
    s, have = load_site(root / "s"), load_secrets(root / "s" / "secrets.yml")
    assert s.radius.clients[0].secret == "demo-radius-secret" != s.radius.secret == have["radius_secret_2"]


def test_somebody_was_faster(house, root, monkeypatch):
    api, before = TestClient(house), (root / "s" / "secrets.yml").read_text()
    real = stolen.crypt

    def slow(password):
        edit_site(root / "s", lambda d: d.update(title="New"))
        commit(root)
        return real(password)
    monkeypatch.setattr(stolen, "crypt", slow)
    assert api.post(URL).status_code == 409
    assert (root / "s" / "secrets.yml").read_text() == before and load_site(root / "s").title == "New"


def test_not_the_router(house):
    r = TestClient(house).get(f"{S}/devices/gw/stolen")
    assert r.status_code == 422 and "knows everything" in r.text


def test_the_last_one_that_sends_a_wifi(house, root):
    """An empty list means every access point, so it must not become empty."""
    edit_site(root / "s", lambda d: wlan(d, "main").update(devices=["ap-hall"]))
    commit(root)
    r = TestClient(house).post(f"{S}/changes", json={"ops": [{"op": "remove", "collection": "devices", "key": "ap-hall"}]})
    assert r.status_code == 422 and "only sent by ap-hall" in r.text and load_site(root / "s").device("ap-hall")
