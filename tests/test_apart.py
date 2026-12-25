"""Isolating a device: who never is, what each device of ours is told, and when it happens by itself."""
import json
import threading
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import lcc.actions
from lcc import apart, findings
from lcc.load import edit_site, load_site
from lcc.server import Config, create_app
from lcc.words import german
from test_features import files, root  # noqa: F401

NAS, TV, NEW, HUB, OLD = "02:00:00:00:00:10", "02:c1:00:00:00:05", "02:c1:00:00:00:09", "02:c1:00:00:00:70", "02:c1:00:00:00:71"
OURS = "02:aa:00:00:00:01"


@pytest.fixture
def house(root, monkeypatch):          # noqa: F811
    """A controller whose devices are made up: what they are told is what they say with the next poll."""
    app = create_app(Config(root, monitor_interval=0))
    ctl, said, state = app.state.controller, [], {}

    def shell(site, device, cmd, seconds, ssh, given=None, most=0):
        if given == apart.SCRIPT or "del_client" in cmd:              # the others are its daily checks
            said.append((device, cmd))
        if given == apart.SCRIPT:
            args = cmd.split()[2:]
            state[device] = {"macs": {a.split("/")[0]: int(a.split("/")[1]) for a in args if not a.startswith("port:")},
                             "ports": {a[5:].split("/")[0]: True for a in args if a.startswith("port:")}}
        return "done"
    monkeypatch.setattr(lcc.actions, "shell", shell)
    monkeypatch.setattr(apart.actions, "shell", shell)

    def poll(site, name):
        if name != "gw":
            raise RuntimeError("off")
        return {"time": time.time(), "netdevs": {"lan1": {"mac": OURS, "up": True}}, "interfaces": {"lan": {"device": "br-lan.10"}}, "leases": [], "system": {}, "asker": "192.168.10.99",
                "wifi": house.wifi, "fdb": {"br-lan": [{"mac": m, "port": p, "local": False, "age": 1} for m, p in house.cables.items()]},
                "neighbours": [{"ip": ip, "mac": m, "device": "br-lan.10"} for m, ip in house.ips.items()], **({"apart": state["gw"]} if state.get("gw", {}).get("macs") else {})}
    ctl.monitor._poll = poll
    house = SimpleNamespace()
    house.wifi, house.cables, house.ips = [], {NAS: "lan4", TV: "lan2", NEW: "lan3", OLD: "lan3", HUB: "lan1"}, {NAS: "192.168.10.10", TV: "192.168.10.50", NEW: "192.168.10.51", HUB: "192.168.10.99", OLD: "192.168.10.52"}
    house.ctl, house.said, house.state, house.root = ctl, said, state, root
    # At once, or a test would have to wait for it.
    monkeypatch.setattr(apart, "threading", SimpleNamespace(Lock=threading.Lock, Thread=lambda target, daemon=None: SimpleNamespace(start=target)))
    house.poll = lambda: ctl.monitor.poll_site("s")
    ctl.monitor.look_again = lambda name, wait=4: house.poll()
    house.poll()
    said.clear()
    with TestClient(app) as c:
        house.api = c
        yield house


def put(h, mac, **more):
    return h.api.post("/api/sites/s/isolated", json={"mac": mac, **more})


def test_one_tap(house):
    got = put(house, TV, hours=3).json()
    assert got["mac"] == TV and got["cut"] == "partly" and abs(got["until"] - time.time() - 3 * 3600) < 5
    (device, cmd), = [x for x in house.said if x[0] == "gw"]
    assert cmd.startswith(f"sh -s {TV}/107") or cmd.startswith(f"sh -s {TV}/108")
    house.said.clear()
    house.poll()
    assert house.said == []                                                      # it has it already
    house.state.clear()                                                          # started again, everything forgotten
    house.poll()
    assert [x[0] for x in house.said] == ["gw"]
    assert house.api.delete(f"/api/sites/s/isolated/{TV}").status_code == 200 and house.state["gw"]["macs"] == {}
    texts = [e["text"] for e in house.ctl.store("s").events(10) if "isolated" in e["text"]]
    assert texts == [f"{TV} is not isolated any more", f"{TV} is isolated for 3 hours"]
    assert german(texts[1]) == f"{TV} ist für 3 Stunden isoliert"
    assert house.api.delete(f"/api/sites/s/isolated/{TV}").status_code == 404


def test_it_ends_by_itself(house, monkeypatch):
    put(house, TV, hours=1)
    later = time.time() + 3700
    monkeypatch.setattr(time, "time", lambda: later)
    house.poll()
    assert house.state["gw"]["macs"] == {} and apart.noted(house.ctl.store("s"), later) == {}
    assert house.ctl.store("s").events(1)[0]["text"] == f"{TV} is not isolated any more"


def test_a_port_that_is_theirs_alone(house, monkeypatch):
    put(house, TV)
    assert "port:" not in house.said[-1][1]                                      # nobody has looked long enough
    start = time.time()
    monkeypatch.setattr(time, "time", lambda: start + 3700)
    house.poll()
    assert "port:lan2/" in house.said[-1][1] and house.state["gw"]["ports"] == {"lan2": True}
    # Off, it is not seen any more; and a controller that has just started leaves it off.
    del house.cables[TV]
    house.said.clear()
    house.poll()
    house.ctl.apart = apart.Neighbours()
    house.poll()
    assert house.said == [] and house.api.get("/api/sites/s/live").json().get("enabled") is False
    assert apart.listed(house.ctl, "s", load_site(house.root / "s"))[0]["cut"] == "yes"
    put(house, NEW)                                                               # OLD hangs there as well
    assert "port:lan3" not in house.said[-1][1] and "port:lan2/" in house.said[-1][1] and f"{NEW}/" in house.said[-1][1]


def test_in_the_wifi(house):
    del house.cables[TV]
    house.wifi = [{"iface": "phy0-ap0", "ssid": "Demo", "band": "5g", "stations": [{"mac": TV, "signal": -50}]}]
    house.poll()
    assert put(house, TV, hours=1).json()["cut"] == "yes"
    kicks = [c for d, c in house.said if d == "gw" and "del_client" in c]
    assert kicks and '"addr":"%s"' % TV in kicks[0] and ('"ban_time":3600000' in kicks[0] or '"ban_time":3599000' in kicks[0])
    house.wifi[0]["stations"] = []
    house.said.clear()
    house.api.delete(f"/api/sites/s/isolated/{TV}")
    assert '"ban_time":0' in next(c for d, c in house.said if "del_client" in c)


def test_who_never_is(house):
    site = load_site(house.root / "s")
    printer = site.client("printer").mac
    edit_site(house.root / "s", lambda d: d.__setitem__("detection", {"never": ["@printer"]}))
    for mac, why in ((printer, "on the list"), (OURS, "your own devices"), (HUB, "LibreControlCenter runs on it"), (NAS, "Home Assistant runs on it"), ("nas", "not a MAC")):
        r = put(house, mac)
        assert r.status_code == 422 and why in r.json()["detail"], r.text
    me = next(c for c in house.ctl.monitor.live("s", site)["clients"] if c.get("ip") and c["mac"] not in (NAS, HUB))
    assert not house.said and "you are using it" in apart.never(house.ctl, "s", site, me["ip"])[me["mac"]]


def sure(house, mac=TV, at=None, **more):
    f = {"kind": "malware", "sid": 1, "from_inside": True, "sure": True, "mac": mac, "ip": house.ips[mac], "who": "tv", "other": "203.0.113.9", "what": "x", "cut": False} | more
    findings.book(house.ctl.running("s"), house.ctl.store("s"), [findings.snort(f, at or time.time())])


def test_not_by_itself_unless_somebody_wants_it(house):
    sure(house)
    house.poll()
    assert house.said == []


def test_by_itself(house):
    edit_site(house.root / "s", lambda d: d.__setitem__("detection", {"isolate": "sure", "hours": 5, "never": ["@nas"], "fine": [{"kind": "malware", "who": NEW}]}))
    sure(house, NEW)                                                             # meant to be like that
    sure(house, NAS)                                                             # never
    sure(house, HUB)                                                             # the controller itself
    sure(house, TV, sure=False)                                                  # not sure
    house.poll()
    assert house.said == []
    sure(house, TV)
    house.poll()
    assert set(house.state["gw"]["macs"]) == {TV}
    e = next(e for e in house.ctl.store("s").events(10) if "isolated" in e["text"])
    assert e["text"] == "tv was isolated for 5 hours, because it is sure that something is wrong with it" and e["level"] == "bad" and e["data"]["finding"]
    # Whoever lets it go meant it: only something new counts.
    house.api.delete(f"/api/sites/s/isolated/{TV}")
    house.poll()
    assert house.state["gw"]["macs"] == {}
    sure(house, TV, at=time.time() + 5)
    house.poll()
    assert set(house.state["gw"]["macs"]) == {TV}


def test_first_somebody_who_stays(root):          # noqa: F811
    from lcc.model import Detection
    with pytest.raises(ValueError, match="never"):
        Detection(isolate="sure")
    with pytest.raises(ValueError, match="there is no 'ghost'"):
        edit_site(root / "s", lambda d: d.__setitem__("detection", {"never": ["@ghost"]}))
        load_site(root / "s")


def test_the_message_can_be_answered(house):
    """Its number leads to the finding: isolate, or say that it is fine here."""
    from lcc.alerts import message
    r = house.api.post("/api/sites/s/findings", json={"mac": TV, "by": "scanner", "what": "a bad file"})
    assert r.status_code == 200, r.text
    store, site = house.ctl.store("s"), house.ctl.running("s")
    [f] = store.findings()
    assert (f["kind"], f["severity"], f["whose"]) == ("report", "likely", TV)
    e = house.ctl.monitor.logs.reported(site, store, findings.report({"mac": NEW}, "scanner", "another", time.time()), time.time())[0]
    assert e["text"] == f"scanner reports {NEW}: another" and "hit" not in e and message(site, e)["finding"] == store.findings("whose = ?", (NEW,))[0]["id"] and message(site, e)["who"] == NEW
    json.dumps(message(site, e))
    assert house.api.post(f"/api/sites/s/findings/{f['id']}/fine").json() == {"id": f["id"], "state": "fine"}
    [x] = house.ctl.running("s").detection.fine
    assert (x.kind, x.who, x.what) == ("report", TV, "scanner: a bad file")
    assert house.api.post(f"/api/sites/s/findings/{f['id']}/fine").status_code == 200 and len(house.ctl.running("s").detection.fine) == 1
    assert house.api.post("/api/sites/s/findings/999/fine").status_code == 404


def test_the_list_follows_a_new_name(house):
    edit_site(house.root / "s", lambda d: d.__setitem__("detection", {"never": ["@nas"]}))
    from lcc import doc
    edit_site(house.root / "s", lambda d: doc.rename(d, "clients", "nas", "storage"))
    assert load_site(house.root / "s").detection.never == ["@storage"]


def test_the_bridge_can_filter(root):          # noqa: F811
    from lcc.render import packages
    assert "kmod-nft-bridge" not in packages(load_site(root / "s"), "ap")[0] or load_site(root / "s").firewall.only_our_dhcp
    edit_site(root / "s", lambda d: d.__setitem__("detection", {"hours": 2}))
    assert all("kmod-nft-bridge" in packages(load_site(root / "s"), role)[0] for role in ("gateway", "ap", "switch"))
