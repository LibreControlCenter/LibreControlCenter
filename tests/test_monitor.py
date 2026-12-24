"""Live state: rates, topology from bridge tables, the merged client list."""

import shutil
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lcc.load import load_site
from lcc.monitor import Monitor
from lcc.server import Config, create_app
from lcc.transport import Ssh

DEMO = Path(__file__).parent.parent / "examples" / "demo"
GW_MAC, AP_MAC = "02:aa:00:00:00:01", "02:bb:00:00:00:01"
NAS, PRINTER, PHONE, STRANGER = "02:00:00:00:00:10", "02:00:00:00:00:20", "02:cc:00:00:00:01", "02:dd:00:00:00:01"


def nd(mac, rx=0, tx=0, physical=True):
    return {"up": True, "carrier": True, "speed": 1000, "rx": rx, "tx": tx, "physical": physical, "mac": mac}


def fdb(*entries):
    return {"br-lan": [{"mac": m, "port": p, "local": False, "age": age} for m, p, age in entries]}


def gw_snap(t, wan_rx, wan_tx, station_rx=0):
    return {
        "time": t, "system": {"uptime": 1000 + t, "load": [0.2, 0.1, 0.1], "memory": {"total": 100, "available": 60}},
        "netdevs": {"br-lan": nd(GW_MAC, physical=False), "lan1": nd(GW_MAC), "lan2": nd(GW_MAC),
                    "lan3": nd(GW_MAC), "wan": nd("02:aa:00:00:00:02", wan_rx, wan_tx),
                    "br-lan.10": nd(GW_MAC, 100 * t, 200 * t, False), "phy0-ap0": nd("02:aa:00:00:00:03", physical=False)},
        "fdb": fdb((NAS, "lan1", 3.0), (AP_MAC, "lan3", 1.0), (PRINTER, "lan3", 2.0), ("02:ee:00:00:00:01", "lan2", 900.0)),
        "wifi": [{"iface": "phy0-ap0", "ssid": "Demo-Visitors", "band": "2g", "channel": 1,
                  "stations": [{"mac": STRANGER, "signal": -61, "rx": station_rx, "tx": 2 * station_rx, "connected": 50}]}],
        "interfaces": {"lan": {"up": True, "device": "br-lan.10"}, "wan": {"up": True, "device": "wan"}},
        "leases": [{"expires": 0, "mac": STRANGER, "ip": "192.168.30.140", "name": "someones-phone"},
                   {"expires": 0, "mac": NAS, "ip": "192.168.10.10", "name": "nas"}],
        "neighbours": [{"ip": "192.168.10.10", "mac": NAS, "device": "br-lan.10"},
                       {"ip": "192.168.10.99", "mac": "02:00:00:00:00:99", "device": "br-lan.10"},
                       {"ip": "192.168.10.2", "mac": AP_MAC, "device": "br-lan.10"}],
        "rules": {"Things-Drop-WAN": 142, "Allow-things-DHCP": 7},
    }


def ap_snap(t):
    return {
        "time": t, "system": {"uptime": 500, "load": [0.0], "memory": {"total": 100, "available": 90}},
        "netdevs": {"br-lan": nd(AP_MAC, physical=False), "lan": nd(AP_MAC), "phy0-ap0": nd("02:bb:00:00:00:02", physical=False)},
        "fdb": fdb((GW_MAC, "lan", 0.5), (NAS, "lan", 3.0), (PRINTER, "phy0-ap0", 1.0)),
        "wifi": [{"iface": "phy0-ap0", "ssid": "Demo", "band": "5g", "channel": 36,
                  "stations": [{"mac": PRINTER, "signal": -48, "rx": 10, "tx": 10, "connected": 300}]}],
        "interfaces": {}, "leases": [], "neighbours": [], "rules": {},
    }


class Fake:
    def __init__(self):
        self.t = 1000
        self.dead = set()
        self.wan = (0, 0)
        self.calls = []

    def __call__(self, site, name):
        self.calls.append(name)
        if name in self.dead:
            raise RuntimeError("ssh: connect to host 192.168.10.2 port 22: No route to host")
        return gw_snap(self.t, *self.wan, station_rx=self.t) if name == "gw" else ap_snap(self.t)


@pytest.fixture
def mon():
    site = load_site(DEMO)
    fake = Fake()
    busy: set[str] = set()
    m = Monitor(lambda: ["demo"], lambda n: site, lambda n: busy, Ssh(), 30, poll=fake)
    return m, site, fake, busy


def test_rates_need_two_polls_and_skip_a_reset(mon):
    m, site, fake, _ = mon
    m.poll_site("demo")
    v = m.live("demo", site)
    assert v["wan"]["down_bps"] is None and v["history"] == []
    fake.t, fake.wan = 1030, (30 * 1_000_000, 30 * 250_000)        # 1 MB/s down
    m.poll_site("demo")
    v = m.live("demo", site)
    assert v["wan"]["down_bps"] == 8_000_000 and v["wan"]["up_bps"] == 2_000_000
    assert v["networks"]["lan"] == {"down_bps": 200 * 8, "up_bps": 100 * 8, "clients": 2}
    assert len(v["history"]) == 1
    fake.t, fake.wan = 1060, (5, 5)                                   # rebooted: counters back near 0
    m.poll_site("demo")
    assert m.live("demo", site)["wan"]["down_bps"] is None


def test_topology_from_the_bridge_tables(mon):
    m, site, _, _ = mon
    m.poll_site("demo")
    v = m.live("demo", site)
    assert v["devices"]["ap-hall"]["uplink"] == {"device": "gw", "port": "lan3"}
    assert v["devices"]["gw"]["uplink"] is None
    assert v["devices"]["gw"]["ports"]["lan3"]["to"] == "ap-hall"
    assert v["devices"]["gw"]["memory_used"] == 0.4


def test_two_cables_as_one(mon):
    m, site, fake, _ = mon
    gw = site.gateway
    ports = {p: x for p, x in gw.ports.items() if p != "lan2"} | {"lan1": gw.ports["lan1"].model_copy(update={"beside": ["lan2"]})}
    site = site.model_copy(update={"devices": [gw.model_copy(update={"ports": ports}), *site.devices[1:]]})
    was = gw_snap

    def bundled(_, name):
        s = was(fake.t, 0, 0) if name == "gw" else ap_snap(fake.t)
        if name == "gw":
            s["fdb"] = fdb((NAS, "lag-lan1", 3.0), (AP_MAC, "lan3", 1.0))
            s["netdevs"] |= {"lag-lan1": nd(GW_MAC, physical=False) | {"speed": 2000}, "lan2": nd(GW_MAC) | {"carrier": False}}
        return s
    m = Monitor(lambda: ["demo"], lambda n: site, lambda n: set(), Ssh(), 30, poll=bundled)
    m.poll_site("demo")
    v = m.live("demo", site)
    one = v["devices"]["gw"]["ports"]["lan1"]
    assert one["speed"] == 2000 and one["cables"] == {"lan1": True, "lan2": False} and "lan2" not in v["devices"]["gw"]["unused"]
    assert next(c for c in v["clients"] if c["mac"] == NAS)["via"] == {"device": "gw", "port": "lan1"}


def test_clients_are_placed_where_they_really_are(mon):
    m, site, fake, _ = mon
    m.poll_site("demo")
    fake.t = 1030
    m.poll_site("demo")
    c = {x["mac"]: x for x in m.live("demo", site)["clients"]}
    # wired on the gateway, not on the AP's uplink where it also shows up
    assert c[NAS]["via"] == {"device": "gw", "port": "lan1"} and c[NAS]["name"] == "nas" and c[NAS]["known"]
    assert c[NAS]["ip"] == "192.168.10.10"
    # in the AP's WLAN, not behind the gateway's port to the AP
    assert c[PRINTER]["via"]["device"] == "ap-hall" and c[PRINTER]["via"]["ssid"] == "Demo"
    assert c[PRINTER]["network"] == "lan" and c[PRINTER]["name"] == "printer"
    s = c[STRANGER]
    assert not s["known"] and s["hostname"] == "someones-phone" and s["network"] == "visitors"
    assert s["up_bps"] == 30 * 8 // 30 and s["down_bps"] == 2 * 30 * 8 // 30
    assert AP_MAC not in c and GW_MAC not in c                        # devices are not clients
    assert "02:ee:00:00:00:01" not in c                               # gone for 15 min
    assert [x["known"] for x in m.live("demo", site)["clients"]] == [True, True, False]


def test_unreachable_is_a_state_and_busy_devices_wait(mon):
    m, site, fake, busy = mon
    m.poll_site("demo")
    fake.dead.add("ap-hall")
    fake.t = 1030
    m.poll_site("demo")
    ap = m.live("demo", site)["devices"]["ap-hall"]
    assert ap["reachable"] is False and "No route" in ap["error"] and ap["offline_since"] and ap["last_seen"]
    busy.add("gw")
    fake.calls.clear()
    m.poll_site("demo")
    assert fake.calls == ["ap-hall"]


def test_rule_counters_by_rule_id(mon):
    m, site, _, _ = mon
    m.poll_site("demo")
    assert m.live("demo", site)["rules"] == {"things_drop_wan": 142, "things_dhcp": 7}


def test_live_endpoint(tmp_path):
    shutil.copytree(DEMO, tmp_path / "demo")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    off = TestClient(create_app(Config(tmp_path, monitor_interval=0)))
    assert off.get("/api/sites/demo/live").json() == {"enabled": False}
    app = create_app(Config(tmp_path))
    ctl = app.state.controller
    ctl.monitor._poll = Fake()
    ctl.monitor.poll_site("demo")
    v = TestClient(app).get("/api/sites/demo/live").json()
    assert v["enabled"] and v["devices"]["gw"]["reachable"] and v["rules"]["things_drop_wan"] == 142


def test_a_chain_of_access_points():
    from lcc.monitor import _links
    site = load_site(DEMO)
    ap2 = site.device("ap-hall").model_copy(update={"name": "ap-attic", "address": "192.168.10.3"})
    site = site.model_copy(update={"devices": [*site.devices, ap2]})
    AP2 = "02:bb:00:00:00:99"
    gw = {"netdevs": {"br-lan": nd(GW_MAC)}, "fdb": fdb((AP_MAC, "lan3", 1), (AP2, "lan3", 1))}
    ap = {"netdevs": {"br-lan": nd(AP_MAC)}, "fdb": fdb((GW_MAC, "lan", 1), (AP2, "lan2", 1))}
    attic = {"netdevs": {"br-lan": nd(AP2)}, "fdb": fdb((GW_MAC, "lan", 1), (AP_MAC, "lan", 1))}
    links = _links(site, {"gw": gw, "ap-hall": ap, "ap-attic": attic})
    assert links == {"ap-hall": {"device": "gw", "port": "lan3"},
                     "ap-attic": {"device": "ap-hall", "port": "lan2"}}


def test_a_wifi_whose_network_does_not_get_there():
    from lcc.monitor import uncarried
    site = load_site(DEMO)
    links = {"ap-hall": {"device": "gw", "port": "lan3"}, "ap-attic": {"device": "ap-hall", "port": "lan2"}}

    def ports(gw="lan3", hall_up=("things", "visitors"), hall_down=("things", "visitors")):
        g, h = site.device("gw"), site.device("ap-hall")
        P = type(g.ports["lan1"])
        trunk = lambda t: P(untagged="lan", tagged=list(t))   # noqa: E731
        g = g.model_copy(update={"ports": g.ports | {"lan3": trunk(gw)}})
        h = h.model_copy(update={"ports": {"lan": trunk(hall_up), "lan2": trunk(hall_down)}})
        a = h.model_copy(update={"name": "ap-attic", "ports": {"lan": trunk(("things", "visitors"))}})
        return [(x["device"], x["network"], x["at"], x["port"]) for x in uncarried(site.model_copy(update={"devices": [g, h, a]}), links)]
    every = ("things", "visitors")
    assert ports(every) == []
    assert ports(("things",)) == [("ap-hall", "visitors", "gw", "lan3")]
    assert ports(every, hall_down=("visitors",)) == [("ap-attic", "things", "ap-hall", "lan2")]
    assert ("ap-hall", "things", "ap-hall", None) in ports(every, hall_up=(), hall_down=())
    assert uncarried(load_site(DEMO), {}) == []


def test_a_switch_between_router_and_access_point(mon):
    """Who is plugged into it only its chip knows; the router sees everybody at the one cable."""
    from lcc.monitor import DeviceState, view
    _, site, fake, _ = mon
    SW, DESK = "02:bb:00:00:00:77", "02:ee:00:00:00:77"
    sw = site.device("ap-hall").model_copy(update={"name": "sw", "role": "switch", "address": "192.168.10.4", "radios": {}, "ports": {p: site.device("gw").ports["lan1"] for p in ("lan1", "lan2", "lan3")}})
    site = site.model_copy(update={"devices": [*site.devices, sw]})
    snap = fake.__call__

    def seen(site_, name):
        if name == "sw":
            chip = {"mac": DESK, "port": "lan3", "local": False, "age": 60, "chip": True}
            return {**snap(site_, "ap-hall"), "netdevs": {"br-lan": nd(SW), "lan3": nd(SW)}, "wifi": [], "fdb": {"br-lan": [*fdb((GW_MAC, "lan1", 1), (AP_MAC, "lan2", 1))["br-lan"], chip]}}
        s = snap(site_, name)
        at = "lan3" if name == "gw" else "lan"
        s["fdb"]["br-lan"] += fdb((SW, at, 1), (DESK, at, 1))["br-lan"]
        return s
    v = view(site, {d.name: DeviceState(snap=seen(site, d.name)) for d in site.devices}, [], 30)
    assert {n: d["uplink"] for n, d in v["devices"].items()} == {"gw": None, "sw": {"device": "gw", "port": "lan3"}, "ap-hall": {"device": "sw", "port": "lan2"}}
    c = {x["mac"]: x for x in v["clients"]}
    assert c[DESK]["via"] == {"device": "sw", "port": "lan3"} and c[PRINTER]["via"]["device"] == "ap-hall"
    assert SW not in c and "wifi" not in v["devices"]["sw"]


def test_a_device_that_stops_answering_shows_nothing_old(mon):
    m, site, fake, _ = mon
    m.poll_site("demo")
    fake.t, fake.wan = 1030, (30_000_000, 7_500_000)
    m.poll_site("demo")
    assert len(m.live("demo", site)["history"]) == 1
    fake.dead |= {"gw", "ap-hall"}
    fake.t = 1060
    m.poll_site("demo")
    v = m.live("demo", site)
    assert v["wan"]["down_bps"] is None and v["wan"]["reachable"] is False and not v["wan"]["up"]
    assert len(v["history"]) == 1                                   # no invented traffic
    assert v["clients"] == [] and v["rules"] == {} and v["networks"] == {}
    assert v["devices"]["ap-hall"]["uplink"] == {"device": "gw", "port": "lan3"}   # still placed
    assert "ports" not in v["devices"]["ap-hall"]


def test_a_clock_that_is_wrong_is_said(mon):
    m, site, fake, _ = mon
    for off, said in ((-840, -840), (3, None)):
        fake.t = int(time.time()) + off
        m.poll_site("demo")
        got = m.live("demo", site)["devices"]["gw"].get("clock_off")
        assert got == said or abs(got - said) < 5


def test_an_old_arp_entry_alone_is_not_a_client(mon):
    m, site, fake, _ = mon
    m.poll_site("demo")
    c = {x["mac"] for x in m.live("demo", site)["clients"]}
    assert "02:00:00:00:00:99" not in c


def test_the_address_of_before_is_not_shown_after_a_move(mon):
    """In another network now, while the lease and the neighbour entry of the
    old one are still there: the network it is in counts."""
    m, site, fake, _ = mon
    snap = fake.__call__

    def moved(site_, name):
        s = snap(site_, name)
        if name == "gw":
            s["leases"].append({"expires": 0, "mac": STRANGER, "ip": "192.168.10.150", "name": "someones-phone"})
            s["neighbours"].insert(0, {"ip": "192.168.10.150", "mac": STRANGER, "device": "br-lan.10"})
        return s
    m._poll = moved
    m.poll_site("demo")
    c = {x["mac"]: x for x in m.live("demo", site)["clients"]}[STRANGER]
    assert (c["network"], c["ip"], c["hostname"]) == ("visitors", "192.168.30.140", "someones-phone")


def test_a_stranger_named_like_an_absent_known_client_is_a_hint(mon):
    m, site, fake, _ = mon
    gone = next(c for c in site.clients if c.mac == PRINTER.lower())
    snap = fake.__call__
    def named(site_, name):
        s = snap(site_, name)
        for lease in s.get("leases", []):
            if lease["mac"] == STRANGER:
                lease["name"] = "Printer"      # same name as the known client, other MAC
        for w in s.get("wifi", []):
            w["stations"] = [x for x in w["stations"] if x["mac"] != PRINTER]
        s["neighbours"] = [n for n in s.get("neighbours", []) if n["mac"] != PRINTER]
        s["fdb"] = {k: [e for e in v if e["mac"] != PRINTER] for k, v in s.get("fdb", {}).items()}
        return s
    m._poll = named
    m.poll_site("demo")
    fake.t = 1030
    m.poll_site("demo")
    c = {x["mac"]: x for x in m.live("demo", site)["clients"]}
    assert PRINTER not in c
    assert c[STRANGER]["maybe"] == gone.name
    # once the stranger is added as another MAC of it, it is that client
    site = site.model_copy(update={"clients": [
        c.model_copy(update={"macs": [STRANGER.lower()]}) if c is gone else c for c in site.clients]})
    c = {x["mac"]: x for x in m.live("demo", site)["clients"]}
    assert c[STRANGER]["known"] and c[STRANGER]["name"] == gone.name and "maybe" not in c[STRANGER]


def test_resources():
    from lcc.monitor import DeviceState, resources
    def snap(all_, busy, dns):
        return {"system": {"cpu": {"all": all_, "busy": busy}, "memory": {"total": 1000, "available": 250}, "temperature": 48.5,
                           "storage": {"total": 100, "free": 40}, "connections": {"count": 5, "max": 100}},
                "programs": {"dnsmasq": {"memory": 4, "ticks": dns, "count": 1}, "ubusd": {"memory": 9, "ticks": 0, "count": 1}}}
    r = resources(DeviceState(snap=snap(5000, 900, 60), prev=snap(4000, 700, 10)))
    assert r["cpu"] == 0.2 and r["temperature"] == 48.5
    assert r["storage"] == {"total": 102400, "free": 40960} and r["connections"]["free"] == 95
    assert [(p["name"], p["cpu"]) for p in r["programs"]] == [("ubusd", 0), ("dnsmasq", 0.05)]
    # A restart sets the counters back: no share, no nonsense.
    assert resources(DeviceState(snap=snap(10, 1, 0), prev=snap(4000, 700, 10)))["cpu"] is None
    assert resources(DeviceState(snap=snap(10, 1, 0), error="gone")) == {}
    # What a device sent before it knew any of this
    assert resources(DeviceState(snap={"system": {}})) == {"cpu": None, "temperature": None, "programs": []}


def test_somebody_else_hands_out_addresses(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from lcc import actions, rogue
    from lcc.store import Store
    site, store, told = load_site(DEMO), Store(), []
    lan = site.network("lan")
    ctl = SimpleNamespace(sim=None, cfg=SimpleNamespace(ssh=None), store=lambda n: store, busy_devices=lambda n: set(), monitor=SimpleNamespace(
        live=lambda n, s: {"clients": [{"mac": "02:66:00:00:00:01", "hostname": "old-router", "via": {"device": "ap-hall", "port": "lan2"}}]},
        watch=SimpleNamespace(tell=lambda s, e: told.extend(x["text"] for x in e))))
    said = []
    monkeypatch.setattr(actions, "shell", lambda *a, **k: said[-1])
    look = lambda t: (rogue.look(ctl, "demo", site, t), told[:], told.clear())[1]        # noqa: E731
    said.append(f"{lan.vlan} 192.168.1.1 02:66:00:00:00:01\n9999 1.2.3.4 \n{lan.vlan} x; reboot\ndone\n")
    assert look(1e6) == ["Somebody else hands out addresses in lan: 192.168.1.1, old-router, at ap-hall lan2"]
    assert look(1e6 + 60) == [] and look(1e6 + 3601) == []               # not asked, and nothing new
    said.append("")                                                      # it was cut off: nobody knows
    with pytest.raises(RuntimeError):
        look(1e6 + 9000)
    said.append(f"{lan.vlan} ?\ndone\n")
    with pytest.raises(RuntimeError, match="ip-full"):
        look(1e6 + 20000)
    said.append("done\n")
    assert look(1e6 + 30000) == ["Nobody else hands out addresses in lan any more"]
