"""The devices' own logs: what the firewall refused, and who tried to get in."""

import re
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastapi.testclient import TestClient

from lcc.alerts import Watch
from lcc.load import load_facts, load_site
from lcc.logs import MANY, Logs, own_key, packet, story
from lcc.model import Site
from lcc.monitor import Monitor
from lcc.render import render
from lcc.server import Config, create_app
from lcc.store import MOST, Store
from lcc.transport import Ssh
from lcc.words import german
from test_links import section

DEMO = Path(__file__).parent.parent / "examples" / "demo"
THERMO = "02:00:00:00:00:30"
OUT = ("IN=br-lan.20 OUT=wan MAC=02:aa:00:00:00:01:02:cc:00:00:00:07:08:00 SRC=192.168.20.41 DST=8.8.8.8 LEN=60 TOS=0x00 "
       "PREC=0x00 TTL=63 ID=4711 DF PROTO=TCP SPT=50000 DPT=443 WINDOW=64240 RES=0x00 SYN URGP=0")


@pytest.fixture
def site():
    return load_site(DEMO)


def line(why, rest=OUT):
    return f"kernel: [ 1234.567890] {why}{rest}"


def test_a_line_of_the_firewall_in_parts(site):
    p = packet(site, line("reject wan out: "))
    assert (p["act"], p["rule"], p["from"], p["to"]) == ("reject", "", "things", "wan")
    assert (p["src"], p["sport"], p["dst"], p["dport"], p["proto"], p["mac"]) == ("192.168.20.41", 50000, "8.8.8.8", 443, "tcp", "02:cc:00:00:00:07")
    p = packet(site, "drop wan in: IN=wan OUT= MAC= SRC=203.0.113.9 DST=198.51.100.2 LEN=84 PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=1")
    assert (p["act"], p["from"], p["to"], p["proto"], p["dport"], p["mac"]) == ("drop", "wan", "router", "icmp", 0, "")
    p = packet(site, line("banIP/inbound/drop/dshield.v4: "))
    assert (p["act"], p["rule"]) == ("drop", "Threat blocking, dshield.v4")
    assert packet(site, line("lcc banned: "))["rule"] == "Banned device"
    assert packet(site, "dnsmasq-dhcp[1]: DHCPACK(br-lan.20) 192.168.20.41") is None
    assert packet(site, "hostapd: SRC=x is only a name") is None


def test_a_foreign_dhcp_server_is_told_once(site, tmp_path):
    logs, store, now = Logs(), Store(tmp_path / "x.db"), time.time()
    said = line("lcc foreign DHCP: ", "IN=phy0-ap0 OUT=lan1 MAC=ff:ff:ff:ff:ff:ff:02:66:00:00:00:01:08:00 SRC=192.168.10.250 DST=255.255.255.255 LEN=328 PROTO=UDP SPT=67 DPT=68 LEN=308")
    got = {"lines": [(now, 4, said), (now, 4, said)]}
    events = logs.take(site, store, "ap-hall", got, [], 9999, now)
    assert [e["text"] for e in events] == ["Somebody else wanted to hand out addresses and was stopped at ap-hall, phy0-ap0: 192.168.10.250, 02:66:00:00:00:01"]
    assert not logs.take(site, store, "ap-hall", got, [], 9999, now + 60)


def test_every_way_of_naming_a_rule_is_found_again(site):
    """What render.py writes before a line has to lead back to the rule."""
    fw = next(f for f in render(site, "gw", load_facts(DEMO)["gw"]) if f.dest == "/etc/config/firewall").content
    refusing = [r for r in site.firewall.rules if r.options.get("target") in ("DROP", "REJECT")]
    assert refusing
    for r in refusing:
        part = fw.split(f"config rule '{r.id}'")[1].split("\nconfig ")[0]
        why = part.split("option log '")[1].split("'")[0]
        assert packet(site, line(why))["rule"] == r.id, r.id
        assert packet(site, line(why))["act"] == r.options["target"].lower()


def test_a_rule_only_speaks_of_what_goes_where_it_refuses(tmp_path):
    """fw4 writes the line before it looks at the way out: something on its way to the internet was
    in the log as refused by a rule about another network."""
    site = Site.model_validate((d := yaml.safe_load((DEMO / "site.yml").read_text().replace("!secret ", ""))) | {"firewall": d["firewall"] | {"rules": [
        *d["firewall"]["rules"], {"id": "apart", "name": "Things-stay-out", "src": "things", "dest": "visitors", "proto": ["all"], "target": "REJECT"}]}})
    r = next(r for r in site.firewall.rules if r.id == "apart")
    fw = next(f for f in render(site, "gw", load_facts(DEMO)["gw"]) if f.dest == "/etc/config/firewall").content
    part = fw.split(f"config rule '{r.id}'")[1].split("\nconfig ")[0]
    vlan = next(n.vlan for n in site.networks if n.name == r.options["dest"])
    assert f"option device 'br-lan.{vlan}'" in part and "option direction 'out'" in part
    # And of a device that has not got that yet, it is not believed.
    store, now, why = Store(tmp_path / "x.db"), time.time(), part.split("option log '")[1].split("'")[0]
    there = OUT.replace("OUT=wan", f"OUT=br-lan.{vlan}")
    assert there != OUT
    take(site, store, line(why, OUT.replace("SPT=50000", "SPT=50001")), line("reject wan out: "), line(why, there), now=now)
    assert sorted((p["rule"], p["dest"]) for p in store.packets(0, int(now) + 9)["rows"]) == [("", "wan"), (r.id, r.options["dest"])]


def test_logging_is_on_everywhere_and_can_be_switched_off(site):
    facts = load_facts(DEMO)["gw"]
    zones = lambda fw: [p.split("\nconfig ")[0] for p in fw.split("config zone '")[1:]]      # noqa: E731
    on = {f.dest: f.content for f in render(site, "gw", facts)}
    assert zones(on["/etc/config/firewall"])
    assert all("option log '1'" in z and "option log_limit '10/second'" in z for z in zones(on["/etc/config/firewall"]))
    assert "lcc banned: " in on["/etc/lcc/cut.sh"] and "/etc/lcc/fw4-quiet.nft" in on
    assert "option ban_loginbound '1'" in on["/etc/config/banip"]
    # The serial console takes 20 ms per line; without this a scan slows the router.
    assert "option conloglevel '4'" in on["/etc/config/system"]
    site = site.model_copy(update={"firewall": site.firewall.model_copy(update={"log": False})})
    off = {f.dest: f.content for f in render(site, "gw", facts)}
    assert not any("option log '1'" in z for z in zones(off["/etc/config/firewall"]))
    assert "log prefix" not in off["/etc/lcc/cut.sh"] and "/etc/lcc/fw4-quiet.nft" not in off


def test_a_log_server_of_ones_own(site):
    from lcc.model import LogServer
    site = site.model_copy(update={"system": site.system.model_copy(update={"log_server": LogServer(host="192.168.10.10", proto="tcp")})})
    got = next(f for f in render(site, "gw", load_facts(DEMO)["gw"]) if f.dest == "/etc/config/system").content
    assert "option log_ip '192.168.10.10'" in got and "option log_proto 'tcp'" in got and "option log_port '514'" in got


def take(site, store, *lines, logs=None, now=None, missed=0, clients=()):
    now = now or time.time()
    return (logs or Logs()).take(site, store, "gw", {"lines": [[now, 4, x] for x in lines], "last": 9, "missed": missed}, list(clients), 1e6, now)


def test_the_same_again_is_one_row_with_a_count(site):
    store, now = Store(), time.time()
    who = [{"mac": "02:cc:00:00:00:07", "ip": "192.168.20.41", "name": None, "hostname": "camera-yard"}]
    for k in range(3):
        take(site, store, line("reject wan out: "), now=now + k * 20, clients=who)
    take(site, store, line("reject wan out: "), now=now + 1000)
    got = store.packets(0, int(now) + 2000)
    assert [r["n"] for r in got["rows"]] == [1, 3] and got["packets"] == 4
    assert got["rows"][1]["who"] == "camera-yard"


def test_one_packet_logged_by_its_rule_and_by_the_zone_is_one(site):
    r = next(r for r in site.firewall.rules if r.options.get("target") in ("DROP", "REJECT"))
    from lcc.logs import _prefix
    store = Store()
    take(site, store, line(_prefix(r) + " "), line("reject wan out: "))
    got = store.packets(0, 2**40)
    assert [(x["rule"], x["n"]) for x in got["rows"]] == [(r.id, 1)]


def test_finding_something(site):
    store = Store()
    take(site, store, line("reject wan out: "), line("drop wan in: ", "IN=wan OUT= SRC=203.0.113.9 DST=198.51.100.2 LEN=40 PROTO=TCP SPT=1 DPT=22 SYN"))
    find = lambda **k: [r["src"] for r in store.packets(0, 2**40, **k)["rows"]]           # noqa: E731
    assert find(q="tcp/22") == ["203.0.113.9"] and find(q="8.8.8.8 443") == ["192.168.20.41"]
    assert find(network="things") == ["192.168.20.41"] and find(act="drop") == ["203.0.113.9"]
    assert find(q="%") == [] and find(q="_") == []
    assert find(only={"net": "things"}) == ["192.168.20.41"] and find(only={"dest": "things"}) == []
    assert find(only={"dport": 22}) == find(only={"who": "203.0.113.9"}) == ["203.0.113.9"]
    got = store.packets(0, 2**40)
    assert sorted(got["pairs"]) == [("things", "wan", 1), ("wan", "router", 1)] and len(got["who"]) == 2 and dict(got["ports"])[22] == 1
    assert find(only={"key": got["rows"][0]["key"]}) == [got["rows"][0]["src"]]


def test_how_much_was_written_and_by_whom(site):
    store = Store()
    take(site, store, "netifd: one", "netifd: two", "dnsmasq[1]: three")
    got = store.tally(0, 2**40)
    assert dict(got["sources"]) == {"netifd": 2, "dnsmasq": 1} and sum(n for _, n in got["graph"]) == 3 == sum(n for _, n in got["devices"])
    assert [r["text"] for r in store.lines(0, source="dnsmasq")] == ["three"] and store.tally(0, 2**40, source="dnsmasq")["devices"][0][1] == 1


def test_a_flood_does_not_fill_the_disk(site, monkeypatch):
    monkeypatch.setattr("lcc.store.MOST", 50)
    store = Store()
    take(site, store, *[line("drop wan in: ", f"IN=wan OUT= SRC=203.0.113.{k % 250} DST=198.51.100.2 LEN=40 PROTO=TCP SPT=1 DPT={k + 1} SYN") for k in range(300)])
    assert store.packets(0, 2**40)["total"] == 50 and MOST == 100_000


def test_what_was_lost_is_said(site):
    store = Store()
    take(site, store, "netifd: Interface 'lan' is now up", missed=40)
    got = store.lines(0)
    assert {r["source"] for r in got} == {"lcc", "netifd"} and any("40 lines are missing" in r["text"] for r in got)


@pytest.mark.parametrize("text", ["dropbear[2]: Bad password attempt for 'root' from 192.168.20.41:50000",
                                  "dropbear[2]: Login attempt for nonexistent user from 192.168.20.41:50000",
                                  "dropbear[2]: Exit before auth from <192.168.20.41:50000>: (user 'root', 3 fails): Max auth tries reached",
                                  "luci: failed login on /admin for root from 192.168.20.41"])
def test_somebody_at_the_door(site, text):
    store, logs = Store(), Logs()
    assert not take(site, store, *[text] * (MANY - 1), logs=logs)
    e, = take(site, store, *[text] * 3, logs=logs)
    assert e["kind"] == "login" and "192.168.20.41" in e["text"] and "50000" not in e["text"]
    assert not take(site, store, *[text] * 20, logs=logs)                  # once is enough


def test_nobody_is_blamed_for_getting_in(site):
    ok = "dropbear[2]: Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:x from 192.168.10.5:50000"
    assert not take(site, Store(), *[ok] * 30)
    # Whether the port answers, and gone again: nobody tried to log in.
    assert not take(site, Store(), *["dropbear[2]: Exit before auth from <192.168.20.41:50000>: Exited normally"] * 30)


def test_who_wants_to_go_where_the_threat_blocking_lets_nobody_go(site):
    store, logs = Store(), Logs()
    out = line("banIP/outbound/reject/feodo.v4: ")
    e, = take(site, store, out, out, line("banIP/inbound/drop/dshield.v4: "), line("banIP/outbound/reject/blocklist.v4: "), logs=logs)
    assert e["kind"] == "attack" and e["level"] == "bad" and e["text"].endswith(" wanted to reach 8.8.8.8, which is on the blocklist feodo, and was stopped")
    assert german(e["text"]).endswith(" wollte zu 8.8.8.8, das auf der Sperrliste feodo steht, und wurde aufgehalten")
    assert not take(site, store, out, logs=logs)                           # once is enough
    assert len(take(site, store, out.replace("feodo", "threat"), logs=logs)) == 1
    # Some lists have private ranges on them: a printer in the next network is no malware.
    assert not take(site, Store(), line("banIP/outbound/reject/feodo.v4: ", OUT.replace("8.8.8.8", "10.1.2.3")))


def test_who_only_looked_whether_there_is_a_door_is_not_blocked(site):
    opts = section(next(f for f in render(site, "gw", load_facts(DEMO)["gw"]) if f.dest == "/etc/config/banip").content, "banip", "global")
    hits = lambda text: sum(bool(re.search(t.replace("(", r"\("), text)) for t in opts["ban_logterm"])                 # noqa: E731
    assert hits("dropbear[2]: Exit before auth from <192.168.20.41:50000>: Exited normally") == 0
    assert hits("dropbear[2]: Exit before auth from <192.168.20.41:50000>: (user 'root', 0 fails): Disconnect received") == 1
    assert hits("dropbear[2]: Login attempt for nonexistent user from 192.168.20.41:50000") == 1
    assert hits("luci: failed login on /admin for root from 192.168.20.41") == 1
    assert int(opts["ban_logcount"]) == 3 and opts["ban_nftexpiry"] == "24h"


def test_a_key_that_was_too_early_is_routine_if_the_client_came(site):
    early = "hostapd: phy1-ap0: nl80211: kernel reports: key addition failed"
    store, now = Store(), time.time()
    take(site, store, early, now=now - 600)                                # nobody came
    take(site, store, early, early, CAME[1].replace("phy0", "phy1"), now=now - 300)
    take(site, store, early, now=now - 100)                                # somebody did, but on the other band
    take(site, store, CAME[1], now=now - 99)
    look = told(site, store, show="look")
    assert [(r["n"], r["at"], r["since"]) for r in look["rows"]] == [(2, int(now - 100), int(now - 600))] and look["routine"] >= 2


def test_the_log_is_read_on_from_where_it_was(site, tmp_path):
    from test_monitor import Fake
    fake, store = Fake(), Store(tmp_path / "x.db")

    def poll(s, name):
        return fake(s, name) | ({"log": {"last": 77, "missed": 0, "lines": [[time.time(), 6, "netifd: hello"]]}} if name == "gw" else {})
    m = Monitor(lambda: ["demo"], lambda _: site, lambda _: set(), Ssh(), 30, poll, lambda _: store)
    m.poll_site("demo")
    assert store.note("log:gw") == "77" and [r["text"] for r in store.lines(0)] == ["hello"]
    assert "log" not in m.state["demo"]["gw"].snap                         # else every round would keep it in memory
    again = Monitor(lambda: ["demo"], lambda _: site, lambda _: set(), Ssh(), 30, poll, lambda _: store)
    again.poll_site("demo")
    assert again._read[site.name, "gw"] == 77


def test_a_restart_nobody_asked_for(site):
    store, now = Store(), 1_800_000_000.0
    view = lambda up: {"clients": [], "wan": None, "devices": {"gw": {"polled": True, "reachable": True, "uptime": up}}}    # noqa: E731
    look = lambda up, at: [e["text"] for e in Watch().look(site, store, view(up), [], False, at)]                            # noqa: E731
    assert look(5000, now) == [] and look(5030, now + 30) == []
    assert look(20, now + 600) == ["gw has restarted by itself"] and look(50, now + 630) == []
    store.note("meant:gw", str(int(now + 900)))
    assert look(20, now + 1000) == []


def test_over_the_api(tmp_path):
    app = create_app(Config(sites=tmp_path, demo=True, monitor_interval=0))
    with TestClient(app) as c:
        name = c.get("/api/sites").json()[0]["id"]
        ctl = app.state.controller
        s = load_site(ctl.site_dir(name))
        take(s, ctl.store(name), line("reject wan out: "), "netifd: hello")
        got = c.get(f"/api/sites/{name}/log/firewall").json()
        assert got["on"] and got["total"] >= 1 and got["graph"] and got["rows"][0]["src"]
        key = got["rows"][0]["key"]
        assert [r["key"] for r in c.get(f"/api/sites/{name}/log/firewall?key={key}").json()["rows"]] == [key]
        got = c.get(f"/api/sites/{name}/log/devices?source=netifd&q=hello").json()
        assert got["rows"][0]["text"] == "hello" and got["graph"] and got["until"] > got["since"]
        got = c.get(f"/api/sites/{name}/log/told?source=netifd&q=hello").json()
        assert got["rows"][0]["lines"][0][2] == "hello" and got["graph"] and got["until"] > got["since"]


def test_a_router_with_a_wrong_clock_is_heard_all_the_same(site):
    """The age of a line counts from the device's own clock, whether that is behind or ahead."""
    bad = "dropbear[7]: Bad password attempt for 'root' from 192.168.10.66:50000"
    for off in (-14 * 60, 9 * 86400, 0):
        store, now = Store(), time.time()
        got = {"clock": now + off, "last": 9, "missed": 0, "lines": [[now + off - 5 + k, 4, bad] for k in range(5)]}
        assert [e["kind"] for e in Logs().take(site, store, "gw", got, [], 1e6, now)] == ["login"], off
        assert all(abs(r["at"] - now) < 8 for r in store.lines(int(now) - 60))


GONE = "hostapd: phy0-ap0: AP-STA-DISCONNECTED " + THERMO
CAME = [f"hostapd: phy0-ap0: STA {THERMO} IEEE 802.11: associated (aid 1)", f"hostapd: phy0-ap0: AP-STA-CONNECTED {THERMO} auth_alg=open"]


def told(site, store, **k):
    w = site.wifi.wlans[0]
    snaps = {"gw": {"wifi": [{"iface": "phy0-ap0", "ssid": w.ssid, "band": "2g"}, {"iface": "phy1-ap0", "ssid": w.ssid, "band": "5g"}]}}
    return story(site, store, {"clients": [{"mac": THERMO, "ip": "192.168.20.77", "hostname": "thermo"}]}, snaps, 0, 2**40, **k)


def test_what_happened_in_sentences(site):
    store, now, w = Store(), time.time(), site.wifi.wlans[0]
    take(site, store, GONE, f"hostapd: phy0-ap0: STA {THERMO} IEEE 802.11: disassociated due to inactivity", now=now - 60)
    take(site, store, *CAME, "newthing: whatever it means", now=now)
    got = told(site, store)
    new, came, gone = got["rows"]
    assert (came["say"], came["with"]) == ("{sta} joined the {wifi} Wi-Fi", {"sta": "thermostat", "wifi": w.id, "band": "2.4 GHz"})
    assert [x[2] for x in came["lines"]] == [x.partition(": ")[2] for x in CAME] and not came["why"]
    assert gone["why"] == "no answer any more" and len(gone["lines"]) == 2
    assert not new["say"] and new["lines"][0][2] == "whatever it means"                     # what nobody knows is shown as it is
    assert got["routine"] == 2 and got["total"] == 3 and got["look"] == 0
    assert [r["routine"] for r in told(site, store, show="all")["rows"]].count(True) == 2


def test_the_same_within_an_hour_is_one_and_another_band_is_no_difference(site):
    store, now = Store(), time.time()
    for ago in (9000, 1800, 900, 0):
        take(site, store, CAME[1] if ago else CAME[1].replace("phy0", "phy1"), now=now - ago)
    rows = told(site, store)["rows"]
    assert [r["n"] for r in rows] == [3, 1] and rows[0]["with"]["band"] == "5 GHz" and rows[0]["since"] == int(now - 1800)
    two = [f"dropbear[1]: Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:{k} from 192.168.20.77:4000" for k in ("abc", "def")]
    take(site, store, *two, now=now)
    assert [r["with"] for r in told(site, store, q="ssh login thermo")["rows"]] == [{"ip": "thermo"}]        # nobody's keys, both of them


def test_finding_by_what_the_sentence_says_and_by_what_the_device_wrote(site):
    store = Store()
    take(site, store, *CAME, "netifd: something else", "dropbear[1]: Bad password attempt for 'root' from 192.168.20.77:50000")
    says = lambda **k: [r["say"] for r in told(site, store, **k)["rows"]]                    # noqa: E731
    assert says(q="thermo JOINED") == says(q=THERMO) == ["{sta} joined the {wifi} Wi-Fi"]
    assert says(show="look") == ["Wrong SSH password from {ip}"] == says(source="dropbear")
    assert says(q="associated") == [] and len(says(q="associated", show="all")) == 1
    assert told(site, store, q="nowhere")["rows"] == [] and told(site, store, limit=1)["total"] == 3


def test_its_own_logins_are_routine(site, tmp_path):
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f lcc"
    (tmp_path / "k.pub").write_text(key)
    own, store = own_key(tmp_path / "k"), Store()
    assert own.startswith("SHA256:") and own_key(None) == own_key(tmp_path / "gone") == ""
    take(site, store, f"dropbear[1]: Pubkey auth succeeded for 'root' with ssh-ed25519 key {own} from 192.168.20.77:4000")
    assert told(site, store, own=own)["routine"] == 1 and told(site, store)["total"] == 1


def test_a_full_log_is_read_quickly(site):
    store, now = Store(), int(time.time())
    many = ["phy0-ap0: STA %s IEEE 802.11: authenticated", "phy0-ap0: AP-STA-CONNECTED %s", "phy0-ap0: STA %s WPA: pairwise key handshake completed (RSN)", "something else %s"]
    store.log([(now - k, "gw", 6, "hostapd", many[k % 4] % f"02:00:00:00:{k // 256 % 256:02x}:{k % 256:02x}") for k in range(MOST)], [])
    was = time.perf_counter()
    got = told(site, store)
    assert got["routine"] == MOST / 2 and len(got["rows"]) == 100 and time.perf_counter() - was < 10
