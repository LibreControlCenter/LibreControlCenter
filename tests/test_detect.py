"""The detectors on what the log and the counters say already (detect.py)."""

import json
import time

import pytest

from lcc import detect
from lcc.load import load_site
from lcc.logs import WRONG, Logs
from lcc.model import Detection, Fine
from lcc.store import Store

from test_features import files, root  # noqa: F401

CAM = {"mac": "02:c1:00:00:00:05", "ip": "192.168.20.41", "hostname": "camera"}
PC = {"mac": "02:c1:00:00:00:09", "ip": "192.168.10.50", "hostname": "desk"}
HOUR = 3600
KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"


def packet(dst, dport=0, src=CAM["ip"], proto="TCP", flags="SYN URGP=0", why="reject things forward: ", sport=40000, into="br-lan.20", to="br-lan.10"):
    return f"{why}IN={into} OUT={to} MAC=02:00:00:00:00:01:02:c1:00:00:00:05:08:00 SRC={src} DST={dst} LEN=60 PROTO={proto} SPT={sport} DPT={dport} {flags}"


def came(ip, key=None):
    return f"dropbear[7]: Pubkey auth succeeded for 'root' with ssh-ed25519 key {key} from {ip}:50000" if key else f"dropbear[7]: Password auth succeeded for 'root' from {ip}:50000"


@pytest.fixture
def poll(root):          # noqa: F811
    logs, start = Logs(), time.time()

    def go(*lines, at=0, ago=0, clients=(CAM, PC), macs=()):
        now = start + at
        return [e["text"] for e in logs.take(go.site, go.store, "gw", {"lines": [(now - ago, 6, x) for x in lines]}, list(clients), 1e7, now, macs)]
    go.site, go.store, go.now, go.logs = load_site(root / "s"), Store(None), start, logs
    go.kinds = lambda: [(f["kind"], f["subject"], f["severity"]) for f in go.store.findings()]
    return go


# --- an address that nobody has ------------------------------------------------

def knock(dst="192.168.10.9", dport=80, src=CAM["ip"], proto="TCP"):
    return packet(dst, dport, src, proto, why="lcc decoy: ", to="")


def test_a_decoy(poll):
    # Once: whoever looks what is there does that. It is written down.
    assert poll(knock(), knock()) == [] and poll.kinds() == [("decoy", "decoy", "look")]
    assert poll(knock(dport=443), at=60) == []
    assert poll(knock(dport=22), at=90) == ["camera knocks at the doors of 192.168.10.9, which is only there as a decoy"]
    assert poll.kinds() == [("decoy", "decoy", "likely")] and poll(knock(dport=23), at=120) == []


def test_two_decoys(poll):
    assert poll(knock(), knock("192.168.20.9", 0, proto="ICMP")) == ["camera knocks at the doors of 192.168.20.9, which is only there as a decoy"]


def test_slow_enough_is_only_worth_a_look(poll):
    for i, port in enumerate((80, 443, 22, 23)):
        assert poll(knock(dport=port), at=i * 700) == []
    assert poll.kinds() == [("decoy", "decoy", "look")]


def test_a_program_that_shows_the_network_is_never_sure(poll):
    """It sets off the decoys, is refused everywhere, and Snort knows some of what it sends."""
    poll(*(knock(dport=p) for p in range(1, 30)), *(packet(f"192.168.10.{i}", 445) for i in range(20, 60)), *(packet(PC["ip"], p) for p in range(1, 60)),
         f'snort[1]: [1:5:1] "INDICATOR-SCAN made up" [Priority: 2] {{TCP}} {CAM["ip"]}:5 -> {PC["ip"]}:80')
    assert len(poll.kinds()) == 3 and "sure" not in {k[2] for k in poll.kinds()}


def test_where_a_decoy_can_be(root):          # noqa: F811
    def at(*ips, **more):
        def change(d):
            d["detection"] = {"decoys": list(ips)} | more
        return files(root, change=change)
    f = at("192.168.20.9", "192.168.10.9")
    assert "list ipaddr '192.168.10.9/32'" in (net := f["/etc/config/network"].content) and net.index("192.168.10.1/24") < net.index("192.168.10.9/32") < net.index("192.168.20.1/24") < net.index("192.168.20.9/32")
    assert "ip daddr { 192.168.10.9, 192.168.20.9 }" in f["/etc/lcc/decoy.nft"].content and "lcc_decoy" in f["/etc/config/firewall"].content
    assert not [x for x in at() if "decoy" in x] and "decoy" not in at()["/etc/config/network"].content + at()["/etc/config/firewall"].content
    for wrong, why in (("192.168.10.1", "already"), ("192.168.10.255", "not a host"), ("192.168.10.150", "DHCP pool"), ("198.51.100.4", "none of the networks")):
        with pytest.raises(Exception, match=why):
            at(wrong)
    with pytest.raises(Exception, match="already"):
        at("192.168.10.9", "192.168.10.9")


# --- one door after the other --------------------------------------------------

def test_many_addresses(poll):
    assert poll(*(packet(f"192.168.10.{i}", 445) for i in range(20, 27))) == [] and poll.kinds() == []
    assert poll(packet("192.168.10.27", 445)) == ["camera tries many addresses in the other networks and is refused"]
    assert poll.kinds() == [("scan", "addresses", "likely")]
    assert poll(*(packet(f"192.168.10.{i}", 445) for i in range(30, 60)), at=30) == []          # told once
    assert poll.store.findings()[0]["n"] == 31


def test_many_ports(poll):
    assert poll(*(packet(PC["ip"], p) for p in range(1, 12))) == []
    assert poll(packet(PC["ip"], 12)) == ["camera tries many ports at desk and is refused"]


def test_who_does_not_scan(poll):
    """What happened in a real house, with other names."""
    same = [packet("192.168.10.60", 9100)] * 200                                            # a program that wants its printer back
    cloud = [packet(f"203.0.113.{i}", 443, to="eth1") for i in range(1, 60)]                # a device without internet
    late = [packet(PC["ip"], 40000 + i, flags="ACK FIN URGP=0") for i in range(40)]
    answers = [packet(PC["ip"], 40000 + i, proto="UDP", flags="LEN=9", sport=53) for i in range(40)]
    paused = [packet(f"192.168.10.{i}", 445, why="lcc paused: ") for i in range(1, 60)]
    everybody = [packet(a, 5353, proto="UDP") for a in ("224.0.0.251", "255.255.255.255", "192.168.10.255")] * 9
    outside = [packet(f"192.168.10.{i}", 445, src="198.51.100.4", into="eth1", why="reject wan forward: ") for i in range(1, 60)]
    let_in = [packet(f"192.168.10.{i}", 445, why="accept things forward: ") for i in range(1, 60)]
    for lines in (same, cloud, late, answers, paused, everybody, outside, let_in):
        assert poll(*lines) == [] and poll.kinds() == [], lines[0]


def test_slowly_is_not_many(poll):
    """Ten minutes by the time of the lines, whenever they arrive."""
    for i in range(20):
        assert poll(packet(f"192.168.10.{20 + i}", 445), ago=20000 - i * 120) == []
    assert poll.kinds() == []


def test_a_scanner_app_is_never_sure(poll):
    """It tries doors, and what it sends sets off a rule or two."""
    snort = 'snort[1]: [1:{}:5] "{}" [Classification: x] [Priority: 3] {{TCP}} {}:1 -> 203.0.113.80:80'
    poll(*(packet(f"192.168.10.{i}", 445) for i in range(20, 40)))
    poll(snort.format(1, "SERVER-WEBAPP something", CAM["ip"]), at=60)
    assert {s for *_, s in poll.kinds()} == {"likely"}
    assert "Two different signs of malware at camera" in poll(snort.format(2, "MALWARE-CNC beacon", CAM["ip"]), at=120)


def test_fine_here(poll):
    poll.site = poll.site.model_copy(update={"detection": Detection(fine=[Fine(kind="scan", who=CAM["mac"])])})
    assert poll(*(packet(f"192.168.10.{i}", 445) for i in range(20, 40))) == [] and len(poll.kinds()) == 1


# --- logins ----------------------------------------------------------------------

def test_guessing_slowly(poll):
    bad = "dropbear[2]: Bad password attempt for 'root' from 192.168.20.41:50000"
    said = [x for i in range(14) for x in poll(bad, at=i * 1200)]
    assert said == ["Failed logins at gw from 192.168.20.41, 12 within a day"]
    assert poll.kinds() == [("login", "gw", "likely")]


def test_guesses_of_a_day_only(poll):
    bad = "dropbear[2]: Bad password attempt for 'root' from 192.168.20.41:50000"
    assert [x for i in range(20) for x in poll(bad, at=i * 9000)] == []
    assert detect.slow(poll.store, "gw", WRONG, poll.now + 19 * 9000) == {"192.168.20.41": 10}


def test_the_first_day_only_learns(poll):
    assert poll(came(PC["ip"])) == []
    assert poll(came(PC["ip"]), at=2 * detect.DAY) == []
    assert poll(came(CAM["ip"]), at=2 * detect.DAY) == ["First login at gw from camera, with a password"]
    assert poll(came(CAM["ip"]), at=2 * detect.DAY + 60) == [] and poll.kinds() == [("access", "gw", "likely")]


def test_what_the_log_knows_from_before(poll):
    poll.store.log([(int(poll.now) - 9000, "gw", 6, "dropbear", came(PC["ip"]).partition(": ")[2])], [])
    poll(came(CAM["ip"]))
    assert poll(came(PC["ip"]), at=2 * detect.DAY) == []
    assert len(json.loads(poll.store.note("logins"))["had"]) == 3               # the address from the log and the device behind it, and the camera


def test_a_login_is_not_remembered_for_ever(poll):
    poll(came(PC["ip"]), came(CAM["ip"]))
    later = (poll.site.history.days + 5) * detect.DAY
    assert poll(came(PC["ip"]), at=later - 9 * detect.DAY) == []
    assert poll(came(PC["ip"]), at=later) == [] and poll(came(CAM["ip"]), at=later) == ["First login at gw from camera, with a password"]
    # And deleted with the rest that is known about somebody.
    assert len(detect.places(poll.store, [CAM["mac"]])) == 1 and len(detect.places(poll.store, [CAM["mac"]], drop=True)) == 1
    assert detect.places(poll.store, [CAM["mac"]]) == [] and len(detect.places(poll.store, [PC["mac"]])) == 1


def test_the_same_device_with_another_address(poll):
    poll(came(PC["ip"]))
    assert poll(came("192.168.10.99"), at=2 * detect.DAY, clients=[PC | {"ip": "192.168.10.99"}]) == []


def test_with_which_key(poll):
    mark = next(iter(detect_keys()))
    poll.site = poll.site.model_copy(update={"access": poll.site.access.model_copy(update={"ssh_keys": [f"ssh-ed25519 {KEY} anna@laptop"]})})
    poll(came(PC["ip"], mark))
    assert poll(came(CAM["ip"], mark), at=2 * detect.DAY) == ["First login at gw from camera, with the key anna@laptop"]
    assert poll(came(CAM["ip"], "SHA256:somebody/elses+key"), at=2 * detect.DAY) == ["Login at gw from camera with a key that this site does not know"]
    poll.logs.own = "SHA256:ours"
    assert poll(came(PC["ip"], "SHA256:ours"), at=2 * detect.DAY) == ["First login at gw from desk, with the key LibreControlCenter"]
    assert sorted(k[2] for k in poll.kinds()) == ["likely", "look"]


def detect_keys():
    from lcc.said import fingerprints
    return fingerprints([f"ssh-ed25519 {KEY} anna@laptop"])


def test_every_way_in_is_read():
    assert detect.came_in(came("fe80::1%br-lan.10")) == ("password", "fe80::1%br-lan.10")
    assert detect.came_in("luci: accepted login on / for root from 192.168.10.50") == ("password", "192.168.10.50")
    assert detect.came_in("luci: failed login on / for root from 192.168.10.50") is None


# --- uploads ---------------------------------------------------------------------

def used(store, mac, days, most, last, hour):
    with store.lock, store.db:
        for h in range(hour - days * 24 * HOUR, hour, 6 * HOUR):
            store.db.execute("insert into usage values (?, ?, 0, ?)", (mac, h, most))
        store.db.execute("insert into usage values (?, ?, 0, ?)", (mac, hour, last))


@pytest.mark.parametrize("days, most, last, found", [
    (20, 10**8, 2 * 10**9, True), (20, 0, 6 * 10**8, True), (20, 10**9, 2 * 10**9, False), (20, 10**7, 4 * 10**8, False), (5, 10**7, 2 * 10**9, False)],
    ids=["far more", "never sent anything", "not that much more", "little all the same", "not known for long"])
def test_an_upload_like_never_before(days, most, last, found):
    store, hour = Store(None), int(time.time()) // HOUR * HOUR - HOUR
    used(store, CAM["mac"], days, most, last, hour)
    got = detect.uploads(store, hour)
    assert bool(got) == found and all(h["severity"] == "look" and h["more"]["sent"] == last for h in got)


# --- somebody who says that the router's address is their own ------------------------

def test_the_routers_address(poll):
    net = poll.site.networks[0]
    line = (f"lcc foreign router: IN=lan1 OUT=lan2 MACSRC=02:66:00:00:00:01 MACDST=ff:ff:ff:ff:ff:ff MACPROTO=0806 ARP HTYPE=1 PTYPE=0x0800 OPCODE=2 "
            f"MACSRC=02:66:00:00:00:01 IPSRC={net.router_ip} MACDST=00:00:00:00:00:00 IPDST=192.168.10.50")
    assert poll(line) == [f"Somebody pretends to be the router in {net.name} and was stopped at gw: 02:66:00:00:00:01"]
    assert poll(line, at=30) == [] and poll.kinds() == [("router", net.name, "likely")]
    row = poll.store.packets(0, 2**40)["rows"][0]
    assert (row["rule"], row["net"], row["proto"], row["mac"]) == ("Pretends to be the router", net.name, "arp", "02:66:00:00:00:01")


def test_our_own_that_takes_over_is_nobody_foreign(poll):
    net = poll.site.networks[0]
    line = f"lcc foreign router: IN=lan1 OUT= ARP HTYPE=1 PTYPE=0x0800 OPCODE=1 MACSRC=02:0a:00:00:00:02 IPSRC={net.router_ip} MACDST=00:00:00:00:00:00 IPDST={net.router_ip}"
    assert poll(line, macs={"02:0a:00:00:00:02"}) == [] and poll.kinds() == []
