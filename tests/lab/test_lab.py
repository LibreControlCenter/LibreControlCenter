"""The rows of the failure table in ROADMAP.md that need a router.

    LCC_LAB=1 pytest tests/lab -n 6 --dist loadgroup

A test marked `fault` shows a fault that is there. It is strict: whoever
repairs one has to take the mark away.
"""
import base64
import gzip
import hashlib
import io
import json
import os
import random
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(not os.environ.get("LCC_LAB") or not shutil.which("qemu-system-x86_64"), reason="needs LCC_LAB=1 and QEMU")

from . import vm  # noqa: E402
from .home import Home, broken_version, differs, released  # noqa: E402

FINE = {"join": True, "dhcp": True, "dns": True, "internet": True, "router": True}
THINGS = dict(ssid="Demo-Things", key="demo-things-key", how="psk", net="10.77.20")
THINGS_MAY = {"join": True, "dhcp": True, "dns": True, "internet": False, "router": False}
TABLET = {"mac": "02:00:00:00:00:99", "network": "lan", "host": 77}
DEADMAN = vm.DEADMAN
# The new files are there and the services are being restarted.
IN_THE_MIDDLE = "for i in 1 2 3 4 5; do grep -qs ^reload /tmp/lcc-apply/stage && echo there && break; sleep 1; done"


def fault(why):
    return pytest.mark.xfail(strict=True, reason=why, raises=AssertionError)


def nft(rule):
    """A file of the site's own with one more firewall rule."""
    return {"path": "/etc/nftables.d/50-lab.nft", "content": f"chain lab {{\n\ttype filter hook {rule}\n}}\n"}


def to_the_middle(home) -> str:
    """Starts an apply and comes back when the router restarts its services. A busy machine
    may be too slow before that, and then the controller has given up: once more."""
    for again in (True, False):
        job = home.start()
        while home.router.ssh(IN_THE_MIDDLE, check=False).strip() != "there":
            j = home.api("GET", f"jobs/{job}?log=1", full=True)
            if j["state"] != "running":
                break
        else:
            return job
        assert again and "It took longer than" in j["log"], j["log"][-1500:]


def many(home):
    """A change that writes into several files, one after the other."""
    home.change(gw={"files": [{"path": f"/etc/lab/{n}", "content": f"{n}\n" * 50} for n in "abcdef"]}, tablet=TABLET)


@pytest.fixture
def home(tmp_path):
    h = Home(tmp_path)
    yield h
    h.close()


def once(make, **how):
    """One run on the router, looked at by several tests."""
    @pytest.fixture(scope="module", name=make.__name__)
    def f(tmp_path_factory):
        h = Home(tmp_path_factory.mktemp(make.__name__), **how)
        try:
            yield make(h)
        finally:
            h.close()
    return f


# --- the ordinary -----------------------------------------------------------------------

def test_two_applies_in_a_row(home):
    assert home.probe() == FINE, home.router.why
    many(home)
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    # The router came without what the check needs, and the first apply brought it.
    assert {"ip-tiny", "kmod-veth"} <= set(home.packages()) and "now lan dhcp ok" in home.router.ssh("lcc-apply status")
    assert home.probe() == FINE, home.router.why
    home.change(phone=TABLET | {"mac": "02:00:00:00:00:98", "host": 78})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    assert home.probe() == FINE, home.router.why
    assert home.probe(**THINGS) == THINGS_MAY
    j = home.apply()
    assert j["state"] == "ok" and not j["result"]["gw"]["write"]


@pytest.mark.parametrize("what", ["network reload", "network restart", "wpad restart", "dnsmasq restart", "firewall restart", "usteer restart",
                                  "usteer stop", "lcc-bridge restart", "lcc-bridge stop", "odhcpd restart", "log restart", "reboot"])
def test_a_service_restarted_by_itself(home, what):
    if what == "reboot":
        home.router.reboot()
    else:
        home.router.ssh(f"/etc/init.d/{what} >/dev/null 2>&1", 90, check=False)
        time.sleep(3)                      # some of them only begin now
    home.router.settled()
    assert home.probe() == FINE, home.router.why
    assert home.probe(**THINGS) == THINGS_MAY


def test_a_wifi_is_switched_on_the_spot(home):
    """Without an apply, and the next apply leaves it as it was switched."""
    w = next(w for w in home.api("GET", "")["wifi"]["wlans"] if w["id"] == "things")
    home.api("POST", "/changes", {"ops": [{"op": "put", "collection": "wlans", "key": "things", "value": {k: v for k, v in w.items() if k != "id"} | {"toggle": "things_wifi"}}], "message": "lab"})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]

    def sent():
        end = time.time() + 60
        while "wifi" not in (gw := home.api("GET", "/live?now=1")["devices"]["gw"]):          # busy after an apply, it can miss one question
            assert time.time() < end, gw
            time.sleep(2)
        return any(x["ssid"] == "Demo-Things" for x in gw["wifi"])

    def switch(on):
        assert home.api("POST", "/wlans/things/switch", {"on": on}) == {"failed": {}}
        end = time.time() + 60
        while sent() != on:
            assert time.time() < end, "nothing was switched"
            time.sleep(2)
        home.router.settled()
    assert sent()
    switch(False)
    home.change(tablet=TABLET)
    j = home.apply()
    assert j["state"] == "ok" and not sent() and home.probe() == FINE, j["log"][-1500:]
    switch(True)
    assert home.probe(**THINGS) == THINGS_MAY and not home.api("GET", "/pending")["changes"]


# --- the internet -------------------------------------------------------------------------

@pytest.mark.parametrize("how", ["cable", "dead"])
def test_applying_without_internet(home, how):
    home.router.cable(False) if how == "cable" else home.net.dead()
    home.change(tablet=TABLET)
    j = home.apply()
    assert j["state"] == "ok", j["log"][-600:]


# --- power --------------------------------------------------------------------------------

def test_a_power_cut_right_after_an_apply(home):
    many(home)
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    home.router.power_cut()
    home.router.settled()
    now, want = home.files(), home.wanted()
    assert [f for f in want if now.get(f) != want[f]] == []
    assert home.probe() == FINE, home.router.why


@once
def cut_in_the_middle(home):
    was = home.files()
    many(home)
    job = to_the_middle(home)
    home.router.power_cut()
    home.kill()
    home.router.settled()
    time.sleep(10)                         # whoever wants to put it right has had the time
    home.router.settled()
    now, want = home.files(), home.wanted()
    changed = [f for f in want if was.get(f) != want[f]]
    return {"job": job, "old": [f for f in changed if now.get(f) == was.get(f)], "new": [f for f in changed if now.get(f) == want[f]],
            "changed": changed, "probe": home.probe()}


@pytest.mark.xdist_group("cut")
def test_a_power_cut_in_the_middle_leaves_the_old_or_the_new(cut_in_the_middle):
    c = cut_in_the_middle
    assert c["old"] == [] or c["new"] == [], c


@pytest.mark.xdist_group("cut")
def test_a_power_cut_in_the_middle_leaves_a_network(cut_in_the_middle):
    assert cut_in_the_middle["probe"] == FINE


# --- the controller stops -------------------------------------------------------------------

@once
def controller_stops(home):
    was, boot = home.files(), home.router.boot_id()
    many(home)
    to_the_middle(home)
    home.kill()
    home.router.rebooted(boot, DEADMAN + 150)
    home.router.settled()
    now = home.files()
    home.serve()
    time.sleep(12)
    return {"differs": differs(was, now), "probe": home.probe(), "status": home.api("GET", "/status"), "events": home.api("GET", "/events")}


@pytest.mark.xdist_group("stops")
def test_the_router_goes_back_by_itself_when_the_controller_stops(controller_stops):
    assert controller_stops["probe"] == FINE
    assert [f for f in controller_stops["differs"] if not f.startswith("/etc/lab/")] == []


@pytest.mark.xdist_group("stops")
def test_nothing_of_an_interrupted_apply_stays(controller_stops):
    assert controller_stops["differs"] == []


@pytest.mark.xdist_group("stops")
def test_the_page_tells_how_an_interrupted_apply_ended(controller_stops):
    told = [e for e in controller_stops["events"] if e.get("kind") == "applied"]
    assert told and told[0]["level"] == "bad" and "The old settings are back" in told[0]["text"], told


# --- quick, and without disturbing anybody ---------------------------------------------------

STAYS = "02:00:00:00:00:77"
STAGES = "cat /tmp/lcc-apply/reload; echo --; cat /tmp/lcc-apply/joins.sent; echo --; grep -c 'AP-STA-DISCONNECTED' /tmp/l; echo --; ip netns exec c udhcpc -i w9 -n -q -s /tmp/ip.sh"


# What the hook tells Home Assistant about somebody new, written down instead of sent.
TOLD = """mkdir -p /tmp/stub; printf '#!/bin/sh\\necho "$*" >> /tmp/stub/told\\n' > /tmp/stub/mosquitto_pub; chmod +x /tmp/stub/mosquitto_pub
for ip in %s; do PATH=/tmp/stub:$PATH ACTION=add MACADDR=02:00:00:00:00:77 IPADDR=$ip sh /etc/hotplug.d/dhcp/90-lcc; done
sed -n 's/.*event\\/dhcp.*"ip":"\\([^"]*\\)".*"net":"\\([^"]*\\)".*/\\1 \\2/p' /tmp/stub/told"""


def test_networks_larger_and_smaller_than_usual(home):
    """One grows to a /22 and gives out what was not in it before, another shrinks to a /28."""
    nets = {n["name"]: n for n in home.api("GET", "")["networks"]}
    put = lambda name, **how: {"op": "put", "collection": "networks", "key": name, "value": {k: v for k, v in (nets[name] | how).items() if k != "name"}}   # noqa: E731
    home.api("POST", "/changes", {"message": "lab", "ops": [
        put("things", address="10.77.20.1/22", dhcp={"start": 600, "limit": 300}), put("visitors", address="10.77.30.17/28", dhcp={"start": 6, "limit": 9})]})
    j = home.apply()
    assert j["state"] == "ok", j["log"]
    assert home.probe(**THINGS) == THINGS_MAY and home.probe() == FINE, home.router.why
    leases = [x.split()[2] for x in home.router.ssh("cat /tmp/dhcp.leases").splitlines()]
    assert [ip for ip in leases if ip.startswith("10.77.22.")], leases
    ranges = home.router.ssh("grep -h dhcp-range /var/etc/dnsmasq.conf.*")
    assert "10.77.22.88,10.77.23.131,255.255.252.0" in ranges and "10.77.30.22,10.77.30.30,255.255.255.240" in ranges
    said = home.router.ssh(TOLD % "10.77.22.90 10.77.24.1 10.77.30.30 10.77.10.200").splitlines()
    assert said == ["10.77.22.90 things", "10.77.24.1 ", "10.77.30.30 visitors", "10.77.10.200 lan"]


# A provider inside the router: it takes the cable to the internet for itself and lets in who dials in, over VLAN 7.
PROVIDER = r"""set -e
ip netns add isp; ip link add wan0 type veth peer name isp0; ip link set isp0 netns isp; ip link set eth1 netns isp; ip link set wan0 up
in_isp() { ip netns exec isp "$@"; }
in_isp ip link set lo up; in_isp ip link set isp0 up; in_isp ip link add link isp0 name isp0.7 type vlan id 7; in_isp ip link set isp0.7 up
in_isp ip addr add 10.78.0.60/24 dev eth1; in_isp ip link set eth1 up; in_isp ip route add default via 10.78.0.2
in_isp sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
in_isp nft add table ip nat; in_isp nft 'add chain ip nat post { type nat hook postrouting priority 100; }'; in_isp nft add rule ip nat post oifname eth1 masquerade
printf 'require-chap\nlcp-echo-interval 10\nlcp-echo-failure 3\nnodefaultroute\nms-dns 10.78.0.3\nname isp\n' > /tmp/isp.opts
echo '"me@isp" * "dial-in-word" *' >> /etc/ppp/chap-secrets
ip netns exec isp pppoe-server -k -g $(ls /usr/lib/pppd/*/pppoe.so) -I isp0.7 -L 10.99.0.1 -R 10.99.0.50 -N 5 -O /tmp/isp.opts </dev/null >/tmp/isp.log 2>&1 &
sleep 2; pidof pppoe-server"""
FETCH = "ip netns exec c uclient-fetch -q -T 4 -O /dev/null %s && echo gets it || echo does not"


def test_a_line_that_is_dialled(home):
    """PPPoE behind a VLAN tag: it comes up, whoever is cut off stays cut off, and an apply after that leaves it alone."""
    pk = home.api("GET", "")["packages"]
    home.api("PUT", "/sections/packages", pk | {"gateway": pk["gateway"] | {"install": [*pk["gateway"]["install"], "rp-pppoe-server"]}})
    sqm = {"enabled": True, "download_kbit": 95000, "upload_kbit": 38000}
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    r = home.router
    r.ssh(PROVIDER)
    home.api("PUT", "/secrets/wan_password", {"value": "dial-in-word"})
    home.change(gw={"wan": {"port": "wan0", "vlan": 7, "proto": "pppoe", "username": "me@isp", "password": {"$secret": "wan_password"},
                            "sqm": sqm}})
    # Shaping needs packages, and the only way to them is the line that is still to be dialled.
    assert "sqm-scripts" not in r.ssh("apk info") and r.ssh("apk update >/dev/null 2>&1 && echo there || echo no").strip() == "no"
    j = home.apply()
    assert j["state"] == "ok" and "lccline" not in r.ssh("ubus list; cat /etc/config/network"), (j["log"][-1500:], r.ssh("logread | grep -i ppp | tail -n 20; cat /tmp/isp.log", check=False))
    assert home.probe() == FINE and home.probe(**THINGS) == THINGS_MAY, r.why
    up = r.ssh("ifstatus wan; ip -4 addr show pppoe-wan; tc qdisc show dev pppoe-wan")
    assert '"l3_device": "pppoe-wan"' in up and "10.99.0.5" in up and "cake" in up, up
    # Pausing goes by the way out: with the port in its place nobody would notice that it does nothing.
    r.stay(how="busy")
    r.ssh("ip netns exec c ip route add default via 10.77.10.1")
    fetch = lambda: r.ssh(FETCH % home.net.url).strip()       # noqa: E731
    assert fetch() == "gets it"
    r.ssh("/etc/lcc/cut.sh pause 60 02:00:00:00:00:77")
    assert fetch() == "does not"
    r.ssh("/etc/lcc/cut.sh free 02:00:00:00:00:77")
    assert fetch() == "gets it"
    was = json.loads(r.ssh("ifstatus wan"))["uptime"]
    home.change(tablet=TABLET)
    j = home.apply()
    assert j["state"] == "ok" and json.loads(r.ssh("ifstatus wan"))["uptime"] > was, j["log"][-1500:]
    # The provider throws everybody out: it dials again by itself.
    r.ssh("kill $(pgrep -f '^(/usr/sbin/)?pppd .*isp.opts')", check=False)
    end = time.time() + 60
    while time.time() < end and json.loads(r.ssh("ifstatus wan")).get("uptime", 999) >= was:
        time.sleep(2)
    assert home.probe() == FINE, r.why


# Two providers inside the router, and the same page behind each. The page says which one it came through.
TWO = r"""set -e
for n in 1 2; do
	ip netns add isp$n; ip link add line$n type veth peer name isp$n; ip link set isp$n netns isp$n; ip link set line$n up
	ip netns exec isp$n ip link set lo up; ip netns exec isp$n ip link set isp$n up
	ip netns exec isp$n ip addr add 10.9$n.0.1/24 dev isp$n; ip netns exec isp$n ip addr add 203.0.113.5/32 dev lo
	mkdir -p /tmp/www$n; echo "through $n" > /tmp/www$n/index.html
	ip netns exec isp$n uhttpd -p 203.0.113.5:80 -h /tmp/www$n </dev/null >/dev/null 2>&1
done"""
PAGE = "http://203.0.113.5/"
DEAD = "nft add chain netdev lab one '{ type filter hook ingress device line1 priority 0; }'; nft add rule netdev lab one drop"


class Lines:
    """A router with two of them, and somebody in the Wi-Fi who keeps asking for the page."""
    def __init__(self, home) -> None:
        self.home, self.r = home, home.router
        self.r.ssh(TWO)
        line = lambda n: {"port": f"line{n}", "proto": "static", "address": f"10.9{n}.0.2/24", "gateway": f"10.9{n}.0.1"}      # noqa: E731
        doc = home.api("GET", "")
        home.api("PUT", "/sections/alerts", (doc.get("alerts") or {}) | {"probe": ["203.0.113.5"]})
        home.api("PUT", "/sections/apply", doc["apply"] | {"internet_check_url": PAGE})
        home.change(gw={"wan": line(1), "wan2": line(2)})
        self.apply()
        self.r.stay(how="busy")
        self.comes()
        self.until("through 1", 20)

    def apply(self) -> None:
        j = self.home.apply()
        assert j["state"] == "ok", j["log"][-1500:]

    def comes(self) -> None:
        self.r.ssh("ip netns exec c ip route replace default via 10.77.10.1")

    def page(self) -> str:
        return self.r.ssh(f"ip netns exec c uclient-fetch -q -T 3 -O - {PAGE} || echo nothing", check=False).strip()

    def until(self, what: str, seconds: float) -> float:
        began = time.time()
        while time.time() < began + seconds:
            if self.page() == what:
                return time.time() - began
            time.sleep(1)
        raise AssertionError((what, self.r.ssh("cat /var/run/lcc-lines; ip route; logread | grep lcc-lines; nft list table inet lcc; ip netns exec c ip route; tail -n 5 /tmp/stay.log", check=False)))

    def seen(self) -> dict:
        time.sleep(6)
        return self.home.api("GET", "/live")["wan"]


def test_the_second_line_takes_over(home):
    """The first is up but leads nowhere: everything goes on through the second, and back afterwards."""
    t, r = Lines(home), home.router
    live = t.seen()
    assert live["line"] == "wan" and live["lines"] == {"wan": True, "wan2": True} and live["online"], live
    r.ssh(DEAD)
    assert t.until("through 2", 60) < 40
    # Nothing goes on over a line it cannot come through.
    assert "10.91.0.2" not in r.ssh("grep 203.0.113.5 /proc/net/nf_conntrack | grep 10.77.10.240 || true")
    assert r.probe(PAGE) == FINE, r.why
    t.comes()                                # the probe took the way out along
    t.until("through 2", 10)
    r.ssh("/etc/lcc/cut.sh pause 60 02:00:00:00:00:77")
    assert t.page() == "nothing"
    r.ssh("/etc/lcc/cut.sh free 02:00:00:00:00:77")
    t.until("through 2", 10)
    live = t.seen()
    assert live["line"] == "wan2" and live["lines"] == {"wan": False, "wan2": True} and live["online"], live
    # Meanwhile an apply is an apply like any other.
    home.change(tablet=TABLET)
    t.apply()
    t.until("through 2", 10)
    r.ssh("nft delete chain netdev lab one")
    t.until("through 1", 60)
    said = [e["text"] for e in home.api("GET", "/events?limit=50") if e["kind"] == "line"]
    assert any("Nobody answers through the first internet line, the second one is used" in x for x in said), said


# More places behind each provider, and whoever asks there hears which one it was and where the question came from.
MANY = r"""set -e
mkdir -p /tmp/many/cgi-bin; printf '#!/bin/sh\necho; echo "$REMOTE_ADDR"\n' > /tmp/many/cgi-bin/me; printf '#!/bin/sh\necho; for i in $(seq 45); do echo $i; sleep 1; done\n' > /tmp/many/cgi-bin/slow; chmod +x /tmp/many/cgi-bin/*
for n in 1 2; do
	for i in $(seq 101 130); do ip netns exec isp$n ip addr add 203.0.113.$i/32 dev lo; done
	ip netns exec isp$n uhttpd -p 0.0.0.0:81 -h /tmp/many </dev/null >/dev/null 2>&1
done
ip netns exec c uhttpd -p 0.0.0.0:82 -h /tmp/many </dev/null >/dev/null 2>&1"""


def test_both_lines_at_once(home):
    """Each gets its share, who asks the same place stays on one line, and a line
    that dies takes along only what ran over it."""
    home.router.fetch("conntrack")      # later there is no way to the packages
    t, r = Lines(home), home.router
    r.ssh(MANY)
    every = range(101, 131)

    def over() -> dict[int, str]:
        out = r.ssh("for i in $(seq 101 130); do echo $i $(ip netns exec c uclient-fetch -q -T 3 -O - http://203.0.113.$i:81/cgi-bin/me); done", 120)
        return {int(x.split()[0]): (x.split() + ["", ""])[1] for x in out.splitlines()}

    def comes_in(n: int) -> str:
        return r.ssh(f"ip netns exec isp{n} uclient-fetch -q -T 3 -O - http://10.9{n}.0.2:82/cgi-bin/me || echo nothing", check=False).strip()

    site = home.api("GET", "")
    home.api("PUT", "/sections/firewall", site["firewall"] | {"redirects": [{"id": "door", "name": "door", "src": "wan", "dest": "lan", "proto": ["tcp"], "src_dport": "82", "dest_ip": "10.77.10.240", "dest_port": "82", "target": "DNAT"}]})
    t.apply()
    # Also with the second one only a spare: what comes in over it is answered over it.
    assert set(over().values()) == {"10.91.0.2"}
    assert (comes_in(1), comes_in(2)) == ("10.91.0.1", "10.92.0.1"), r.ssh("nft list table inet lcc; ip rule; ip route show table 801; ip route show table 802")

    now = next(d for d in site["devices"] if d["name"] == "gw")
    home.change(gw={"wan2": now["wan2"] | {"share": 50}})
    t.apply()
    end = time.time() + 30
    while time.time() < end and r.ssh("cat /var/run/lcc-lines.way", check=False).strip() != "both":
        time.sleep(1)
    dealt = over()
    told = lambda: r.ssh("nft list table inet lcc; ip rule; ip route show table 801; ip route show table 802; cat /var/run/lcc-lines*; logread | grep lcc-lines", check=False)     # noqa: E731
    assert set(dealt.values()) == {"10.91.0.2", "10.92.0.2"} and 5 < list(dealt.values()).count("10.92.0.2") < 25, (dealt, told())
    assert over() == dealt
    assert (comes_in(1), comes_in(2)) == ("10.91.0.1", "10.92.0.1")
    # Its own networks and the router itself are where they were.
    assert r.ssh("ip netns exec c nslookup demo-gw.lan 10.77.10.1", check=False).count("10.77.10.1") >= 2

    way = lambda: r.ssh("cat /var/run/lcc-lines.way", check=False).strip()       # noqa: E731

    def becomes(what: str, seconds: float) -> None:
        end = time.time() + seconds
        while time.time() < end and way() != what:
            time.sleep(1)
        assert way() == what, told()

    def load(place: int, name: str) -> None:
        """Something that takes 45 seconds, a number every second."""
        r.ssh(f"ip netns exec c uclient-fetch -q -T 10 -O /tmp/{name} http://203.0.113.{place}:81/cgi-bin/slow </dev/null >/dev/null 2>&1 &")

    def all_there(name: str) -> bool:
        end = time.time() + 50
        while time.time() < end and "45" not in r.ssh(f"cat /tmp/{name}", check=False).split():
            time.sleep(1)
        return r.ssh(f"tail -n 1 /tmp/{name}", check=False).strip() == "45"
    one, two = (next(i for i in every if dealt[i] == f"10.9{n}.0.2") for n in (1, 2))

    # The second one dies while the first is in use. What runs over the first goes on.
    load(one, "goes-on")
    load(two, "breaks")
    r.ssh("sleep 2; nft add chain netdev lab one '{ type filter hook ingress device line2 priority 0; }'; nft add rule netdev lab one drop")
    becomes("wan", 40)
    assert set(over().values()) == {"10.91.0.2"}, told()
    live = t.seen()
    assert live["line"] == "wan" and live["lines"] == {"wan": True, "wan2": False}, live
    assert all_there("goes-on"), told()
    assert "45" not in r.ssh("cat /tmp/breaks", check=False).split()
    # And comes back: what was open meanwhile stays, new ones are dealt again.
    load(two, "stays")
    r.ssh("nft delete chain netdev lab one")
    becomes("both", 60)
    assert over() == dealt, told()
    assert all_there("stays"), told()
    # The first one: the same, the other way round.
    load(two, "goes-on-2")
    r.ssh("sleep 2; " + DEAD)
    becomes("wan2", 40)
    assert set(over().values()) == {"10.92.0.2"}, told()
    assert all_there("goes-on-2"), told()
    r.ssh("nft delete chain netdev lab one")
    becomes("both", 60)
    assert over() == dealt, told()
    # Back to a spare, and nothing of the share stays.
    home.change(gw={"wan2": now["wan2"]})
    t.apply()
    assert set(over().values()) == {"10.91.0.2"}, told()


# Each provider hands out addresses of its own IPv6 network.
def _six(n: int) -> str:
    """A provider that hands out IPv6 on line n."""
    return (f"ip netns exec isp{n} ip -6 addr add fd9{n}::1/64 dev isp{n} nodad 2>/dev/null; "
            f"ip netns exec isp{n} dnsmasq -C /dev/null --port=0 --interface=isp{n} --bind-interfaces --enable-ra --ra-param=isp{n},4 "
            f"--dhcp-range=fd9{n}::100,fd9{n}::1ff,64 --dhcp-leasefile=/tmp/six{n} -x /tmp/six{n}.pid")


TWO_SIX = f"{_six(1)} && {_six(2)}"


def test_the_cable_of_the_first_line(home):
    """Pulled and put back; IPv6 goes along; and without the second line nothing of it stays."""
    t, r = Lines(home), home.router
    r.ssh(TWO_SIX)

    def six(line: int) -> None:
        end, has = time.time() + 40, ""
        while time.time() < end:
            has = r.ssh("ip -6 -o addr show scope global | grep -o 'fd9[12]' | sort -u; ip -6 route show default | grep -o 'dev line[12]' | sort -u")
            if has.split() == [f"fd9{line}", "dev", f"line{line}"]:
                return
            time.sleep(1)
        raise AssertionError((line, has, r.ssh("ifstatus wan6; ifstatus wan26; ip -6 a; ip -6 r; logread | tail -30", check=False)))
    six(1)
    r.ssh("ip netns exec isp1 ip link set isp1 down")
    t.until("through 2", 25)
    six(2)
    # It does not always notice that its own cable is back, so the provider starts again.
    r.ssh(f"ip netns exec isp1 ip link set isp1 up; kill $(cat /tmp/six1.pid); sleep 1; {_six(1)}")
    t.until("through 1", 60)
    six(1)
    now = next(d for d in home.api("GET", "")["devices"] if d["name"] == "gw")
    home.api("PUT", "/devices/gw", {k: v for k, v in now.items() if k not in ("name", "wan2")})
    t.apply()
    t.until("through 1", 10)
    left = lambda: r.ssh("ls /etc/lcc/lines* /etc/init.d/lcc-lines /var/run/lcc-lines 2>/dev/null; pgrep -f '[l]cc/lines.sh'; ip route show default metric 1", check=False).strip()      # noqa: E731
    end = time.time() + 20             # it finishes its look first, and has 15 s to stop
    while left() and time.time() < end:
        time.sleep(1)
    assert left() == ""


# Somebody with a cable, who signs in or does not.
AT_THE_DOOR = r"""set -e
ip netns add door; ip link add door1 type veth peer name in1 netns door; ip netns exec door ip link set in1 address 02:66:00:00:00:51
ip netns exec door ip link set in1 up; ip link set door1 up
cat > /tmp/lease.sh <<'X'
#!/bin/sh
[ "$1" != bound ] || echo "got $ip"
X
cat > /tmp/sign.sh <<'X'
#!/bin/sh
# sign.sh NAME PASSWORD: the cable goes in, and somebody signs in. No name: nobody does.
[ -f /tmp/sup.pid ] && kill $(cat /tmp/sup.pid) 2>/dev/null; rm -f /tmp/sup.pid
ip netns exec door ip link set in1 down; sleep 1; ip netns exec door ip link set in1 up
[ -n "$1" ] || exit 0
printf 'ap_scan=0\nnetwork={\n key_mgmt=IEEE8021X\n eap=PEAP\n identity="%s"\n password="%s"\n phase2="auth=MSCHAPV2"\n eapol_flags=0\n}\n' "$1" "$2" > /tmp/sup.conf
ip netns exec door wpa_supplicant -D wired -i in1 -c /tmp/sup.conf >/tmp/sup.log 2>&1 </dev/null &
echo $! > /tmp/sup.pid
X
chmod +x /tmp/lease.sh /tmp/sign.sh"""


def test_a_login_at_a_port(home):
    """Nothing before it, then the network of whoever it is, and not for the next one."""
    r = home.router
    r.ssh(AT_THE_DOOR)
    now = next(d for d in home.api("GET", "")["devices"] if d["name"] == "gw")["ports"]
    home.change(gw={"ports": now | {"door1": {"untagged": "lan", "login": True}}})
    anna = home.api("POST", "/credentials", {"kind": "login", "name": "anna"})
    heater = home.api("POST", "/credentials", {"kind": "login", "name": "heater", "network": "things"})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    why = lambda: r.ssh("cat /var/run/lcc-ports.json; ubus list 'hostapd*'; tail -5 /tmp/sup.log; logread | grep -E 'door1|lcc-ports|radius' | tail -20", check=False)     # noqa: E731

    def net():
        """The network somebody at the cable gets an address in."""
        got = r.ssh("ip netns exec door udhcpc -i in1 -n -q -t 3 -T 1 -s /tmp/lease.sh 2>&1", check=False)
        return got.partition("got ")[2].strip().rpartition(".")[0]

    def within(seconds, want):
        end = time.time() + seconds
        while (is_ := net()) != want and time.time() < end:
            time.sleep(1)
        assert is_ == want, (is_, want, why())
    r.ssh("/tmp/sign.sh")
    time.sleep(6)
    assert net() == "", why()
    r.ssh(f"/tmp/sign.sh anna '{anna['password']}'")
    within(20, vm.LAN)
    end, port = time.time() + 30, None
    while time.time() < end and not (port and port["login"]["user"]):
        time.sleep(2)
        live = home.api("GET", "/live?now=1")
        port = live["devices"]["gw"]["ports"].get("door1")
    assert port["login"] == {"user": "anna", "mac": "02:66:00:00:00:51", "network": "lan"}, port
    assert next(c for c in live["clients"] if c["mac"] == "02:66:00:00:00:51")["login"]["name"] == "anna"
    assert not any(w["ssid"] is None for w in live["devices"]["gw"]["wifi"]), "a port is no Wi-Fi"
    # Another change, with everything started anew that it touches, throws nobody out.
    home.change(guest={"mac": STAYS, "network": "lan", "host": 77})
    assert (j := home.apply())["state"] == "ok", j["log"][-1500:]
    r.ssh("/etc/init.d/lcc-ports restart; service network reload; sleep 5")
    assert net() == vm.LAN, why()
    # The next one at the cable is somebody else.
    r.ssh("/tmp/sign.sh")
    time.sleep(6)
    assert net() == "", why()
    r.ssh("/tmp/sign.sh anna not-the-password")
    time.sleep(8)
    assert net() == "", why()
    r.ssh(f"/tmp/sign.sh heater '{heater['password']}'")
    within(20, "10.77.20")
    # Revoked while it is in.
    assert not home.api("DELETE", f"/credentials/{heater['id']}")["failed"]
    time.sleep(15)
    assert net() == "", why()
    # A network for whoever cannot sign in, and one who can is still in the right one.
    home.change(gw={"ports": now | {"door1": {"untagged": "lan", "login": True, "others": "visitors"}}})
    assert (j := home.apply())["state"] == "ok", j["log"][-1500:]
    r.ssh("/tmp/sign.sh")
    within(40, "10.77.30")
    r.ssh(f"/tmp/sign.sh anna '{anna['password']}'")
    within(20, vm.LAN)
    assert home.probe() == FINE, r.why
    # A port like any other again.
    home.change(gw={"ports": now | {"door1": {"untagged": "things"}}})
    assert (j := home.apply())["state"] == "ok", j["log"][-1500:]
    r.ssh("/tmp/sign.sh")
    within(15, "10.77.20")
    assert "door1" not in r.ssh("ubus list; ls /var/run /etc/lcc | grep ports || true")


def test_two_cables_as_one(home):
    """Who is at the other end of both has the network, and goes on when one of them is pulled."""
    r = home.router
    r.ssh("ip netns add far; for n in 1 2; do ip link add cab$n type veth peer name far$n; ip link set far$n netns far; ip link set cab$n up; done")
    now = next(d for d in home.api("GET", "")["devices"] if d["name"] == "gw")
    home.change(gw={"ports": now["ports"] | {"cab1": {"untagged": "lan", "beside": ["cab2"]}}})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    r.ssh("ip netns exec far sh -c 'echo +both > /sys/class/net/bonding_masters; cd /sys/class/net/both/bonding; echo 802.3ad > mode; echo 100 > miimon; ip link set both address 02:66:00:00:00:02; "
          "echo +far1 > slaves; echo +far2 > slaves; ip addr add %s.249/24 dev both; ip link set both up'" % vm.LAN)
    look = lambda: r.ssh("cat /proc/net/bonding/lag-cab1; ip netns exec far cat /proc/net/bonding/both; logread | tail -20", check=False)     # noqa: E731
    pings = lambda: r.ssh(f"ip netns exec far ping -c 1 -W 1 {vm.LAN}.1 >/dev/null && echo yes || echo no").strip()       # noqa: E731

    def within(seconds):
        end = time.time() + seconds
        while time.time() < end and pings() != "yes":
            time.sleep(1)
        assert pings() == "yes", look()
    within(60)
    said = r.ssh("cat /proc/net/bonding/lag-cab1")
    assert "802.3ad" in said and "Number of ports: 2" in said, look()                  # both in one, and the other end agrees
    end, via = time.time() + 30, None
    while time.time() < end and not via:
        time.sleep(2)
        live = home.api("GET", "/live")
        via = next((c.get("via") for c in live["clients"] if c["mac"] == "02:66:00:00:00:02"), None)
    assert via == {"device": "gw", "port": "cab1"} and live["devices"]["gw"]["ports"]["cab1"]["cables"] == {"cab1": True, "cab2": True}, (via, live["devices"]["gw"]["ports"])
    r.ssh("ip netns exec far ip link set far1 down")
    within(5)
    cables = lambda: home.api("GET", "/live")["devices"]["gw"]["ports"]["cab1"]["cables"]      # noqa: E731
    end = time.time() + 30
    while (got := cables()) != {"cab1": False, "cab2": True} and time.time() < end:
        time.sleep(1)
    assert got == {"cab1": False, "cab2": True}, look()
    assert home.probe() == FINE, r.why


def test_a_new_name_disturbs_nobody(home):
    """The commonest change of all. Nobody is thrown out for it, names and
    addresses are there all the time, and the new address counts at once."""
    home.router.stay()
    home.router.ssh("printf '#!/bin/sh\\n[ \"$1\" != bound ] || echo \"got $ip\"\\n' > /tmp/ip.sh; chmod +x /tmp/ip.sh; logread -f > /tmp/l 2>/dev/null </dev/null &"
                    "n=0; while sleep 1; do nslookup demo-gw.lan 127.0.0.1 >/dev/null 2>&1 || cut -d. -f1 /proc/uptime >> /tmp/away; done >/dev/null 2>&1 </dev/null &")
    home.change(guest={"mac": STAYS, "network": "lan", "host": 77})
    t = time.time()
    j = home.apply()
    took = time.time() - t
    assert j["state"] == "ok", j["log"][-1500:]
    reload, sent, dropped, ip = home.router.ssh(STAGES).split("--\n")
    assert "dhcp" in reload.split() and not {"bridge", "wireless", "network"} & set(reload.split())
    assert "wifi" not in sent and int(dropped) == 0
    assert f"got {vm.LAN}.77" in ip
    away = home.router.ssh("cat /tmp/away 2>/dev/null || true").split()
    assert len(away) <= 1, (away, home.router.ssh("cut -d. -f1 /proc/uptime; date; logread | grep -E 'dnsmasq|lcc' | tail -60"))
    assert took < (10 if vm.KVM else 30), j["log"][-1500:]


# --- a change that breaks something -----------------------------------------------------------

@once
def cut_off(home):
    """The port to the controller goes into another network, and with it come
    a package and a file."""
    was, packages, boot = home.files(), home.packages(), home.router.boot_id()
    home.change(gw={"ports": {"eth0": "things"}, "files": [{"path": "/etc/lab/new", "content": "x\n"}]})
    doc = home.api("GET", "")["packages"]
    doc["gateway"]["install"].append("nano")
    home.api("PUT", "/sections/packages", doc)
    t = time.time()
    j = home.apply()
    home.router.rebooted(boot, DEADMAN + 200)
    took = time.time() - t
    home.router.settled()
    return {"job": j, "took": took, "differs": differs(was, home.files()), "packages": sorted(set(home.packages()) ^ set(packages)),
            "probe": home.probe(), "pending": home.api("GET", "/pending")["changes"]}


@pytest.mark.xdist_group("off")
def test_a_change_that_cuts_the_controller_off_goes_back(cut_off):
    assert cut_off["job"]["state"] == "failed"
    assert cut_off["probe"] == FINE
    assert [f for f in cut_off["differs"] if not f.startswith("/etc/lab/") and "nano" not in f and "editor" not in f] == []
    assert cut_off["pending"]


@pytest.mark.xdist_group("off")
def test_nothing_new_stays_after_going_back(cut_off):
    assert cut_off["differs"] == []


@pytest.mark.xdist_group("off")
def test_packages_go_back_too(cut_off):
    assert cut_off["packages"] == []


BREAKS = {
    "dhcp": {"files": [nft("input priority -10; policy accept;\n\tudp dport 67 drop")]},
    "dns": {"extra": {"dhcp": [{"type": "dnsmasq", "options": {"port": "5353"}}]}},
    "internet": {"files": [nft('forward priority -10; policy accept;\n\toifname "eth1" drop')]},
    # It does not start with this, while the one from before was fine.
    "refused": {"extra": {"dhcp": [{"type": "dnsmasq", "options": {"extraconftext": "no-such-word"}}]}},
}


@pytest.mark.parametrize("what", BREAKS)
def test_a_change_that_breaks_the_network_goes_back(home, what):
    # What is wrong has to be said, also by a slow machine: there the time was over before that.
    home.api("PUT", "/sections/apply", home.api("GET", "")["apply"] | {"deadman_seconds": 180})
    home.change(gw=BREAKS[what], tablet=TABLET)
    boot = home.router.boot_id()
    j = home.apply()
    if j["state"] == "ok" and home.probe()[{"refused": "dhcp"}.get(what, what)]:
        raise RuntimeError("the lab broke nothing, so this test says nothing")
    assert j["state"] == "failed" and {"dhcp": "gets an address", "refused": "gets an address", "dns": "Names are not found", "internet": "The internet is not reached"}[what] in (j["error"] or ""), j["log"][-1500:]
    home.router.rebooted(boot, 200)
    home.router.settled()
    assert home.probe() == FINE, home.router.why


def joins(h) -> str:
    """What the check of the Wi-Fi saw, for when it judged wrong."""
    return h.router.ssh("cd /tmp/lcc-apply; for f in joins.* checks.* reload; do echo \"== $f\"; cut -c1-600 $f; done; echo; logread | grep -E 'lcc-|:77|AP-' | cut -c5-150 | tail -n 70; tail -n 12 /tmp/stay.log", check=False)


def test_somebody_who_was_in_gets_in_again(home):
    home.router.stay(how="busy")
    main = next(w for w in home.api("GET", "")["wifi"]["wlans"] if w["id"] == "main")
    home.api("PUT", "/wlans/main", {k: v for k, v in (main | {"isolate": True}).items() if k != "id"})
    j = home.apply()
    assert j["state"] == "ok" and re.search(r"works: .*Wi-Fi main: on the air, getting in", j["log"]), (print(joins(home)), j["log"][-1500:])


def test_a_new_password_is_kept(home):
    """Everybody still tries the old one. That is nobody's fault."""
    home.router.stay()
    main = next(w for w in home.api("GET", "")["wifi"]["wlans"] if w["id"] == "main")
    home.api("PUT", f"/secrets/{main['key']['$secret']}", {"value": "another-one-now"})
    j = home.apply()
    assert j["state"] == "ok" and re.search(r"could not be looked at: .*Wi-Fi main: getting in", j["log"]), (print(joins(home)), j["log"][-1500:])
    assert home.probe(key="another-one-now") == FINE, home.router.why


def test_a_version_that_breaks_joining_goes_back(tmp_path):
    # Whoever joins is sent away by our own listener. The real one of these
    # (no answer to hostapd) shows at one restart in several, this one always.
    h = Home(tmp_path, source=broken_version(tmp_path, "bridge.uc", ("\t\tif (req.type == 'sta-authorized' && data.address)\n",
        "\t\tif (req.type == 'assoc') conn.call(obj, 'del_client', { addr: data.address, reason: 5, deauth: true, ban_time: 60000 });\n"
        "\t\tif (req.type == 'sta-authorized' && data.address)\n")))
    try:
        h.router.stay()
        h.change(tablet=TABLET)
        boot = h.router.boot_id()
        j = h.apply()
        assert j["state"] == "failed" and "Nobody gets into this Wi-Fi any more: Demo" in j["error"], (print(joins(h)), j["log"][-1500:])
        h.router.rebooted(boot, 200)
        h.router.settled()
        assert h.probe() == FINE, h.router.why
    finally:
        h.close()


def test_an_update_and_the_way_back(tmp_path):
    """0.4.3 looks after the router, then this version, then 0.4.3 again."""
    old = released(tmp_path, "0.4.3")
    h = Home(tmp_path, source=old)

    def by_the_old_one():
        # On a busy machine 0.4.3 takes one try to join, sent twice, for
        # somebody who is refused. That is out, and only forgiven there.
        for _ in range(3):
            boot = h.router.boot_id()
            j = h.apply()
            if j["state"] == "ok" or "Nobody gets into this Wi-Fi any more" not in j["error"]:
                break
            h.router.rebooted(boot, 200)
            h.router.settled()
            h.router.stay()
        assert j["state"] == "ok", j["log"][-1500:]

    try:
        h.router.stay()
        h.change(tablet=TABLET)
        by_the_old_one()
        then = h.files()

        h.kill()
        h.source = None
        h.serve()
        assert (j := h.apply())["state"] == "ok", j["log"][-1500:]
        assert h.probe() == FINE, h.router.why

        h.kill()
        r = subprocess.run([sys.executable, "-m", "lcc.cli", "older", "0.4.3", str(tmp_path / "sites"), "--data", str(tmp_path / "data"), "--do"], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        h.source = old
        h.serve()
        by_the_old_one()
        assert differs(then, h.files()) == []
        assert h.probe() == FINE, h.router.why
    finally:
        h.close()


def test_a_new_router_is_known_by_its_key(tmp_path):
    """Set up over the cable and without internet, it is let in afterwards
    without a question; one with another key at its address is not."""
    from lcc.load import load_site
    from lcc.transport import Ssh, Unreachable, bootstrap, plain, remote
    r = vm.Router(tmp_path / "router")
    try:
        (tmp_path / "router").mkdir(exist_ok=True)
        vm.overlay(r.disk, vm._raw(print))
        r.cables = ["-netdev", f"user,id=lan,restrict=on,net=192.168.1.0/24,host=192.168.1.2,dhcpstart=192.168.1.200,hostfwd=tcp:127.0.0.1:{r.port}-192.168.1.1:22", "-device", "virtio-net-pci,netdev=lan"]
        r.start(first=True)
        r.cables = None
        site = load_site(vm.make_site(tmp_path / "contact" / "lab", r.port, "http://unused/"), None)
        known = tmp_path / "known_hosts"
        ssh = Ssh(str(vm.KEY), [f"-oUserKnownHostsFile={known}", "-oStrictHostKeyChecking=yes", "-oIdentitiesOnly=yes"])
        got = bootstrap(site, "gw", "127.0.0.1", r.port, ssh)
        assert got.ok and "its SSH key is SHA256:" in got.log, got.log[-1500:]
        r.proc.wait(120)
        r.start()
        assert remote(site, "gw", ssh, "echo here")[1].strip() == "here"
        known.write_text(re.sub(r"(AAAA\S{20}).", r"\1x", known.read_text()))
        try:
            rc, _, err = remote(site, "gw", ssh, "echo here")
            assert rc and "key" in plain(err)
        except Unreachable as e:
            assert "key" in str(e)
    finally:
        r.close()


def test_a_site_from_nothing(tmp_path):
    """An empty controller and a router fresh from the box: made on the page,
    set up, and the first apply makes it the site's."""
    from fastapi.testclient import TestClient

    from lcc.server import Config, create_app
    from lcc.transport import Ssh
    r = vm.Router(tmp_path / "router")
    (tmp_path / "router").mkdir()
    (tmp_path / "sites").mkdir()
    vm.key()
    try:
        vm.overlay(r.disk, vm._raw(print))
        r.start(first=True)
        ssh = Ssh(str(vm.KEY), [f"-oUserKnownHostsFile={tmp_path / 'known_hosts'}", "-oStrictHostKeyChecking=yes", "-oIdentitiesOnly=yes"])
        with TestClient(create_app(Config(tmp_path / "sites", monitor_interval=0, ssh=ssh, data=tmp_path / "data"))) as api:
            def ended(got, seconds=600):
                assert got.status_code < 300, got.text
                end = time.time() + seconds
                while (j := api.get(f"/api/jobs/{got.json()['id']}?log=1").json())["state"] == "running" and time.time() < end:
                    time.sleep(1)
                assert j["state"] == "ok", j["log"][-2500:]
                return j
            got = api.post("/api/sites", json={"id": "office", "password": "correct horse", "address": f"{vm.LAN}.1/24", "ssid": "Office", "country": "GB", "host": "127.0.0.1", "port": r.port})
            assert got.status_code == 201, got.text
            assert got.json()["ports"] == ["eth0"] and got.json()["wan"] == "eth1" and got.json()["ssid"] is None      # it has no Wi-Fi
            # Only here: the router is behind a port of this computer.
            d = {k: v for k, v in api.get("/api/sites/office").json()["devices"][0].items() if k != "name"}
            assert api.put("/api/sites/office/devices/router", json=d | {"connect": {"host": "127.0.0.1", "port": r.port}}).status_code == 200
            ended(api.post("/api/sites/office/bootstrap", json={"device": "router", "host": "127.0.0.1", "port": r.port}))
            r.proc.wait(120)
            r.start()
            j = ended(api.post("/api/sites/office/apply", json={}))
            assert "ip-tiny" in r.ssh("apk info") and "dnsmasq-full" in r.ssh("apk info"), j["log"][-1500:]
            assert r.ssh("uci get network.lan.ipaddr").strip().startswith(f"{vm.LAN}.1") and r.ssh("wget -qO- http://127.0.0.1 2>&1 | head -c1; nslookup openwrt.org 127.0.0.1 | grep -c Address").strip()
            again = ended(api.post("/api/sites/office/plan", json={}))
            assert not again["result"]["router"]["write"], again["result"]
    finally:
        r.close()


def test_a_cable_too_many_and_a_foreign_dhcp_server(home):
    """A loop closes a port, and somebody who hands out addresses is found."""
    from types import SimpleNamespace

    from lcc import rogue
    from lcc.load import load_site
    from lcc.transport import Ssh
    home.change(gw={"loops": True})
    assert (j := home.apply())["state"] == "ok", j["log"][-1500:]
    sh = home.router.ssh
    sh("ip link add loopa type veth peer name loopb; ip link set loopa up; ip link set loopb up; "
       "for x in loopa loopb; do ubus call network.interface.lan add_device '{\"name\":\"'$x'\",\"vlan\":[\"10:u*\"]}'; done")
    time.sleep(12)
    states = sorted(sh("cat /sys/class/net/loopa/brport/state /sys/class/net/loopb/brport/state").split())
    assert states == ["3", "4"], states                # one passes on, one is closed
    assert home.probe() == FINE, home.router.why
    sh("ip link del loopa")

    ctl = SimpleNamespace(sim=None, cfg=SimpleNamespace(ssh=Ssh(str(vm.KEY), home.ssh)))
    site = load_site(home.site, None)

    def ask():
        for _ in range(5):                             # the controller may be asking itself right now
            try:
                return rogue.ask(ctl, site)
            except RuntimeError:
                time.sleep(5)
    assert ask() == {}
    sh("ip netns add other; ip link add oth type veth peer name othc netns other; ip netns exec other ip link set othc address 02:66:00:00:00:01; ip link set oth up; "
       "ip netns exec other ip addr add %s.250/24 dev othc; ip netns exec other ip link set othc up; "
       "ubus call network.interface.lan add_device '{\"name\":\"oth\",\"vlan\":[\"10:u*\"]}'; sleep 9; "
       "ip netns exec other dnsmasq -C /dev/null -p 0 -x /tmp/other.pid -l /tmp/other.leases -i othc -F %s.200,%s.210,5m" % ((vm.LAN,) * 3))
    try:
        assert ask() == {"lan": {"address": f"{vm.LAN}.250", "mac": "02:66:00:00:00:01"}}
        # With the guard on, nobody hears it any more, and it is told who tried.
        home.api("PUT", "/sections/firewall", (home.api("GET", "")["firewall"] or {}) | {"only_our_dhcp": True})
        assert (j := home.apply())["state"] == "ok", j["log"][-1500:]
        assert ask() == {}, sh("nft list table bridge lcc")
        assert home.probe() == FINE, home.router.why
        end, stopped = time.time() + 30, []
        while time.time() < end and not stopped:
            time.sleep(2)
            stopped = [e["text"] for e in home.api("GET", "/events?limit=50") if "was stopped at gw, oth" in e["text"]]
        assert stopped and "02:66:00:00:00:01" in stopped[0], (stopped, sh("logread | grep foreign | tail -3; nft list table bridge lcc", check=False))
        # The same one says that the router's address is its own: the router hears it, tells, and everybody still finds the real one.
        sh("ip netns exec other ip addr add %s.1/32 dev othc; ip netns exec other ping -c 3 -W 1 -I %s.1 %s.99" % ((vm.LAN,) * 3), check=False)
        end, told = time.time() + 30, []
        while time.time() < end and not told:
            time.sleep(2)
            told = [e["text"] for e in home.api("GET", "/events?limit=50") if "pretends to be the router" in e["text"]]
        assert told == ["Somebody pretends to be the router in lan and was stopped at gw: 02:66:00:00:00:01"], (told, sh("logread | grep 'foreign router' | tail -3; nft list table bridge lcc", check=False))
        assert home.probe() == FINE, home.router.why
        sh("ip netns exec other ip addr del %s.1/32 dev othc" % vm.LAN)
        # The other one goes first: while it answers, whoever comes in gets a wrong address, and the apply goes back.
        home.api("PUT", "/sections/firewall", {k: v for k, v in home.api("GET", "")["firewall"].items() if k != "only_our_dhcp"})
        sh("kill $(cat /tmp/other.pid)")
        assert (j := home.apply())["state"] == "ok", j["log"][-1500:]
        assert "table bridge" not in sh("nft list tables")
    finally:
        sh("kill $(cat /tmp/other.pid); ip netns del other; ip link del oth", check=False)
        home.change(gw={"loops": False})
        assert home.apply()["state"] == "ok"


# Three of them at the bridge, and a server behind the first line that takes and gives as fast as it can.
THREE = r"""set -e
for n in 1 2 3; do
	ip netns add k$n; ip link add kid$n type veth peer name k$n; ip link set k$n netns k$n; ip link set kid$n up
	ip netns exec k$n ip link set k$n address 02:66:00:00:00:1$n; ip netns exec k$n ip link set k$n up
	ip netns exec k$n ip addr add 10.77.10.3$n/24 dev k$n; ip netns exec k$n ip route add default via 10.77.10.1
	ip netns exec k$n ip -6 addr add fd77::1$n/64 dev k$n nodad; ip netns exec k$n ip -6 route add fd91::/64 via fd77::1
	ubus call network.interface.lan add_device '{"name":"kid'$n'","vlan":["10:u*"]}'
done
ip netns exec isp1 ip -6 addr add fd91::1/64 dev isp1 nodad; ip netns exec isp1 ip -6 route add default via fd91::2
for p in 5201 5202 5203; do ip netns exec isp1 iperf3 -s -D -p $p; done"""
SIX = "ip -6 addr replace fd77::1/64 dev br-lan.10 nodad; ip -6 addr replace fd91::2/64 dev line1 nodad"
KID = "02:66:00:00:00:1"


def test_limits_for_speed_and_time(home):
    """What one group may have, both ways, over IPv4 and IPv6, open connections too; and when its time is over."""
    from concurrent.futures import ThreadPoolExecutor
    r = home.router
    r.fetch("iperf3", "nlbwmon")      # there is no internet later
    r.ssh(TWO)
    doc = home.api("GET", "")
    home.api("PUT", "/sections/alerts", (doc.get("alerts") or {}) | {"probe": ["203.0.113.5"]})
    home.api("PUT", "/sections/apply", doc["apply"] | {"internet_check_url": PAGE})
    home.change(gw={"wan": {"port": "line1", "proto": "static", "address": "10.91.0.2/24", "gateway": "10.91.0.1"}},
                **{f"kid-{n}": {"mac": f"{KID}{n}", "network": "lan", "host": 30 + n} for n in (1, 2, 3)})
    home.api("PUT", "/groups/kids", {"members": ["kid-1", "kid-2"]})
    limit = lambda **x: home.api("PUT", "/sections/limits", [{"who": "@kids", **x}] if x else [])   # noqa: E731

    def apply() -> None:
        j = home.apply()
        assert j["state"] == "ok", j["log"][-1500:]
        r.ssh(SIX)

    def rate(n: int, *how: str, to: str = "203.0.113.5", seconds: int = 5, all_of_it: bool = False):
        """Mbit/s that arrive"""
        out = r.ssh(f"ip netns exec k{n} iperf3 -c {to} -p 520{n} -t {seconds} -J --connect-timeout 4000 {' '.join(how)}", seconds + 30, check=False)
        got = json.loads(out)
        if "error" in got:
            return 0
        return [i["sum"]["bits_per_second"] / 1e6 for i in got["intervals"]] if all_of_it else got["end"]["sum_received"]["bits_per_second"] / 1e6

    limit(down_kbit=8000, up_kbit=3000)
    apply()
    r.ssh(THREE)
    r.ssh(SIX)
    free = rate(3, "-R")
    got = {"down": rate(1, "-R"), "up": rate(1), "down6": rate(1, "-R", to="fd91::1"), "up6": rate(2, to="fd91::1")}
    assert free > 40 and rate(3) > 40, free
    assert all(3 < got[k] < 10.5 for k in ("down", "down6")) and all(1 < got[k] < 4.2 for k in ("up", "up6")), (got, r.ssh("nft list table inet lcc"))
    with ThreadPoolExecutor(3) as ex:
        a, b, c = [ex.submit(rate, n, "-R") for n in (1, 2, 3)]
        assert 3 < a.result() + b.result() < 11 and c.result() > 40, (a.result(), b.result(), c.result())
    # A connection that is open gets faster when the limit goes, and the time limit comes in its place.
    with ThreadPoolExecutor(1) as ex:
        long = ex.submit(rate, 1, "-R", seconds=45, all_of_it=True)
        time.sleep(4)
        limit(minutes=1)
        apply()
        speeds = long.result()
    assert max(speeds[1:4]) < 17 and min(speeds[-5:]) > 40, speeds
    out = lambda: home.api("GET", "/live")["allowance"]["@kids"]    # noqa: E731
    with ThreadPoolExecutor(1) as ex:
        ex.submit(rate, 1, "-R", "-b 2M", seconds=150)
        end = time.time() + 200
        while time.time() < end and not out()["out"]:
            time.sleep(3)
        r.ssh("pkill -f 'iperf3 -c'", check=False)
    assert out()["out"], (out(), r.ssh("nlbw -c csv -g mac 2>&1 | head; cat /etc/config/nlbwmon", check=False))
    time.sleep(6)
    assert rate(1, "-R") == 0 and rate(2) == 0 and rate(3, "-R") > 40
    assert any(e["kind"] == "time" and "kids has used up today's internet time (1 minute)" in e["text"] for e in home.api("GET", "/events?limit=50"))
    # A router that forgot it is told again, and more time counts at once.
    r.ssh("nft flush set inet lcc spent")
    time.sleep(12)
    assert rate(1, "-R") == 0
    assert home.api("POST", "/more", {"who": "@kids", "minutes": 15})["out"] is False
    time.sleep(1)
    assert rate(1, "-R") > 40
    limit()
    apply()
    assert "ct mark" not in (now := r.ssh("nft list table inet lcc")) and "@spent" not in now
    r.ssh("killall iperf3; for n in 1 2 3; do ip netns del k$n; done; apk del iperf3 >/dev/null", check=False)


def test_who_goes_first_on_a_full_line(home):
    """With the line full in both directions, whoever is first gets most of it, a call gets through, and who is last waits."""
    from concurrent.futures import ThreadPoolExecutor
    r = home.router
    r.fetch("iperf3", "sqm-scripts", "kmod-sched-ctinfo")      # there is no internet later
    r.ssh(TWO)
    doc = home.api("GET", "")
    home.api("PUT", "/sections/alerts", (doc.get("alerts") or {}) | {"probe": ["203.0.113.5"]})
    home.api("PUT", "/sections/apply", doc["apply"] | {"internet_check_url": PAGE})
    line = {"port": "line1", "proto": "static", "address": "10.91.0.2/24", "gateway": "10.91.0.1", "sqm": {"enabled": True, "download_kbit": 20000, "upload_kbit": 20000}}
    home.change(gw={"wan": line}, **{f"kid-{n}": {"mac": f"{KID}{n}", "network": "lan", "host": 30 + n} for n in (1, 2, 3)})

    def rank(**x) -> None:
        home.api("PUT", "/sections/priority", x)
        j = home.apply()
        assert j["state"] == "ok", j["log"][-1500:]

    def load(n: int, *how: str) -> dict:
        got = json.loads(r.ssh(f"ip netns exec k{n} iperf3 -c 203.0.113.5 -p 520{n} -t 8 -J --connect-timeout 4000 {' '.join(how)}", 40, check=False))
        assert "error" not in got, got["error"]
        return got["end"]

    def both(*how: str) -> tuple[float, float]:
        with ThreadPoolExecutor(2) as ex:
            a, b = [ex.submit(load, n, *how) for n in (1, 3)]
            return a.result()["sum_received"]["bits_per_second"] / 1e6, b.result()["sum_received"]["bits_per_second"] / 1e6
    rank(first=["@kid-1"], last=["@kid-3"], calls=True)
    r.ssh(THREE)
    down, up = both("-R"), both()
    why = r.ssh("tc -s qdisc show dev line1; tc -s qdisc show dev ifb4line1; nft list table inet lcc", check=False)
    assert 14 < sum(down) < 22 and down[0] > 4 * down[1] and 14 < sum(up) < 22 and up[0] > 4 * up[1], (down, up, why)
    # A call of somebody who is nothing special, beside downloads: it loses nothing.
    r.ssh("ip netns exec isp1 iperf3 -s -D -B 203.0.113.5 -p 3478")
    with ThreadPoolExecutor(2) as ex:
        ex.submit(load, 3, "-R", "-P 8")
        time.sleep(2)
        got = json.loads(r.ssh("ip netns exec k2 iperf3 -c 203.0.113.5 -p 3478 -u -b 1M -t 4 -R -J", 30, check=False))["end"]["sum"]
    assert got["lost_percent"] < 1 and got["jitter_ms"] < 15, (got, why)
    # Nobody first any more: the same for both, and nothing of it is left.
    rank()
    down = both("-R")
    assert 0.6 < down[0] / down[1] < 1.6, down
    assert "rank" not in r.ssh("nft list table inet lcc") and "gone" == r.ssh("ls /usr/lib/sqm/lcc.qos 2>/dev/null || echo gone").strip()
    r.ssh("killall iperf3; for n in 1 2 3; do ip netns del k$n; done", check=False)


# Somebody who knows WPA3 and fast roaming is asked over to the other band, and back.
ROAM = r"""
PHY=$(for p in /sys/class/ieee80211/*; do readlink "$p/device" | grep -q 'hwsim2$' && echo "${p##*/}"; done)
ip netns add w; iw phy "$PHY" set netns name w
ip netns exec w iw phy "$PHY" interface add w5 type managed; ip netns exec w ip link set w5 address 02:00:00:00:00:55; ip netns exec w ip link set w5 up
printf 'network={\n\tssid="Demo"\n\tscan_ssid=1\n\t%s\n}\n' "$HOW" > /tmp/w.conf
ip netns exec w wpa_supplicant -i w5 -c /tmp/w.conf > /tmp/w.log 2>&1 < /dev/null &
at() { ip netns exec w iw dev w5 link | sed -n 's/^Connected to \([0-9a-f:]*\).*/\1/p'; }
for i in $(seq 40); do grep -q CTRL-EVENT-CONNECTED /tmp/w.log && break; sleep 1; done
for turn in there back; do
	was=$(at); to=
	for o in $(ubus list | grep '^hostapd\.'); do
		n=$(ubus call $o rrm_nr_get_own 2>/dev/null); b=$(echo "$n" | jsonfilter -e '@.value[0]')
		[ "$(echo "$n" | jsonfilter -e '@.value[1]')" = Demo ] || continue
		if [ "$b" = "$was" ]; then here=$o; else to=$b; nr=$(echo "$n" | jsonfilter -e '@.value[2]'); fi
	done
	[ -n "$was" ] && [ -n "$to" ] || { echo "$turn nowhere: $was $to"; break; }
	sleep 3; echo "== $turn" >> /tmp/w.log
	ubus call $here bss_transition_request "{\"addr\":\"02:00:00:00:00:55\",\"disassociation_imminent\":true,\"disassociation_timer\":50,\"validity_period\":50,\"neighbors\":[\"$nr\"],\"abridged\":true}"
	for i in $(seq 15); do [ "$(at)" = "$to" ] && break; sleep 1; done
	[ "$(at)" = "$to" ] && echo "$turn ok" || echo "$turn no"
done
grep -E '^==|REJECT|CONNECTED|FT:|Trying to auth|Associated' /tmp/w.log
"""


@pytest.mark.parametrize("how", ['key_mgmt=SAE FT-SAE sae_password="demo-main-key" ieee80211w=2', 'key_mgmt=WPA-PSK FT-PSK psk="demo-main-key"'], ids=["wpa3", "wpa2"])
def test_roams(home, how):
    """From one band to the other and back without being turned away: the keys have to get there first."""
    main = next(w for w in home.api("GET", "")["wifi"]["wlans"] if w["id"] == "main")
    assert main.get("encryption", "sae-mixed") == "sae-mixed"      # what lets in both
    how = re.sub(r" (?=sae_password|ieee80211w|psk=)", "\n", how)
    said = home.router.ssh(f"HOW='{how}'{ROAM}", 120, check=False)
    why = said + home.router.ssh("logread | grep -E 'hostapd|usteer' | tail -40; grep -hE '^(wpa_key_mgmt|ft_|r[01]kh)' /var/run/hostapd-phy*.conf", check=False)
    assert "there ok" in said and "back ok" in said, why
    assert "REJECT" not in said, why
    # It came with its key and not with the password again.
    assert home.router.ssh("logread | grep -c 'AP-STA-CONNECTED 02:00:00:00:00:55 auth_alg=ft'", check=False).strip() == "2", why


def test_guests_are_apart_on_every_band(home):
    """hostapd keeps them apart on one radio; from one radio to the other they go over the bridge."""
    r = home.router
    apart = lambda: r.ssh("""for o in $(ubus list | grep '^hostapd\\.'); do i=${o#hostapd.}; [ -e /sys/class/net/$i/brport ] || continue
echo "$(ubus call $o get_status | jsonfilter -e @.ssid) $(cat /sys/class/net/$i/brport/isolated)"; done | sort""").split("\n")[:-1]     # noqa: E731
    main = next(w for w in home.api("GET", "")["wifi"]["wlans"] if w["id"] == "main")
    assert apart().count("Demo 0") == 2, apart()
    home.api("PUT", "/wlans/main", {k: v for k, v in (main | {"isolate": True}).items() if k != "id"})
    assert (j := home.apply())["state"] == "ok", j["log"][-2500:]
    r.settled()
    assert apart() == ["Demo 1", "Demo 1", "Demo-Office 0", "Demo-Things 0", "Demo-Visitors 1", "Demo-Visitors 1"], apart()
    assert home.probe() == FINE, r.why
    # From a version that did not know of it, with nothing else different.
    r.ssh("wifi down; for s in wifi_main_2g wifi_main_5g; do uci delete wireless.$s.bridge_isolate; done; uci commit wireless; wifi up")
    is_ = lambda what: any(apart().count(what) == 2 or time.sleep(1) for _ in range(40))     # noqa: E731
    assert is_("Demo 0"), apart()
    assert (j := home.apply())["state"] == "ok", j["log"][-2500:]
    assert is_("Demo 1") and is_("Demo-Visitors 1"), apart()
    # Somebody with a VLAN of their own is on another port.
    office = next(w for w in home.api("GET", "")["wifi"]["wlans"] if w["id"] == "office")
    home.api("PUT", "/wlans/office", {k: v for k, v in (office | {"isolate": True}).items() if k != "id"})
    assert (j := home.apply())["state"] == "ok", j["log"][-2500:]
    ports = r.ssh("for i in /sys/class/net/phy1-ap*/brport/isolated; do echo $i $(cat $i); done; ubus call network.wireless status | jsonfilter -e '@.radio_5g.interfaces[*].vlans'")
    assert re.search(r"phy1-ap\d-v\d+/", ports) and not re.search(r"-v\d+/brport/isolated 0", ports), ports
    heard = home.api("POST", "/devices/gw/air", {})["radios"]
    assert all(x["power"] for x in heard), heard


def test_a_radio_that_looks_for_a_channel_is_not_off(home):
    """One Wi-Fi is on this radio alone: hostapd does not say anything about it until a channel is found."""
    wifi = home.api("GET", "")["wifi"]
    wifi["radios"]["5g"]["channel"], wifi["country"] = "auto", "DE"
    home.api("PUT", "/sections/wifi", wifi)
    assert (j := home.apply())["state"] == "ok", j["log"][-2500:]
    said = home.router.ssh("cat /var/run/hostapd-phy*.conf; logread | grep ACS-")
    assert "chanlist=36-64 100-128" in said and "ACS-STARTED" in said, said[-2000:]


def test_the_usage_counter_gets_its_buffer(home):
    home.api("PUT", "/sections/history", home.api("GET", "").get("history", {}) | {"usage": True})
    assert (j := home.apply())["state"] == "ok", j["log"][-2500:]
    # The package starts it once by itself, before that. The one that runs now has what it asked for.
    said = home.router.ssh("cat /proc/sys/net/core/rmem_max; p=$(pidof nlbwmon) && echo runs; logread | grep \"nlbwmon.$p.*capped\"; fw4 print | grep Force-DNS", check=False)
    assert said.startswith("524288\nruns\n") and "capped" not in said, said
    assert "Force-DNS" in said and "ipv4" not in said, said


# Somebody else's half of a link by radio, with an address in two networks.
PEER = r"""
PHY=$(for p in /sys/class/ieee80211/*; do readlink "$p/device" | grep -q 'hwsim2$' && echo "${p##*/}"; done)
ip netns add m; iw phy "$PHY" set netns name m
ip netns exec m iw phy "$PHY" interface add m0 type mp; ip netns exec m ip link set lo up
printf 'network={\n\tssid="%s"\n\tmode=5\n\tfrequency=5180\n\tkey_mgmt=SAE\n\tpsk="%s"\n\tieee80211w=2\n}\n' "$ID" "$KEY" > /tmp/m.conf
ip netns exec m wpa_supplicant -i m0 -c /tmp/m.conf > /tmp/m.log 2>&1 < /dev/null &
for i in $(seq 40); do ip netns exec m iw dev m0 station dump | grep -q ESTAB && break; sleep 1; done
for v in 10 30; do ip netns exec m ip link add link m0 name m0.$v type vlan id $v; ip netns exec m ip link set m0.$v up; done
sleep 9      # a port that comes up listens first
for v in 10 30; do ip netns exec m udhcpc -i m0.$v -n -q -t 8 -s /bin/true 2>&1 | grep -o 'lease of [0-9.]*' || echo "$v: nothing"; done
ip netns exec m iw dev m0 station dump | grep -E 'plink|signal:'
cat /sys/class/net/br-lan/brif/mesh0/state
"""


def test_a_link_by_radio(home):
    """The router's half of it: it comes up with the key alone, and every network goes over it."""
    r = home.router
    home.api("PUT", "/secrets/mesh_key", {"value": KEY_MESH})
    wifi = home.api("GET", "")["wifi"]
    wifi["radios"]["5g"]["channel"] = 36
    home.api("PUT", "/sections/wifi", wifi | {"mesh": {"key": {"$secret": "mesh_key"}}})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-2500:]
    ident = r.ssh("uci get wireless.mesh.mesh_id").strip()
    said = r.ssh(f"ID={ident} KEY={KEY_MESH}{PEER}", 150, check=False)
    why = said + r.ssh("tail -20 /tmp/m.log; iw dev; bridge vlan 2>/dev/null; logread | grep -iE 'mesh|wpa_s' | tail -20", check=False)
    assert "lease of 10.77.10." in said and "lease of 10.77.30." in said and "ESTAB" in said, why
    # And the page hears of it; there is no such device in the site, so it is nobody.
    assert home.api("GET", "/live?now=1")["devices"]["gw"]["mesh"] == []
    # A new key keeps out who only has the old one.
    home.api("PUT", "/secrets/mesh_key", {"value": KEY_MESH + "2"})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-2500:]
    time.sleep(8)
    assert "ESTAB" not in r.ssh("iw dev mesh0 station dump", check=False)
    # Off again, nothing is left of it.
    wifi.pop("mesh", None)
    home.api("PUT", "/sections/wifi", wifi)
    j = home.apply()
    assert j["state"] == "ok" and "mesh0" not in r.ssh("ls /sys/class/net; cat /etc/config/network /etc/config/wireless"), j["log"][-2500:]
    r.ssh("killall wpa_supplicant; ip netns del m", check=False)


KEY_MESH = "a-key-for-the-link-by-radio"


# Two guests with a cable into the network for visitors.
GUESTS = r"""set -e
for n in 1 2; do
	ip netns add g$n; ip link add guest$n type veth peer name g$n; ip link set g$n netns g$n; ip link set guest$n up
	ip netns exec g$n ip link set g$n address 02:66:00:00:00:2$n; ip netns exec g$n ip link set g$n up; ip netns exec g$n ip link set lo up
	ip netns exec g$n ip addr add 10.77.30.3$n/24 dev g$n; ip netns exec g$n ip route add default via 10.77.30.1
	ubus call network.interface.visitors add_device '{"name":"guest'$n'","vlan":["30:u*"]}'
done
ip netns exec isp1 uhttpd -p 203.0.113.5:8080 -h /tmp/www1 </dev/null >/dev/null 2>&1"""


def test_a_page_before_the_internet(home):
    """Terms to accept, vouchers to type in, one that is taken back, and what is left after a restart."""
    r = home.router
    r.ssh(TWO)
    doc = home.api("GET", "")
    home.api("PUT", "/sections/alerts", (doc.get("alerts") or {}) | {"probe": ["203.0.113.5"]})
    r.fetch("uhttpd-mod-ucode")     # there is no internet later
    home.api("PUT", "/sections/apply", doc["apply"] | {"internet_check_url": PAGE})
    home.change(gw={"wan": {"port": "line1", "proto": "static", "address": "10.91.0.2/24", "gateway": "10.91.0.1"}})

    def welcome(**x) -> None:
        net = next(n for n in home.api("GET", "")["networks"] if n["name"] == "visitors")
        home.api("PUT", "/networks/visitors", net | {"welcome": x or None})
        j = home.apply()
        assert j["state"] == "ok", j["log"][-1500:]

    def guest(n: int, url: str = PAGE, post: str | None = None) -> str:
        more = f"--post-data '{post}'" if post is not None else ""
        return r.ssh(f"ip netns exec g{n} uclient-fetch -q -T 4 {more} -O - '{url}' 2>&1 || echo nothing", check=False).strip()
    own = "http://10.77.30.1:2080/"
    welcome(title="Café <Lab>", text="Be kind.\n\nNo servers.", hours=2)
    r.ssh(GUESTS)
    seen = guest(1)
    assert "Café &lt;Lab&gt;" in seen and "<p>Be kind.</p><p>No servers.</p>" in seen and "Go online" in seen, (seen, r.ssh("logread | tail -20; nft list table inet lcc; ps w | grep 2080"))
    assert "nothing" in guest(1, PAGE.replace("5/", "5:8080/"))         # nothing else gets through
    assert "You are online" in guest(1, own, "ok=1") and guest(1) == "through 1"
    assert guest(1, PAGE.replace("5/", "5:8080/")) == "through 1" and "Go online" in guest(2)
    # Whoever is on the way out already stays there over a restart of the firewall and another apply.
    r.ssh("fw4 -q reload")
    assert guest(1) == "through 1"
    # Now a voucher is wanted: nobody has one yet, and only the first guest is still in.
    welcome(title="Lab", vouchers=True)
    assert 'name="code"' in guest(2)
    got = home.api("POST", "/vouchers", {"network": "visitors", "count": 2, "minutes": 60})
    assert not got["failed"], got
    one, two = (v["code"] for v in got["made"])
    assert "not valid" in guest(2, own, "code=ABCDEFGH") and "not valid" in guest(2, own, "code=%27%3Breboot")
    assert "You are online" in guest(2, own, f"code={one[:4].lower()}+{one[4:].lower()}&ok=1") and guest(2) == "through 1"
    r.ssh("nft flush set inet lcc in_30")
    assert "as many devices" in guest(1, own, f"code={one}") and "You are online" in guest(1, own, f"code={two}")
    end = time.time() + 30
    while time.time() < end and not all(v["first"] for v in home.api("GET", "/vouchers")):
        time.sleep(2)
    said = {v["code"]: v for v in home.api("GET", "/vouchers")}
    assert said[one]["macs"] == [{"mac": "02:66:00:00:00:22", "name": None}] and not said[one]["over"], said
    # The start script brings back who has a voucher that still runs.
    r.ssh("/etc/init.d/lcc-welcome restart; sleep 1")
    assert guest(2) == "through 1"
    assert not home.api("DELETE", f"/vouchers/{said[one]['id']}")["failed"]
    assert 'name="code"' in guest(2) and guest(1) == "through 1"
    # A list that was lost comes back by itself.
    r.ssh("rm /etc/lcc/vouchers")
    end = time.time() + 40
    while time.time() < end and r.ssh("cat /etc/lcc/vouchers", check=False).split()[:1] != [two]:
        time.sleep(2)
    assert r.ssh("cat /etc/lcc/vouchers").split()[0] == two
    welcome()
    assert guest(2) == "through 1" and "greet" not in r.ssh("nft list table inet lcc")
    assert "gone" == r.ssh("ls /etc/lcc/vouchers /etc/lcc/welcome.uc /etc/init.d/lcc-welcome 2>/dev/null || echo gone").strip()


# Two of the free rules as they are, one that is only worth a line, and enough others.
ATTACKS = """alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS ( msg:"MALWARE-OTHER Possible malicious redirect - rebots.php"; flow:to_server,established; http_uri; content:"/rebots.php",fast_pattern,nocase; metadata:policy balanced-ips drop,policy max-detect-ips drop,policy security-ips drop,ruleset community; service:http; classtype:misc-activity; sid:24017; rev:5; )
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS ( msg:"SERVER-OTHER lab maybe"; flow:to_server,established; http_uri; content:"/maybe.php",fast_pattern,nocase; metadata:policy security-ips drop; service:http; sid:9000002; rev:1; )
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS ( msg:"SERVER-OTHER lab wrong"; flow:to_server,established; http_uri; content:"/wrong.php",fast_pattern,nocase; metadata:policy balanced-ips drop,policy security-ips drop; service:http; sid:9000003; rev:1; )
"""


def test_known_attacks(home):
    """Told, cut off, not looked for. Whether the one who looks is gone or hangs, the internet goes on."""
    r = home.router
    pack = io.BytesIO()
    with tarfile.open(fileobj=pack, mode="w:gz") as t:
        i = tarfile.TarInfo("snort3-community-rules/snort3-community.rules")
        i.size = len(ATTACKS)
        t.addfile(i, io.BytesIO(ATTACKS.encode()))
    home.net.files["/rules.tgz"] = pack.getvalue()

    def look(mode: str, **more) -> None:
        home.api("PUT", "/sections/intrusion", {"mode": mode, **more})
        j = home.apply()
        assert j["state"] == "ok", j["log"][-1500:]
    runs = lambda: r.ssh("pidof snort", check=False).strip()          # noqa: E731

    def until(what, seconds: float = 40):
        end = time.time() + seconds
        while not (got := what()) and time.time() < end:
            time.sleep(1)
        return got
    r.ssh(f"/etc/init.d/sysntpd stop; date -s @{int(time.time()) - 900}", check=False)       # a clock that is behind keeps nothing quiet
    look("watch")
    r.ssh(f"sed -i 's#^URL=.*#URL={home.net.url}rules.tgz#; s/^LEAST=.*/LEAST=3/' /etc/lcc/intrusion; rm -rf /var/run/lcc-intrusion; /etc/init.d/lcc-intrusion restart")
    assert until(runs), r.ssh("logread | grep -i 'snort\\|intrusion' | tail -n 30; ls -la /var/run/lcc-intrusion")
    r.stay(how="busy")
    r.ssh("ip netns exec c ip route add default via 10.77.10.1")
    fetch = lambda what="": r.ssh(FETCH % (home.net.url + what)).strip() == "gets it"       # noqa: E731
    found = lambda: {f["sid"]: f for f in home.api("GET", "/attacks")["list"]}              # noqa: E731
    log = lambda: r.ssh("logread | grep -i 'snort\\|intrusion' | tail -n 30; cat /proc/net/netfilter/nfnetlink_queue; nft list table inet lcc_intrusion", check=False)      # noqa: E731
    assert until(fetch, 15) and fetch("rebots.php"), log()
    assert until(lambda: 24017 in found()), log()
    assert not found()[24017]["cut"] and found()[24017]["mac"] == "02:00:00:00:00:77", found()
    assert r.ssh("for p in $(pidof snort); do grep ^Uid /proc/$p/status; done").split()[1] != "0"
    # What it had to look at came to it, and the test of the detection goes from one end to the other and accuses nobody.
    i = home.api("GET", "/live")["intrusion"]
    assert i["offered"] > 0 and i["taken"] >= i["offered"] * .8, i
    real = lambda: [(f["whose"], f["subject"], f["severity"], f["state"]) for f in home.api("GET", "/findings")["list"] if not f["test"]]        # noqa: E731
    assert real() == [("02:00:00:00:00:77", "24017", "sure", "open")]
    home.api("PUT", "/sections/detection", {"test": home.net.url.rstrip("/")})

    def trial() -> dict:
        j = home.ended(home.api("POST", "/detection/test", {})["job"], 200)
        print(j["error"], j["log"], log(), sep="\n")
        return {x["id"]: x["why"] or x["ok"] for x in (j["result"] or {}).get("steps", [])}
    for _ in range(2):                                             # twice: it is not kept quiet the second time
        assert trial() == {"request": True, "snort": True, "controller": True, "message": "there is no address to send messages to"}
    # A Snort that hangs finds nothing, and the lines from before do not speak for it.
    r.ssh("kill -STOP $(pidof snort)")
    assert trial() == {"request": True, "snort": "Snort did not find it"}
    # The one who watches over it may have started another one by now.
    r.ssh("kill -CONT $(pidof snort)", check=False)
    assert until(runs), log()
    assert [f["state"] for f in home.api("GET", "/findings")["list"] if f["test"]] == ["done"] and len(real()) == 1
    assert [f["mac"] for f in home.api("GET", "/attacks")["list"]] == ["02:00:00:00:00:77"]
    assert not r.ssh("ip netns | grep lcc-trial; ip link | grep lcc1999; ls /tmp | grep lcc-trial/", check=False).strip()
    look("block", ignore=[9000003])
    assert until(lambda: runs() and not fetch("rebots.php"), 20), log()
    assert fetch() and fetch("maybe.php") and fetch("wrong.php"), log()
    assert until(lambda: 9000002 in found() and found()[24017]["cut"]), (found(), log())
    assert 9000003 not in found()
    said = [e["text"] for e in home.api("GET", "/events") if e["kind"] == "attack"]
    assert any(t.startswith("Malware traffic at") for t in said) and any(t.endswith("lab maybe") for t in said), said
    # Gone: what comes meanwhile passes, and it is there again by itself.
    r.ssh("kill -9 $(pidof snort)")
    assert fetch("rebots.php"), log()
    assert until(runs, 15)
    # Hanging: noticed after a while.
    r.ssh("kill -STOP $(pidof snort)")
    assert until(fetch, 45), log()
    assert until(lambda: runs() and not fetch("rebots.php"), 20) and fetch(), log()
    r.reboot()
    assert until(runs, 60), log()
    look("off")
    left = r.ssh("ls /etc/lcc /etc/init.d | grep intrusion; nft list tables | grep intrusion; pidof snort; uci get firewall.@defaults[0].flow_offloading", check=False).split()
    assert left == ["1"], left


# What the site's own key would bring, and a server in another network that answers what it is asked.
OWN = """alert tcp $EXTERNAL_NET any -> $HOME_NET any ( msg:"SERVER-OTHER lab asks"; flow:to_server,established; http_uri; content:"/asks.php",fast_pattern; metadata:policy security-ips drop; service:http; sid:9000011; rev:1; )
alert tcp $EXTERNAL_NET any -> $HOME_NET any ( msg:"MALWARE-CNC lab answers"; flow:to_client,established; file_data; content:"lab-answers",fast_pattern; metadata:policy balanced-ips drop,policy security-ips drop; service:http; sid:9000012; rev:1; )
alert tcp $HOME_NET any -> $EXTERNAL_NET any ( msg:"MALWARE-CNC lab calls"; flow:to_server,established; http_uri; content:"/calls.php",fast_pattern; metadata:policy balanced-ips drop,policy security-ips drop; service:http; sid:9000013; rev:1; )
alert tcp $HOME_NET any -> $EXTERNAL_NET any ( msg:"SERVER-OTHER lab too new"; flow:to_server,established; content:"/calls.php"; option_of_tomorrow; metadata:policy security-ips drop; sid:9000014; rev:1; )
"""
SERVER = """ip netns add d; ip link add dd type veth peer name ddc; ip link set ddc netns d; ip link set dd up
ip netns exec d ip link set ddc address 02:66:00:00:00:d1; ip netns exec d ip link set lo up; ip netns exec d ip link set ddc up
ubus call network.interface.things add_device '{"name":"dd","vlan":["20:u*"]}'
ip netns exec d ip addr add 10.77.20.240/24 dev ddc; ip netns exec d ip route add default via 10.77.20.1
mkdir -p /tmp/d; echo nothing > /tmp/d/asks.php; echo nothing > /tmp/d/calls.php; echo lab-answers > /tmp/d/page
ip netns exec d uhttpd -p 10.77.20.240:80 -h /tmp/d
ip netns exec c ip route add default via 10.77.10.1; sleep 2"""


def test_rules_of_an_own_key_and_between_the_networks(home):
    """They come from the controller, a router that lost them gets them again, and what goes from one network to the other is seen in both directions."""
    r, key = home.router, "0123456789abcdef0123456789abcdef01234567"
    kept = home.tmp / "data" / f"snort-{hashlib.sha256(key.encode()).hexdigest()[:16]}.gz"

    def ours(rules: str, version: str = "3.0.0.0") -> None:
        kept.parent.mkdir(exist_ok=True)
        kept.write_bytes(gzip.compress((json.dumps({"at": int(time.time())}) + "\n" + "".join(f"{'99.0.0.0' if 'tomorrow' in x and version != 'any' else '3.0.0.0'} {x}\n" for x in rules.splitlines())).encode()))

    def until(what, seconds: float = 60):
        end = time.time() + seconds
        while not (got := what()) and time.time() < end:
            time.sleep(1)
        return got
    log = lambda: r.ssh("logread | grep -i 'snort\\|intrusion' | tail -n 40; cat /etc/lcc/intrusion; ls -la /var/run/lcc-intrusion; cat /var/run/lcc-intrusion/*.lua; nft list table inet lcc_intrusion", check=False) + (home.tmp / "serve.log").read_text()[-1500:]      # noqa: E731
    now = lambda: home.api("GET", "/live")["intrusion"] or {}               # noqa: E731
    found = lambda: {f["subject"]: (f["who"], f["severity"]) for f in home.api("GET", "/findings")["list"]}      # noqa: E731
    ours(OWN)
    home.api("PUT", "/sections/intrusion", {"mode": "watch", "key": key, "between": True})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    # This router has 256 MB, and its rules are few.
    small = "sed -i 's/^LEAST=.*/LEAST=2/; s/^SPARE=.*/SPARE=0/; s#^URL=.*#URL=http://127.0.0.1:9/#' /etc/lcc/intrusion; /etc/init.d/lcc-intrusion restart"
    r.ssh(small)
    assert until(lambda: now().get("set") == "security" and now().get("runs")), log()
    assert now()["rules"] == 3 and now()["own"] and time.time() - now()["since"] < 900, now()
    assert key not in r.ssh("cat /etc/lcc/intrusion* /var/run/lcc-intrusion/own; logread; ps w")
    r.stay(how="busy")
    r.ssh(SERVER)
    fetch = lambda what: r.ssh(FETCH % f"http://10.77.20.240/{what}").strip() == "gets it"                    # noqa: E731
    assert until(lambda: fetch("asks.php"), 15), log()
    assert until(lambda: "9000011" in found()), print(log())
    assert fetch("page") and fetch("calls.php")
    assert until(lambda: {"9000012", "9000013"} <= set(found())), print(log())
    # Asked for the bad thing and got it: the client, not the server. Nothing between two of ours is sure.
    c = {f["subject"]: f for f in home.api("GET", "/findings")["list"]}
    assert {c[x]["ip"] for x in ("9000011", "9000012", "9000013")} == {"10.77.10.240"} and {f["severity"] for f in c.values()} == {"likely"}, c
    # Gone with a restart, and here again without anybody doing anything.
    r.ssh("/etc/init.d/lcc-intrusion stop; rm -rf /var/run/lcc-intrusion; /etc/init.d/lcc-intrusion start")
    assert until(lambda: now().get("set") == "security" and now().get("runs")), log()
    # Rules that Snort cannot start with: the shorter list does.
    ours(OWN, "any")
    home.kill()
    home.serve()
    assert until(lambda: now().get("set") == "balanced" and now().get("runs") and now().get("less") == "start", 150), log()
    assert now()["rules"] == 2 and fetch("asks.php")


def test_a_decoy_at_an_address_nobody_has(home):
    """It is there like any other device, in every network, and has nothing open, not even for whom the router is."""
    r = home.router
    home.api("PUT", "/sections/detection", {"decoys": ["10.77.10.9", "10.77.20.9"]})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    r.stay(how="busy")
    r.ssh("ip netns exec c ip route add default via 10.77.10.1; ip netns exec c ping -c 1 -W 3 10.77.10.1")
    door = lambda ip, port: r.ssh(f"ip netns exec c uclient-fetch -T 3 -O /dev/null http://{ip}:{port}/ 2>&1", check=False)       # noqa: E731
    found = lambda: [(f["kind"], f["whose"], f["severity"], sorted(f["evidence"]["others"])) for f in home.api("GET", "/findings")["list"]]      # noqa: E731

    def until(what, seconds: float = 30):
        end = time.time() + seconds
        while what() and time.time() < end:
            time.sleep(1)
    log = lambda: r.ssh("nft list chain inet fw4 input; ip -br addr; ip netns exec c ip neigh; logread | tail -20", check=False)       # noqa: E731
    a, b = door("10.77.10.1", 80), door("10.77.10.9", 80)
    assert "sent" not in a and "ermitted" in b, (a, b, log())
    assert "10.77.10.9 dev w9 lladdr" in r.ssh("ip netns exec c ip neigh"), log()
    until(lambda: not found())
    assert found() == [("decoy", "02:00:00:00:00:77", "look", ["10.77.10.9"])], (found(), log())
    assert "ermitted" in door("10.77.20.9", 22), log()
    until(lambda: found()[0][2] == "look")
    assert found() == [("decoy", "02:00:00:00:00:77", "likely", ["10.77.10.9", "10.77.20.9"])], (found(), log())
    assert [e["text"] for e in home.api("GET", "/events") if e["kind"] == "attack"] == ["10.77.10.240 knocks at the doors of 10.77.20.9, which is only there as a decoy"]
    r.reboot()
    assert "10.77.20.9/32" in r.ssh("ip addr show dev br-lan.20") and "lcc decoy" in r.ssh("nft list chain inet fw4 input")
    assert home.probe() == FINE, r.why
    home.api("PUT", "/sections/detection", {})
    j = home.apply()
    assert j["state"] == "ok" and "10.77.10.9" not in r.ssh("ip addr; nft list ruleset; ls /etc/lcc; cat /etc/config/network"), j["log"][-1500:]


def test_what_is_looked_up(home):
    """Names on a list, made-up ones and data in names are found in what dnsmasq writes down, and the rest is forgotten."""
    r, bad = home.router, "http://127.0.0.1:9/bad.txt"
    (home.tmp / "data").mkdir(exist_ok=True)
    for url, names in {bad: "bad.example\n", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt": "dns.example\n"}.items():
        (home.tmp / "data" / f"names-{hashlib.sha256(url.encode()).hexdigest()[:16]}.gz").write_bytes(gzip.compress((json.dumps({"at": int(time.time())}) + "\n" + names).encode()))
    home.api("PUT", "/sections/dns", (home.api("GET", "").get("dns") or {}) | {"servers": ["127.0.0.1#5399"], "https": []})
    home.api("PUT", "/sections/detection", {"names": True, "lists": [bad]})
    ask_there = "dnsmasq -C /dev/null --no-resolv --no-hosts --port=5399 --listen-address=127.0.0.1 --bind-interfaces --address=/bad.example/9.9.9.77 --address=/good.example/9.9.9.78 --address=/dns.example/9.9.9.79 --local=/gone.example/ --local=/example.net/ --local=/zz/ -x /tmp/there.pid"
    r.ssh(ask_there)
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    r.stay(how="busy")
    r.ssh("ip netns exec c ip route add default via 10.77.10.1; ip netns exec c ping -c 1 -W 3 10.77.10.1")
    found = lambda: {f["kind"]: (f["subject"], f["whose"], f["severity"], f["evidence"]) for f in home.api("GET", "/findings")["list"]}      # noqa: E731
    log = lambda: str(found()) + r.ssh("cat /tmp/lcc-names.log | tail -n 40; ls -la /tmp/lcc-names*; ps w | grep names; cat /etc/config/dhcp | head -40; logread | tail -20", check=False)       # noqa: E731

    def until(what, seconds: float = 90):
        end = time.time() + seconds
        while not (got := what()) and time.time() < end:
            time.sleep(1)
        return got

    def ask(names, kind="a"):                          # its SSH takes no more than 9000 letters at once
        return "".join(r.ssh(f"for n in {' '.join(names[i:i + 80])}; do ip netns exec c nslookup -type={kind} $n 10.77.10.1; done 2>&1", 60, check=False) for i in range(0, len(names), 80))
    assert "9.9.9.77" in ask(["www.bad.example"]) and "9.9.9.78" in ask(["fine.good.example"]) and "9.9.9.79" in ask(["dns.example"]), log()
    assert until(lambda: {"name", "own-dns"} <= set(found())), print(log())
    assert found()["name"][:3] == ("bad.example", "02:00:00:00:00:77", "likely") and found()["name"][3]["others"] == ["www.bad.example"], found()
    assert found()["own-dns"][:3] == ("dns.example", "02:00:00:00:00:77", "look"), found()
    odd = lambda n, k: ["".join(random.Random(i).choices("bcdfghjkmnpqrtvwxz0123456789", k=k)) for i in range(n)]      # noqa: E731
    said = ask([f"q{x}.zz" for x in odd(30, 13)])
    assert "NXDOMAIN" in said, said[-500:]
    assert until(lambda: "made-up" in found()), print(log())
    said = ask([f"{x}.tunnel.example.net" for x in odd(320, 45)], "txt")
    assert until(lambda: "hidden" in found()), print(said.count("NXDOMAIN"), said[-700:], log())
    assert found()["hidden"][0] == "example.net", found()
    assert [e["text"].split(" ", 1)[1] for e in home.api("GET", "/events") if e["kind"] == "attack"][::-1] == [
        "looked up bad.example, which is on a list of dangerous names", "looks up many made-up names that do not exist, like malware that searches for its server",
        "looks up so many long names under example.net that data may be hidden in them"]
    assert "fine.good.example" not in json.dumps([home.api("GET", x) for x in ("/live", "/findings", "/events")])
    # While nobody reads it, it does not fill the memory; and that is told.
    blind = lambda: [d["id"] for d in home.api("GET", "/live")["detectors"] if d["ok"] is False]             # noqa: E731
    assert not {"names", "all names"} & set(blind()), home.api("GET", "/live")["detectors"]
    home.kill()
    r.ssh("sed -i 's/8000000/20000/; s/:-20}/:-1}/' /etc/lcc/names.sh; /etc/init.d/lcc-names restart; sleep 1")
    ask(odd(150, 9))
    time.sleep(2)
    assert int(r.ssh("wc -c < /tmp/lcc-names.log")) < 20_000 and r.ssh("ls /tmp/lcc-names.log.cut"), log()
    home.serve()
    # Wrong only for the one poll that finds the mark, so it is put there until somebody has seen it.
    assert until(lambda: r.ssh("touch /tmp/lcc-names.log.cut") or "all names" in blind()) and until(lambda: "all names" not in blind(), 60), log()
    r.ssh(ask_there, check=False)
    home.api("PUT", "/sections/detection", {})
    j = home.apply()
    assert j["state"] == "ok" and "names.sh" not in r.ssh("ls /etc/lcc /etc/rc.d; ps w; grep -c logqueries /etc/config/dhcp || true"), j["log"][-1500:]


def test_who_is_connected_with_whom(home):
    """What the router says about its connections is right, one that tries the same port at many addresses is found, and the rest is forgotten."""
    r = home.router
    home.api("PUT", "/sections/dns", (home.api("GET", "").get("dns") or {}) | {"servers": ["127.0.0.1#5399"], "https": []})
    home.api("PUT", "/sections/detection", {"names": True, "connections": True, "lists": []})
    r.ssh("dnsmasq -C /dev/null --no-resolv --no-hosts --port=5399 --listen-address=127.0.0.1 --bind-interfaces --address=/good.example/9.9.9.78 -x /tmp/there.pid")
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    r.stay(how="busy")
    r.ssh("ip netns exec c ip route add default via 10.77.10.1; ip netns exec c ping -c 1 -W 3 10.77.10.1")
    knock = "for i in $(seq 1 25); do (ip netns exec c uclient-fetch -T 2 -q -O - http://%s:%s/ >/dev/null 2>&1 &); done; sleep 1"
    # These are real addresses, and this machine is on the internet: nothing for them may leave the router.
    r.ssh("""nft -f - <<'END'
table netdev quiet {
	chain out {
		type filter hook egress device "eth1" priority 0; policy accept;
		ip daddr { 9.8.0.0/16, 9.9.9.78 } counter drop
	}
}
END""")

    def until(what, seconds: float = 40):
        end = time.time() + seconds
        while not (got := what()) and time.time() < end:
            time.sleep(1)
        return got
    found = lambda: {f["subject"]: f for f in home.api("GET", "/findings")["list"] if f["kind"] == "many"}      # noqa: E731
    seen = lambda: [d for d in home.api("GET", "/live")["detectors"] if d["id"] == "connections"]              # noqa: E731
    assert until(lambda: [d["ok"] for d in seen()] == [True]), seen()
    r.ssh(knock % ("10.77.20.$((i + 100))", 8080))
    log = lambda: str(home.api("GET", "/findings")) + r.ssh("grep -c . /proc/net/nf_conntrack; grep -c dport=23 /proc/net/nf_conntrack; grep dport=23 /proc/net/nf_conntrack | head -3; sysctl net.netfilter | grep tcp_timeout; ip -6 neigh show; logread | tail -15", check=False)       # noqa: E731
    r.ssh(knock % ("9.8.$i.78", 23))
    assert until(lambda: "internet:23" in found()), log()
    f = found()["internet:23"]
    assert (f["whose"], f["severity"], f["evidence"]["tried"] >= 20) == ("02:00:00:00:00:77", "likely", True), f
    assert int(re.search(r"counter packets (\d+)", r.ssh("ifstatus wan | grep -q '\"device\": \"eth1\"' && nft list table netdev quiet"))[1]) >= 20
    # The router's own words, while nobody else asks for them.
    home.kill()
    r.ssh("ip netns exec c nslookup www.good.example 10.77.10.1; ip netns exec c uclient-fetch -T 2 -q -O - http://9.9.9.78:4444/", check=False)
    said = json.loads(r.ssh("cat > /tmp/m.uc; ucode /tmp/m.uc '{\"flows\":[]}'; rm /tmp/m.uc", given=(Path(__file__).parents[2] / "src/lcc/monitor.uc").read_text()))
    mine = said["flows"]["10.77.10.240"]
    assert "9.9.9.78" in said["answers"] and "tcp 9.9.9.78 4444" in mine and not any(k.endswith(" 53") for k in mine), (said["answers"], mine)
    assert mine["tcp 9.9.9.78 4444"][0] == 1 and len(mine["tcp 9.9.9.78 4444"]) == 2 and set(said["flows"]) <= {n["ip"] for n in said["neighbours"]} | set(said["six"]), said["flows"].keys()
    home.serve()
    shown = json.dumps([home.api("GET", x) for x in ("/live", "/findings", "/events")])
    assert "9.9.9.78" not in shown, shown[max(0, shown.find("9.9.9.78") - 600):][:900]


# Two in the same network and one in another, with a page each. The first one's comes after a while.
BESIDE = r"""set -e
i=0; for n in "lan 10 10.77.10" "lan 10 10.77.10" "things 20 10.77.20"; do set -- $n; i=$((i + 1))
	ip netns add k$i; ip link add kid$i type veth peer name k$i; ip link set k$i netns k$i; ip link set kid$i up
	ip netns exec k$i ip link set k$i address 02:66:00:00:00:1$i; ip netns exec k$i ip link set lo up; ip netns exec k$i ip link set k$i up
	ip netns exec k$i ip addr add $3.3$i/24 dev k$i; ip netns exec k$i ip route add default via $3.1
	ubus call network.interface.$1 add_device '{"name":"kid'$i'","vlan":["'$2':u*"]}'
	mkdir -p /tmp/k$i/cgi-bin; echo "page $i" > /tmp/k$i/index.html
	printf '#!/bin/sh\\nprintf "Content-Type: text/plain\\r\\n\\r\\n"; echo begins; sleep 8; echo ends\\n' > /tmp/k$i/cgi-bin/slow; chmod +x /tmp/k$i/cgi-bin/slow
	ip netns exec k$i uhttpd -p $3.3$i:80 -h /tmp/k$i -x /cgi-bin </dev/null >/dev/null 2>&1
done"""


def test_which_ports_are_open(home):
    """A device is asked which ports it offers, and the one that is new is found. What is no device says so."""
    r, mac = home.router, "02:66:00:00:00:11"
    r.ssh(BESIDE)
    r.ssh("ip netns exec k1 ping -c 2 -W 3 10.77.10.1")

    def until(what, seconds: float = 60):
        end = time.time() + seconds
        while not (got := what()) and time.time() < end:
            time.sleep(1)
        return got
    # It has to be there before anybody is asked: whoever comes later has its turn an hour later.
    assert until(lambda: any(c["mac"] == mac and c.get("ip") for c in home.api("GET", "/live")["clients"])), home.api("GET", "/live")["clients"]
    home.api("PUT", "/sections/detection", {"ports": ["lan"]})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    # By itself first: the controller asks whoever is there.
    ports = lambda: {x["mac"]: [p["port"] for p in x["open"]] for x in home.api("GET", "/ports")["list"]}      # noqa: E731
    assert until(lambda: ports().get(mac) == [80]), (ports(), r.ssh("logread | tail -20", check=False), home.api("GET", "/live")["clients"])
    began = time.time()
    r.ssh("ip netns exec k1 uhttpd -p 10.77.10.31:23 -p 10.77.10.31:8080 -h /tmp/k1 </dev/null >/dev/null 2>&1; ip netns exec k1 nft 'add table inet x; add chain inet x i { type filter hook input priority 0; }; add rule inet x i tcp dport 443 drop'")
    assert home.api("POST", f"/ports/{mac}") == {"mac": mac, "answered": True, "open": [23, 80, 8080]}
    assert time.time() - began < 30
    got = {f["subject"]: f["severity"] for f in home.api("GET", "/findings")["list"] if f["kind"] == "opened"}
    assert got == {"23": "likely", "8080": "look"} and any("offers a port that was closed before: 23" in e["text"] for e in home.api("GET", "/events")), got
    assert "02:66:00:00:00:13" not in ports()                 # its network is not looked at


def test_isolated(home):
    """Nobody hears from it any more, an open connection included; the others notice nothing; and it is over when somebody says so, or by itself."""
    r, mac, phone = home.router, "02:66:00:00:00:11", "02:00:00:00:00:77"
    home.api("PUT", "/sections/detection", {"hours": 2})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    r.ssh(BESIDE)
    gets = lambda k, ip, what="": r.ssh(f"ip netns exec k{k} uclient-fetch -T 3 -q -O - http://{ip}/{what} 2>&1", check=False).strip()       # noqa: E731
    log = lambda: r.ssh("nft list table inet lcc_apart; nft list table bridge lcc_apart; ls /var/run/lcc-apart; logread | tail -15", check=False) + json.dumps(home.api("GET", "/live")["isolated"])      # noqa: E731

    def until(what, seconds: float = 40):
        end = time.time() + seconds
        while not (got := what()) and time.time() < end:
            time.sleep(1)
        return got
    everything = lambda k: [gets(k, ip) for ip in ("10.77.10.32", "10.77.20.33")]                        # noqa: E731
    assert until(lambda: everything(1) == ["page 2", "page 3"], 15), (everything(1), log())
    assert until(lambda: any(c["mac"] == mac for c in home.api("GET", "/live")["clients"])), home.api("GET", "/live")["clients"]
    r.ssh("(ip netns exec k1 uclient-fetch -T 20 -q -O - http://10.77.20.33/cgi-bin/slow > /tmp/slow 2>&1 &) ; sleep 2")
    def isolated(who, **more):
        """The answer waits four seconds for a look at the router. After that it is "not yet", and /live goes on saying it."""
        got = [home.api("POST", "/isolated", {"mac": who} | more)]
        until(lambda: got[-1]["cut"] != "not yet" or got.extend(x for x in home.api("GET", "/live")["isolated"] if x["mac"] == who), 30)
        return got[-1]
    got = isolated(mac)
    # It hangs on a cable, and who else does is not known yet.
    assert got["cut"] == "partly" and 7100 < got["until"] - time.time() <= 7201, (got, log())
    assert not any(x.startswith("page") for x in everything(1)) and not gets(2, "10.77.10.31").startswith("page"), (everything(1), log())
    assert gets(2, "10.77.20.33") == "page 3" and home.probe() == FINE, r.why
    time.sleep(9)
    assert "ends" not in r.ssh("cat /tmp/slow"), r.ssh("cat /tmp/slow")
    assert "lcc isolated: " in r.ssh("logread | grep SRC=10.77.10.31 | tail -3"), log()
    # A firewall that starts again changes nothing, and a router that forgot it is told again.
    r.ssh("fw4 -q restart")
    assert not any(x.startswith("page") for x in everything(1)), log()
    r.ssh("nft delete table inet lcc_apart; nft delete table bridge lcc_apart")
    assert until(lambda: mac in r.ssh("nft list set bridge lcc_apart who; nft list set inet lcc_apart who", check=False)), log()
    assert not any(x.startswith("page") for x in everything(1)), log()
    home.api("DELETE", f"/isolated/{mac}")
    assert everything(1) == ["page 2", "page 3"] and "lcc_apart" not in r.ssh("nft list tables") and home.api("GET", "/live")["isolated"] == [], log()

    # Somebody in the Wi-Fi is thrown out and does not come in again.
    r.stay(how="busy")
    joined = lambda: "Connected" in r.ssh("ip netns exec c iw dev w9 link", check=False)                  # noqa: E731
    assert until(joined, 20) and until(lambda: any(c["mac"] == phone and (c.get("via") or {}).get("ssid") for c in home.api("GET", "/live")["clients"])), log()
    got = isolated(phone, hours=1)
    assert got["cut"] == "yes" and until(lambda: not joined(), 10), (got, log())
    time.sleep(12)
    assert not joined(), log()
    home.api("DELETE", f"/isolated/{phone}")
    assert until(joined, 60), r.ssh("logread | tail -30; ps w | grep wpa_s", check=False)
    said = [e["text"] for e in home.api("GET", "/events?limit=50") if "isolated" in e["text"]]
    assert len(said) == 4 and said[-1].endswith("is isolated for 2 hours") and said[0].endswith("is not isolated any more"), said

    # A port that is off comes on again by itself, also when nobody is there any more to say so.
    home.kill()
    script = (Path(vm.__file__).parents[2] / "src/lcc/apart.sh").read_text()
    up = lambda: "state DOWN" not in r.ssh("ip link show kid2")                                          # noqa: E731
    r.ssh(f"cat > /tmp/apart.sh <<'EOS'\n{script}\nEOS\nsh /tmp/apart.sh 02:66:00:00:00:12/25 port:kid2/25")
    assert not up() and gets(1, "10.77.20.33") == "page 3" and not gets(1, "10.77.10.32").startswith("page")
    assert until(up, 60) and until(lambda: gets(1, "10.77.10.32") == "page 2", 15), log()
    home.serve()


# Somebody more in a network, with a page. `phy` in its cable's name: as if it came by Wi-Fi.
MORE = r"""ip netns add $1; ip link add phy9-$1 type veth peer name $1; ip link set $1 netns $1; ip link set phy9-$1 up
ip netns exec $1 ip link set lo up; ip netns exec $1 ip link set $1 up; ip netns exec $1 ip addr add 10.77.30.$2/24 dev $1; ip netns exec $1 ip route add default via 10.77.30.1
ubus call network.interface.visitors add_device '{"name":"phy9-'$1'","vlan":["30:u*"]}'
mkdir -p /tmp/$1; echo "page $1" > /tmp/$1/index.html; ip netns exec $1 uhttpd -p 10.77.30.$2:80 -h /tmp/$1 </dev/null >/dev/null 2>&1"""


@pytest.fixture
def with_ap(tmp_path):
    h = Home(tmp_path, ap=True)
    yield h
    h.close()


def test_apart_in_one_network(with_ap):
    """Two at the router and one at the access point: nobody reaches anybody, or only what a rule allows, through the router."""
    home, r, ap = with_ap, with_ap.router, with_ap.ap
    home.add_access_point()
    visitors = next(n for n in home.api("GET", "")["networks"] if n["name"] == "visitors")
    be = lambda how: home.api("PUT", "/networks/visitors", {k: v for k, v in (visitors | {"apart": how}).items() if k != "name"})      # noqa: E731
    be("on")
    j = home.apply()
    assert j["state"] == "ok", j["log"][-8000:]
    ap.wait()
    where = {"one": (r, 41), "two": (r, 42), "far": (ap, 43)}
    more = lambda: [m.ssh("set -- " + f"{n} {x}\n{MORE}\ntrue") for n, (m, x) in where.items()]                # noqa: E731
    more()
    gets = lambda a, b, port=80: where[a][0].ssh(f"ip netns exec {a} uclient-fetch -T 3 -q -O - http://10.77.30.{where[b][1]}:{port}/ 2>&1", check=False).strip()       # noqa: E731
    out = lambda a: where[a][0].ssh(f"ip netns exec {a} uclient-fetch -T 5 -q -O - {home.net.url} >/dev/null 2>&1 && echo yes", check=False).strip()       # noqa: E731
    pairs = [(a, b) for a in where for b in where if a != b]
    log = lambda: "\n".join(m.ssh("nft list table bridge lcc_alone; nft list table inet lcc_alone; ip neigh; cat /proc/sys/net/ipv4/conf/br-lan.30/proxy_arp_pvlan; for n in one two far; do ip netns exec $n ip neigh; done; logread | tail -15", check=False) for m in (r, ap))      # noqa: E731
    ends = time.time() + 15
    while [out(a) for a in where] != ["yes"] * 3 and time.time() < ends:
        time.sleep(1)
    assert [out(a) for a in where] == ["yes"] * 3, log()
    assert not any(gets(a, b).startswith("page") for a, b in pairs), log()
    # Whoever knows the other's hardware address gets no further either, nor does whoever goes by the router.
    mac = lambda n: where[n][0].ssh(f"ip netns exec {n} cat /sys/class/net/{n}/address").strip()          # noqa: E731
    router = r.ssh("cat /sys/class/net/br-lan/address").strip()
    for to in (mac, lambda n: router):
        for a, b in pairs:
            where[a][0].ssh(f"ip netns exec {a} ip neigh replace 10.77.30.{where[b][1]} lladdr {to(b)} dev {a}")
        assert not any(gets(a, b).startswith("page") for a, b in pairs), log()
    for a in where:
        where[a][0].ssh(f"ip netns exec {a} ip neigh flush dev {a} nud permanent; ip netns exec {a} ip neigh flush dev {a}")
        assert "PERMANENT" not in where[a][0].ssh(f"ip netns exec {a} ip neigh")
    assert "reject visitors forward: " in r.ssh("logread")
    assert not [d for d in home.api("GET", "/live")["detectors"] if d["id"].startswith("apart:") and d["ok"] is not True]

    # Through the router: what a rule allows, and nothing else.
    be("rules")
    rule = {"collection": "rules", "key": "web"}
    home.api("POST", "/changes", {"message": "lab", "ops": [rule | {"op": "put", "value": {"name": "Web inside", "src": "visitors", "dest": "visitors", "proto": "tcp", "dest_port": "80", "target": "ACCEPT"}}]})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-2500:]
    more()
    ends = time.time() + 30
    while not all(gets(a, b) == f"page {b}" for a, b in pairs) and time.time() < ends:
        time.sleep(1)
    assert {(a, b): gets(a, b) for a, b in pairs} == {(a, b): f"page {b}" for a, b in pairs}, log()
    assert not where["one"][0].ssh("ip netns exec one ping -c 2 -W 1 10.77.30.43 >/dev/null && echo there", check=False), log()
    assert router in ap.ssh("ip netns exec far ip neigh show 10.77.30.41"), log()
    assert [out(a) for a in where] == ["yes"] * 3 and home.probe() == FINE, r.why
    # A firewall that starts again forgets nothing.
    for m in (r, ap):
        m.ssh("fw4 -q restart")
    assert gets("far", "one") == "page one" and gets("two", "far") == "page far", log()

    be("off")
    home.api("POST", "/changes", {"message": "lab", "ops": [rule | {"op": "remove"}]})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-2500:]
    more()
    for a in where:
        where[a][0].ssh(f"ip netns exec {a} ip neigh flush dev {a} nud permanent; ip netns exec {a} ip neigh flush dev {a}")
    assert {(a, b): gets(a, b) for a, b in pairs} == {(a, b): f"page {b}" for a, b in pairs}, log()
    for m in (r, ap):
        assert "lcc_alone" not in m.ssh("nft list tables") and m.ssh("cat /proc/sys/net/ipv4/conf/br-lan.30/proxy_arp_pvlan").strip() == "0"


# A provider for names that notes what it is told.
NAMES = r"""set -e
for n in 1 2; do ip netns exec isp1 ip addr add 198.51.10$n.1/24 dev isp1; done
mkdir -p /tmp/names/cgi-bin; printf '#!/bin/sh\necho "$QUERY_STRING" >> /tmp/names/got\nprintf "Content-Type: text/plain\r\n\r\ngood\n"\n' > /tmp/names/cgi-bin/up; chmod +x /tmp/names/cgi-bin/up
ip netns exec isp1 uhttpd -p 203.0.113.5:81 -h /tmp/names -x /cgi-bin </dev/null >/dev/null 2>&1
ip netns exec isp1 ip addr add 9.9.9.9/32 dev lo
ip netns exec isp1 dnsmasq -C /dev/null --no-resolv --no-hosts --listen-address=9.9.9.9 --bind-interfaces --address=/home.example.com/192.0.2.7 -x /tmp/names/pid"""


def test_a_name_follows_the_address(home):
    """Told at once and again when it changes; and the page says what does not work."""
    r = home.router
    r.fetch("ddns-scripts")          # there is no internet later
    r.ssh(TWO)
    r.ssh(NAMES)
    doc = home.api("GET", "")
    home.api("PUT", "/sections/alerts", (doc.get("alerts") or {}) | {"probe": ["203.0.113.5"]})
    home.api("PUT", "/sections/apply", doc["apply"] | {"internet_check_url": PAGE})
    home.api("PUT", "/secrets/ddns", {"value": "word"})
    home.api("PUT", "/sections/ddns", [{"name": "home.example.com", "url": "http://203.0.113.5:81/cgi-bin/up?h=[DOMAIN]&p=[PASSWORD]&a=[IP]", "password": {"$secret": "ddns"}}])
    # In the house the name leads to a private address: what counts is what the internet knows.
    home.api("PUT", "/sections/dns", (doc.get("dns") or {}) | {"names": [*(doc.get("dns") or {}).get("names", []), {"name": "example.com", "address": f"{vm.LAN}.9"}]})
    line = lambda n: {"wan": {"port": "line1", "proto": "static", "address": f"198.51.10{n}.2/24", "gateway": f"198.51.10{n}.1"}}     # noqa: E731

    def told(n: int) -> None:
        end = time.time() + 60
        while time.time() < end:
            if f"h=home.example.com&p=word&a=198.51.10{n}.2" in (got := r.ssh("cat /tmp/names/got", check=False)):
                return
            time.sleep(2)
        raise AssertionError((got, r.ssh("cat /var/log/ddns/*.log; logread | grep ddns | tail", check=False)))
    for n in (1, 2):
        home.change(gw=line(n))
        j = home.apply()
        assert j["state"] == "ok", j["log"][-1500:]
        told(n)
    time.sleep(6)
    got = home.api("GET", "/live")["ddns"]["home.example.com"]
    assert got["error"] is None and got["ago"] < 60, got
    assert "word" not in r.ssh("logread; cat /var/log/ddns/*.log | grep -v 'uci conf\\|ddns.home'"), r.ssh("grep -n word /var/log/ddns/*.log", check=False)
    r.ssh("kill $(pgrep -f '[2]03.0.113.5:81'); /etc/init.d/ddns restart; rm -f /var/run/ddns/*.update; sleep 20")
    got = home.api("GET", "/live")["ddns"]["home.example.com"]
    assert got["error"], (got, r.ssh("cat /var/log/ddns/*.log | tail -30"))
    home.api("PUT", "/sections/ddns", [])
    assert home.apply()["state"] == "ok"
    assert r.ssh("pgrep -f '[d]ynamic_dns_updater' || echo none").strip() == "none"


# Another place, with an address of its own in the internet: its router, a page and somebody who knows its names.
FAR = r"""set -e
ip netns exec isp1 ip addr add 203.0.113.6/32 dev lo; ip netns exec isp1 ip route replace default via 10.91.0.2
# It listens where it was made.
modprobe wireguard; ip netns exec isp1 ip link add far type wireguard; (umask 077; echo '%(private)s' > /tmp/far.key; echo '%(psk)s' > /tmp/far.psk)
ip netns exec isp1 wg set far listen-port 51820 private-key /tmp/far.key peer '%(ours)s' preshared-key /tmp/far.psk allowed-ips 10.77.10.0/24
ip netns exec isp1 ip addr add 10.88.0.1/24 dev far; ip netns exec isp1 ip link set far up; ip netns exec isp1 ip route add 10.77.0.0/16 dev far
mkdir -p /tmp/farwww; echo "berlin" > /tmp/farwww/index.html; ip netns exec isp1 uhttpd -p 10.88.0.1:80 -h /tmp/farwww </dev/null >/dev/null 2>&1
ip netns exec isp1 dnsmasq -C /dev/null --no-resolv --no-hosts --listen-address=10.88.0.1 --bind-interfaces --address=/desk.berlin.example/10.88.0.7 -x /tmp/far.pid
"""
# Somebody in the network that takes part, and somebody in one that does not.
BOTH = r"""set -e
i=0; for n in "lan 10 10.77.10" "things 20 10.77.20"; do set -- $n; i=$((i + 1))
	ip netns add k$i; ip link add kid$i type veth peer name k$i; ip link set k$i netns k$i; ip link set kid$i up
	ip netns exec k$i ip link set lo up; ip netns exec k$i ip link set k$i up; ip netns exec k$i ip addr add $3.3$i/24 dev k$i; ip netns exec k$i ip route add default via $3.1
	ubus call network.interface.$1 add_device '{"name":"kid'$i'","vlan":["'$2':u*"]}'
	echo "$1" > /tmp/w$i; mkdir -p /tmp/k$i; cp /tmp/w$i /tmp/k$i/index.html; ip netns exec k$i uhttpd -p $3.3$i:80 -h /tmp/k$i </dev/null >/dev/null 2>&1
done"""


def test_two_places_connected(home):
    """Both ways for the networks that take part, for nothing else; its names; and the other end is found again after its address changed."""
    from lcc import wireguard
    r = home.router
    r.fetch("wireguard-tools")          # there is no internet later
    r.ssh(TWO)
    doc, (private, public), psk = home.api("GET", ""), wireguard.keypair(), wireguard.preshared()
    home.api("PUT", "/sections/alerts", (doc.get("alerts") or {}) | {"probe": ["203.0.113.5"]})
    home.api("PUT", "/sections/apply", doc["apply"] | {"internet_check_url": PAGE})
    home.change(gw={"wan": {"port": "line1", "proto": "static", "address": "10.91.0.2/24", "gateway": "10.91.0.1"}})
    # Its name leads nowhere at first.
    r.ssh("echo '203.0.113.99 berlin.test' >> /etc/hosts")
    ours = home.api("POST", "/links", {"share": ["lan"], "endpoint": None, "to": {
        "name": "Berlin", "public_key": public, "preshared_key": psk, "endpoint": "berlin.test", "port": 51820, "networks": ["10.88.0.0/24"],
        "domain": "berlin.example", "dns": "10.88.0.1"}})["ours"]
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    r.ssh(FAR % {"private": private, "psk": psk, "ours": ours["public_key"]})
    r.ssh(BOTH)
    page = lambda ns, ip: r.ssh(f"ip netns exec {ns} uclient-fetch -q -T 4 -O - http://{ip}/ 2>/dev/null || echo no", 20).strip()     # noqa: E731
    down = lambda: any(e["text"] == "The connection to Berlin is down" for e in home.api("GET", "/events?limit=50"))     # noqa: E731
    end = time.time() + 40
    while time.time() < end and not down():
        time.sleep(2)
    assert down() and page("k1", "10.88.0.1") == "no"
    r.ssh("sed -i 's/203.0.113.99/203.0.113.6/' /etc/hosts; killall -HUP dnsmasq")
    end = time.time() + 60
    while time.time() < end and page("k1", "10.88.0.1") != "berlin":
        time.sleep(2)
    why = r.ssh("wg show sites; ip route; logread | grep -i dial | tail -5; cat /etc/lcc/dial; ip netns exec isp1 wg show far", check=False)
    assert page("k1", "10.88.0.1") == "berlin", why
    assert page("k2", "10.88.0.1") == "no" and page("k1", "203.0.113.5") == "through 1", why
    # From there: whoever takes part, and of the router its names and nothing else.
    assert page("isp1", "10.77.10.31") == "lan" and page("isp1", "10.77.20.32") == "no"
    ask = lambda ns, name, at: r.ssh(f"ip netns exec {ns} nslookup {name} {at} 2>&1", 20, check=False)      # noqa: E731
    assert "Address: 10.77.10.1" in ask("isp1", "demo-gw.lan", "10.77.10.1").split("Name:", 1)[-1]
    assert "10.88.0.7" in ask("k1", "desk.berlin.example", "10.77.10.1")
    assert r.ssh("ip netns exec isp1 nc -w 3 10.77.10.1 22 </dev/null | head -c 3; true", 20, check=False) == ""
    assert r.ssh("ip netns exec isp1 ping -c 2 -W 2 10.77.10.1 >/dev/null && echo ok", check=False).strip() == "ok"
    back = lambda: any("Berlin is back" in e["text"] for e in home.api("GET", "/events?limit=50"))     # noqa: E731
    end = time.time() + 30
    while time.time() < end and not back():
        time.sleep(1)
    assert back() and home.api("GET", "/live")["tunnels"]["sites"]["Berlin"]["up"]
    assert not any(x["write"] for x in home.apply()["result"].values())
    assert private not in (log := r.ssh("logread")) and psk not in log
    home.api("POST", "/links/end", {"name": "Berlin"})
    assert home.apply()["state"] == "ok"
    assert r.ssh("pgrep -f '[d]ial.sh' || echo none; ls /etc/lcc/dial* 2>/dev/null; ip link show sites 2>/dev/null; true").strip() == "none"


# A provider in the internet: its DNS server knows a name nobody else does, and a page says who asks.
# What goes to .7 or fd91::7 over the bare line is counted: only the one who is meant to go through the tunnel asks there.
WAY_OUT = r"""set -e
in_isp() { ip netns exec isp1 "$@"; }
for a in 6 7; do in_isp ip addr add 203.0.113.$a/32 dev lo; done; in_isp ip route replace default via 10.91.0.2
in_isp ip -6 addr add fd91::1/64 dev isp1 nodad; in_isp ip -6 addr add fd91::7/64 dev isp1 nodad; in_isp ip -6 route add default via fd91::2
modprobe wireguard; in_isp ip link add prov type wireguard; (umask 077; echo '%(private)s' > /tmp/prov.key)
in_isp wg set prov listen-port 51820 private-key /tmp/prov.key peer '%(ours)s' allowed-ips 10.64.7.9/32
in_isp ip addr add 10.64.0.1/24 dev prov; in_isp ip link set prov up; in_isp ip route add 10.64.7.9/32 dev prov
mkdir -p /tmp/provw/cgi-bin; printf '#!/bin/sh\nprintf "Content-Type: text/plain\r\n\r\n$REMOTE_ADDR\n"\n' > /tmp/provw/cgi-bin/who; chmod +x /tmp/provw/cgi-bin/who
in_isp uhttpd -p 0.0.0.0:82 -p '[::]:82' -h /tmp/provw -x /cgi-bin </dev/null >/dev/null 2>&1
in_isp dnsmasq -C /dev/null --no-resolv --no-hosts --listen-address=10.64.0.1 --bind-interfaces --address=/where.example/9.9.9.77 -x /tmp/prov.pid
in_isp iperf3 -s -D -p 5201
in_isp nft -f - <<EOF
table inet bare {
chain in { type filter hook prerouting priority -300;
	iifname "isp1" ip daddr 203.0.113.7 counter comment "four"
	iifname "isp1" ip daddr 203.0.113.7 tcp dport 5201 counter comment "open"
	iifname "isp1" ip6 daddr fd91::7 counter comment "six"
	iifname "isp1" meta l4proto { tcp, udp } th dport 53 counter comment "names"
	iifname "isp1" ip daddr { 10.64.0.0/16, 198.18.0.0/15 } counter comment "inside"
}
}
EOF"""


def test_out_through_a_provider(home):
    """Whoever goes out through it has no other way: not while it is down, not over IPv6, not for names, not with what was open before."""
    from lcc import wireguard
    r = home.router
    r.fetch("wireguard-tools", "iperf3")          # there is no internet later
    r.ssh(TWO)
    r.ssh(BOTH.replace('"things 20 10.77.20"', '"things 20 10.77.20" "lan 10 10.77.10"'))        # k3 is beside k1 and goes straight out
    doc, theirs, ours = home.api("GET", ""), wireguard.keypair(), wireguard.keypair()
    mac = r.ssh("ip netns exec k1 cat /sys/class/net/k1/address").strip()
    home.api("PUT", "/sections/alerts", (doc.get("alerts") or {}) | {"probe": ["203.0.113.5"]})
    home.api("PUT", "/sections/apply", doc["apply"] | {"internet_check_url": PAGE})
    home.change(gw={"wan": {"port": "line1", "proto": "static", "address": "10.91.0.2/24", "gateway": "10.91.0.1"}},
                kid={"mac": mac, "network": "lan", "host": 31})
    again = ("ip -6 addr replace fd77::1/64 dev br-lan.10 nodad; ip -6 addr replace fd91::2/64 dev line1 nodad\n"
             "for k in 'lan 10 1' 'things 20 2' 'lan 10 3'; do set -- $k; [ -e /sys/class/net/kid$3/master ] ||"      # a new network configuration pulls these cables
             " ubus call network.interface.$1 add_device '{\"name\":\"kid'$3'\",\"vlan\":[\"'$2':u*\"]}'; done")

    def apply() -> None:
        j = home.apply()
        assert j["state"] == "ok", j["log"][-1500:]
        r.ssh(again)
    apply()
    r.ssh(WAY_OUT % {"private": theirs[0], "ours": ours[1]})
    r.ssh("ip netns exec k1 ip -6 addr add fd77::11/64 dev k1 nodad; ip netns exec k1 ip -6 route add default via fd77::1 metric 1")
    who = lambda ns, at="203.0.113.7": r.ssh(f"ip netns exec {ns} uclient-fetch -q -T 4 -O - 'http://{at}:82/cgi-bin/who' 2>/dev/null || echo no", 20).strip()     # noqa: E731
    name = lambda ns: "9.9.9.77" in r.ssh(f"ip netns exec {ns} nslookup -type=a where.example 10.77.10.1 2>&1", 20, check=False)     # noqa: E731

    def bare() -> dict[str, int]:
        """Packets that were seen on the bare line since the last time."""
        got = dict((c, int(n)) for n, c in re.findall(r"counter packets (\d+) .*comment \"(\w+)\"", r.ssh("ip netns exec isp1 nft list table inet bare; ip netns exec isp1 nft reset counters table inet bare >/dev/null; ip netns exec isp1 nft reset rules table inet bare >/dev/null", check=False)))
        return got
    assert who("k1") == who("k3") == "10.91.0.2" and who("k1", "[fd91::7]") != "no", r.ssh("ip netns exec k1 ip a; ip -6 route")
    assert bare()["four"] and not bare()["four"]
    # Something is open while it changes over.
    r.ssh("(ip netns exec k1 iperf3 -c 203.0.113.7 -t 300 -b 1M </dev/null >/dev/null 2>&1 &)")
    time.sleep(2)
    assert bare()["open"]
    file = f"[Interface]\nPrivateKey = {ours[0]}\nAddress = 10.64.7.9/32\nDNS = 10.64.0.1\n[Peer]\nPublicKey = {theirs[1]}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 203.0.113.6:51820\n"
    home.api("POST", "/exits", {"name": "sweden", "file": file})
    home.api("PUT", "/sections/exits", [home.api("GET", "")["exits"][0] | {"who": ["@kid"]}])
    apply()
    time.sleep(2)
    bare()
    time.sleep(4)
    why = lambda: r.ssh("wg show; ip rule; ip -6 rule; ip route show table 501; nft list table inet lcc; ip netns exec isp1 wg show; logread | tail -20", check=False)     # noqa: E731
    assert who("k1") == "10.64.7.9", why()
    assert who("k3") == "10.91.0.2" and name("k1") and not name("k3"), why()
    assert who("k1", "[fd91::7]") == "no"
    assert r.ssh("ip netns exec k1 uclient-fetch -q -T 4 -O - http://10.77.20.32/", 20).strip() == "things"
    seen = bare()
    assert not (seen["six"] or seen["inside"] or seen["open"]) and seen["four"] <= 25, seen      # k3's one page
    # What is said about the internet holds there too.
    home.api("POST", "/who", {"do": "pause", "macs": [mac], "minutes": 5})
    assert who("k1") == "no" and who("k3") == "10.91.0.2"
    home.api("POST", "/who", {"do": "free", "macs": [mac]})
    assert who("k1") == "10.64.7.9"
    end = time.time() + 20
    while time.time() < end and not home.api("GET", "/live")["exits"]["sweden"]["up"]:
        time.sleep(1)
    assert home.api("GET", "/live")["exits"]["sweden"]["up"]
    # The provider is silent, then the tunnel is gone altogether.
    for down, up in ((f"ip netns exec isp1 wg set prov peer '{ours[1]}' remove", f"ip netns exec isp1 wg set prov peer '{ours[1]}' allowed-ips 10.64.7.9/32"), ("ifdown sweden", "ifup sweden")):
        r.ssh(down)
        time.sleep(1)
        bare()
        assert who("k1") == "no" and who("k1", "[fd91::7]") == "no" and not name("k1"), why()
        r.ssh("ip netns exec k1 ping -c 3 -W 1 203.0.113.7", check=False)
        assert not any((seen := bare()).values()), (down, seen)
        r.ssh(up)
        end = time.time() + 30
        while time.time() < end and who("k1") != "10.64.7.9":
            time.sleep(1)
        assert who("k1") == "10.64.7.9" and name("k1"), why()
    # A firewall that starts anew forgets nobody.
    r.ssh("/etc/init.d/firewall restart 2>/dev/null; sleep 2")
    assert who("k1") == "10.64.7.9" and who("k3") == "10.91.0.2"
    assert not any(x["write"] for x in home.apply()["result"].values())
    assert ours[0] not in r.ssh("logread")
    home.api("PUT", "/sections/exits", [])
    apply()
    assert who("k1") == "10.91.0.2" and "mark" not in r.ssh("nft list table inet lcc; ip rule")


# --- the broker is away ----------------------------------------------------------------

LISTENS = """/etc/init.d/lcc-bridge restart
for i in $(seq 40); do logread | awk '/lcc-bridge: started/ {n=0} /lcc-bridge: watching/ {n++} END {exit n < 5}' && { echo $i; exit; }; sleep 1; done
echo 99"""


def test_our_listener_does_not_wait_for_the_broker(home):
    """It has a say when somebody joins, so it has to be there at once. What it
    had to report follows when the broker is back."""
    broker = vm.Broker()
    try:
        ha = home.api("GET", "")["integrations"]
        home.api("PUT", "/sections/integrations", ha | {"homeassistant": ha["homeassistant"] | {"mqtt_port": broker.port}})
        home.change(gw={"mqtt_broker": f"{vm.WAN}.2"})
        assert home.apply()["state"] == "ok"
        home.router.ssh("nft insert rule inet fw4 output tcp dport %d counter drop comment lab" % broker.port)
        assert int(home.router.ssh(LISTENS, 90)) < 15
        home.router.stay()
        assert home.probe() == FINE, home.router.why
        broker.got.clear()
        home.router.ssh("nft delete rule inet fw4 output handle $(nft -a list chain inet fw4 output | sed -n 's/.*comment \"lab\" # handle //p')")
        end = time.time() + 60
        me = lambda: json.loads(broker.got.get("demo/gw/client/020000000077") or "{}")   # noqa: E731
        while time.time() < end and (me().get("state") != "home" or "demo/gw/status" not in broker.got):
            time.sleep(1)
        assert me().get("state") == "home" and broker.got.get("demo/gw/status") == "online", (broker.got, home.router.ssh("logread -e lcc-bridge | tail -20"))
        # Asking to come in is not being in: with a wrong password nobody is told as home.
        # First what there still is to say about the visitor before.
        had = -1
        while had != len(broker.order):
            had = len(broker.order)
            time.sleep(6)
        broker.got.clear()
        assert home.probe(key="not-the-password", how="psk")["join"] is False and "WRONG_KEY" in home.router.why, home.router.why
        time.sleep(4)
        assert not [t for t in broker.got if t.startswith(("demo/gw/client/", "demo/gw/event/"))], broker.got
        assert home.probe() == FINE and json.loads(broker.got["demo/gw/event/connect"])["net"] == "lan", broker.got
    finally:
        broker.close()


def test_who_listens_for_commands_ends_with_the_service(home):
    """One that stayed behind did everything a second time, and with every restart there was one more."""
    broker, r = vm.Broker(), home.router
    count = lambda: r.ssh("pidof mosquitto_sub | wc -w").strip()       # noqa: E731

    def wait(what, want):
        end = time.time() + 20
        while (got := what()) != want and time.time() < end:
            time.sleep(1)
        assert got == want, (got, r.ssh("ps w | grep -E '[m]osquitto|[l]cc-command'; logread | tail -20", check=False))
    try:
        ha = home.api("GET", "")["integrations"]
        home.api("PUT", "/sections/integrations", ha | {"homeassistant": ha["homeassistant"] | {"mqtt_port": broker.port}})
        home.change(gw={"mqtt_broker": f"{vm.WAN}.2"})
        assert home.apply()["state"] == "ok"
        wait(count, "1")
        r.ssh("XDG_CONFIG_HOME=/etc/lcc/mqtt mosquitto_sub -q 1 -v -t demo/gw/set/block/+ --will-topic demo/gw/commands --will-payload offline --will-retain >/dev/null 2>&1 </dev/null &")
        wait(count, "2")                                   # left by a version before this
        for _ in range(3):
            r.ssh("/etc/init.d/lcc-bridge restart; sleep 2")
        wait(count, "1")
        broker.send("demo/gw/set/block/020000000099", "ON")
        wait(lambda: r.ssh("grep -c 02:00:00:00:00:99 /etc/lcc/blocked-macs", check=False).strip(), "1")
        wait(lambda: broker.got.get("demo/gw/state/block/020000000099"), "ON")
        r.ssh("/etc/init.d/lcc-bridge stop")
        wait(count, "0")
        assert r.ssh("ls /var/run/ | grep -c lcc-command", check=False).strip() == "0"
    finally:
        broker.close()


# --- storage ------------------------------------------------------------------------------

@once
def full(home):
    home.router.ssh("dd if=/dev/zero of=/root/fill bs=4k 2>/dev/null; sync; df -k / | tail -1", 90, check=False)
    was, boot = home.files(), home.router.boot_id()
    # The controller may send a list of logins at any time.
    assert "done" not in home.router.ssh("yes '# nobody' | head -c 20000 | /etc/lcc/credentials.sh take", 60, check=False)
    home.change(gw={"files": [{"path": f"/etc/lab-{n}", "content": f"{n}\n" * 4000} for n in "abc"]}, tablet=TABLET)
    j = home.apply()
    home.router.settled()
    return {"job": j["state"], "log": j["log"][-900:], "differs": differs(was, home.files()), "restarted": home.router.boot_id() != boot, "probe": home.probe()}


@pytest.mark.xdist_group("full")
def test_a_full_router_is_noticed_before_anything_is_written(full):
    assert full["job"] == "failed" and "Not enough storage" in full["log"]
    assert not full["restarted"] and full["differs"] == [], full


@pytest.mark.xdist_group("full")
def test_a_full_router_keeps_its_network(full):
    assert full["probe"] == FINE, full


# --- the clock --------------------------------------------------------------------------------

def test_a_clock_that_starts_wrong(home):
    r = home.router
    r.cable(False)
    r.ssh("/etc/init.d/sysntpd stop; /etc/init.d/sysfixtime disable 2>/dev/null; date -s '2020-01-01 00:00:00'; for s in dnsmasq wpad usteer lcc-bridge; do /etc/init.d/$s restart; done; wifi", 90, check=False)
    time.sleep(3)
    r.settled()
    assert "2020" in r.ssh("date")
    assert home.probe() == FINE | {"internet": False}, r.why
    # And when somebody sets it, years at once: every lease is over that moment.
    r.stay()
    r.ssh(f"date -s @{int(time.time())}", check=False)
    assert home.probe() == FINE | {"internet": False}, r.why


# --- the router is gone ------------------------------------------------------------------------

def test_a_router_without_power(home):
    end = time.time() + 40
    while not home.api("GET", "/live")["devices"]["gw"].get("reachable") and time.time() < end:
        time.sleep(1)
    assert home.api("GET", "/live")["devices"]["gw"]["reachable"]
    home.router.proc.kill()
    t = time.time()
    slowest = 0.0
    while home.api("GET", "/live")["devices"]["gw"].get("reachable"):
        assert time.time() - t < 45, "still said to be there"
        for page in ("", "/status", "/pending"):
            a = time.time()
            home.api("GET", page)
            slowest = max(slowest, time.time() - a)
        time.sleep(1)
    assert slowest < 3
    home.change(tablet=TABLET)
    t = time.time()
    j = home.apply()
    assert j["state"] == "failed" and time.time() - t < 60, j


def test_wifi_hours_wait_for_a_clock_that_is_set(home):
    r = home.router
    # It woke with the clock of the day it was put to sleep on.
    now = int(r.ssh(f"rm -f /var/run/lcc-clock; date -s @{int(time.time())} > /dev/null; date +%-H"))
    main = next(w for w in home.api("GET", "")["wifi"]["wlans"] if w["id"] == "main")
    hours = [{"start": f"{(now - 2) % 24:02}:00", "stop": f"{(now + 3) % 24:02}:00"}]
    home.api("PUT", "/wlans/main", {k: v for k, v in (main | {"hours": hours}).items() if k != "id"})
    j = home.apply()
    if j["state"] != "ok" or not home.probe()["join"]:
        raise RuntimeError("it has to be on now: " + j["log"][-600:])
    # After a power cut: any time of day, and nobody there who knows better.
    wrong = f"/etc/init.d/sysntpd stop; rm -f /var/run/lcc-clock; date -s '2020-01-01 {(now + 12) % 24:02}:00:00'"
    r.cable(False)
    home.kill()
    r.ssh(f"{wrong}; /etc/init.d/lcc-hours restart", check=False)
    time.sleep(12)
    assert home.probe()["join"], r.why
    off = "uci -q get wireless.wifi_main_2g.disabled || echo 0"
    assert r.ssh(off).strip() == "0"
    r.ssh("ACTION=stratum stratum=3 sh /etc/hotplug.d/ntp/90-lcc-clock", check=False)      # a time server says it is
    assert r.ssh(off).strip() == "1"
    # The controller knows the time as well.
    r.ssh(wrong, check=False)
    home.serve()
    end = time.time() + 60
    while "2020" in r.ssh("date") and time.time() < end:
        time.sleep(2)
    assert "2020" not in r.ssh("date")
    end = time.time() + 75
    while r.ssh(off).strip() == "1" and time.time() < end:
        time.sleep(3)
    assert r.ssh(off).strip() == "0"


@pytest.mark.parametrize("which", ["devices", "users"])
def test_logins_of_ones_own(home, which):
    """A password, a user and a certificate, each only for one person: they let
    in, into the network they were given, also without the controller and with
    the clock a router has after a power cut, not while paused, and not any more
    once revoked."""
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, pkcs12
    r = home.router
    new = lambda **k: home.api("POST", "/credentials", k)  # noqa: E731
    phone = new(kind="password", name="Guest phone", wlan="visitors")
    user = new(kind="login", name="anna")
    thing = new(kind="login", name="heater", network="things")
    cert = new(kind="certificate", name="laptop")
    assert not any(x["failed"] for x in (phone, user, thing, cert)), (phone["failed"], user["failed"])
    key, crt, _ = pkcs12.load_key_and_certificates(base64.b64decode(cert["p12"]), cert["password"].encode())
    for name, text in (("ca", cert["ca"]), ("crt", crt.public_bytes(Encoding.PEM).decode()), ("key", key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode())):
        r.ssh(f"cat > /tmp/lab.{name}", given=text)
    office = lambda how, key, net=vm.LAN: dict(ssid="Demo-Office", key=key, how=how, net=net)  # noqa: E731
    heater = office("peap", f"heater:{thing['password']}", "10.77.20")
    # Who, and whether the network they get into may reach the router.
    who = {"devices": [(dict(ssid="Demo-Visitors", key=phone["password"], how="psk", net="10.77.30"), False), (office("tls", "laptop"), True)],
           "users": [(office("peap", f"anna:{user['password']}"), True), (heater, False)]}[which]

    def all_in(when):
        for x, router in who:
            got = home.probe(**x)
            assert got["join"] and got["dhcp"] and got["router"] == router, (when, x["ssid"], x["how"], got, r.why)
    all_in("at first")
    if which == "users":
        assert not home.probe(**office("peap", "anna:not-the-password"))["join"]
    home.kill()
    r.cable(False)
    r.ssh("/etc/init.d/sysntpd stop; date -s @$(find /etc -type f -exec date -r {} +%s \\; | sort -n | tail -1); for s in radiusd dnsmasq; do /etc/init.d/$s restart; done; sleep 3", check=False)
    all_in("after a power cut")
    home.serve()
    turn = lambda paused: [home.api("PATCH", f"/credentials/{x['id']}", {"paused": paused})["failed"] for x in (phone, user, cert)]     # noqa: E731
    assert not any(turn(True))
    time.sleep(5)
    for x, _ in who:
        if x is not heater:
            assert not home.probe(**x)["join"], ("paused", x["ssid"], x["how"])
    assert not any(turn(False))
    time.sleep(5)
    all_in("resumed, with what they had")
    for x in (phone, user, cert):
        assert not home.api("DELETE", f"/credentials/{x['id']}")["failed"]
    time.sleep(5)
    for x, _ in who:
        if x is not heater:
            assert not home.probe(**x)["join"], (x["ssid"], x["how"])
    # Refused because of who they are, and nobody else.
    assert home.probe(**heater)["join"], r.why


def test_a_second_controller_takes_over(home):
    """Two programs, one router. The first dies a moment after it handed out a
    password that the second has not heard of, and comes back when nobody can
    tell it that it is not the first any more."""
    r, word = home.router, "long-enough-password"
    home.kill()
    (home.tmp / "vault").write_text("the vault password\n")
    a, b = vm.free_port(), vm.free_port()
    make = lambda sites, data, port, other: subprocess.Popen(          # noqa: E731
        [sys.executable, "-m", "lcc.cli", "--vault-password-file", str(home.tmp / "vault"), "serve", str(sites), "--data", str(data), "--listen", f"127.0.0.1:{port}",
         "--partner", f"http://127.0.0.1:{other}", "--ssh-key", str(vm.KEY), *(f"--ssh-arg={x}" for x in home.ssh), "--monitor-interval", "5"],
        stdout=open(home.tmp / "two.log", "a"), stderr=subprocess.STDOUT, start_new_session=True)
    subprocess.run([sys.executable, "-m", "lcc.cli", "user", "add", str(home.tmp / "sites"), "root", "--role", "everything", "--password-stdin", "--data", str(home.tmp / "data")],
                   input=word, text=True, check=True)
    (home.tmp / "sites2").mkdir()
    log = lambda: (home.tmp / "two.log").read_text()[-1500:]              # noqa: E731

    def until(what, seconds=60):
        end = time.time() + seconds
        while time.time() < end:
            try:
                if got := what():
                    return got
            except (OSError, AssertionError, KeyError):
                pass
            time.sleep(0.5)
        raise AssertionError(log())

    def on(port):
        home.port, home.token = port, None
        until(lambda: home.api("POST", "login", {"name": "root", "password": word}, full=True).get("token"))
        home.token = home.api("POST", "login", {"name": "root", "password": word}, full=True)["token"]
    procs = [make(home.tmp / "sites", home.tmp / "data", a, b)]
    try:
        on(a)
        old = home.api("POST", "/credentials", {"kind": "password", "name": "Old phone", "wlan": "visitors"})
        procs.append(make(home.tmp / "sites2", home.tmp / "data2", b, a))
        have = home.tmp / "data2/copy/parts.json"
        until(lambda: have.exists() and "lab.db" in have.read_text())
        until(lambda: (s := home.api("GET", "second", full=True))["seen"] and not s["problems"])
        os.killpg(procs[1].pid, signal.SIGSTOP)                            # it does not hear of the next one
        new = home.api("POST", "/credentials", {"kind": "password", "name": "New phone", "wlan": "visitors"})
        assert not new["failed"] and not home.api("DELETE", f"/credentials/{old['id']}")["failed"]
        os.killpg(procs[0].pid, signal.SIGKILL)
        procs[0].wait()
        os.killpg(procs[1].pid, signal.SIGCONT)
        lists = r.ssh("cat /etc/lcc/credentials")
        home.port, home.token = b, None
        take = lambda **k: home.api("POST", "second/take", {"name": "root", "password": word} | k, full=True)      # noqa: E731
        assert "does not answer" in until(take)["silent"]
        assert take(sure=True)["ok"]
        on(b)
        until(lambda: r.ssh("cat /etc/lcc/turn").startswith("2 "))
        got = until(lambda: [c for c in home.api("GET", "/credentials") if c["name"].startswith("Unknown")])
        assert [c["id"] for c in got] == [new["id"]]
        visitor = lambda key: home.probe(ssid="Demo-Visitors", key=key, how="psk", net="10.77.30")["join"]           # noqa: E731
        assert visitor(new["password"]) and not visitor(old["password"])
        # An apply goes through, and leaves the turn where it is.
        home.change(tablet=TABLET)
        j = home.apply()
        assert j["state"] == "ok", j["log"][-800:]
        assert r.ssh("cat /etc/lcc/turn").startswith("2 ")
        lists = r.ssh("cat /etc/lcc/credentials /etc/config/dhcp")
        # The one from before is back, and the line between the two is cut.
        procs.append(make(home.tmp / "sites", home.tmp / "data", a, vm.free_port()))
        standing = home.tmp / "data/standing.json"
        until(lambda: '"second"' in standing.read_text())
        home.port, home.token = a, None
        until(lambda: home.api("GET", "second", full=True)["role"] == "second")
        assert r.ssh("cat /etc/lcc/credentials /etc/config/dhcp") == lists and visitor(new["password"])
    finally:
        for p in procs:
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGCONT)
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()


def test_the_radius_server_waits_for_its_certificate(home):
    """It comes from the controller, so a router that starts before that has none."""
    ssh, pem = home.router.ssh, "/etc/lcc/radius/server.pem"
    end = time.time() + 40
    while not ssh(f"[ -s {pem} ] && pidof radiusd", check=False).strip() and time.time() < end:
        time.sleep(1)
    assert ssh("pidof radiusd", check=False).strip()
    known = lambda: "command" in ssh("ubus call service list '{\"name\": \"radiusd\"}'")  # noqa: E731
    assert known()
    ssh(f"mv {pem} /tmp/pem; /etc/init.d/radiusd restart; sleep 2")
    assert not known() and not ssh("pidof radiusd", check=False).strip()
    ssh(f"mv /tmp/pem {pem}; /etc/init.d/radiusd restart; sleep 3")
    assert known() and ssh("pidof radiusd", check=False).strip()


def test_a_router_that_was_replaced(tmp_path):
    """The controller remembers who answers, as the add-on does."""
    args = [a for a in vm.SSH_ARGS if "HostKey" not in a and "KnownHosts" not in a]
    h = Home(tmp_path, ssh=[f"-oUserKnownHostsFile={tmp_path / 'known'}", "-oStrictHostKeyChecking=accept-new", *args])
    try:
        def gw():
            return h.api("GET", "/live")["devices"]["gw"]
        end = time.time() + 40
        while not gw().get("reachable") and time.time() < end:
            time.sleep(1)
        assert gw()["reachable"]
        h.router.ssh("rm /etc/dropbear/dropbear_*_host_key; /etc/init.d/dropbear restart; sleep 3; killall -q dropbear; sleep 1; /etc/init.d/dropbear start", check=False)
        end = time.time() + 60
        while "another device answers" not in (gw().get("error") or "") and time.time() < end:     # first it only breaks off
            time.sleep(1)
        if gw()["reachable"]:
            raise RuntimeError("the lab replaced nothing, so this test says nothing")
        assert "another device answers" in gw()["error"], gw()["error"]
        j = h.apply()
        assert j["state"] == "failed" and "another device answers" in j["error"], j
        h.api("POST", "/devices/gw/trust", {})
        end = time.time() + 40
        while not gw().get("reachable") and time.time() < end:
            time.sleep(1)
        assert gw()["reachable"], gw()
    finally:
        h.close()


# --- new firmware --------------------------------------------------------------------------

# In place of the one that asks OpenWrt's server for an image: ours is there
# already. Checking and writing it is the system's own work.
OWUT = r"""#!/bin/sh
case "$1" in
check) echo "Version-from   $(cat /tmp/from) r1"; echo "Version-to     25.12.%s r2"; echo "It is safe to proceed with an upgrade" ;;
download) [ -s /tmp/firmware.bin ] ;;
verify) sysupgrade -T /tmp/firmware.bin ;;
install) if [ -e /tmp/refuse ]; then echo "ERROR: there is no room for it"; exit 1; fi; sysupgrade /tmp/firmware.bin ;;
esac
"""


def firmware(h, image, now, new) -> dict:
    h.router.ssh(f"cat > /usr/bin/owut; chmod +x /usr/bin/owut; echo {now} > /tmp/from", given=OWUT % new)
    if image:
        h.router.put(image, "/tmp/firmware.bin")
    else:
        h.router.ssh("echo x > /tmp/firmware.bin; touch /tmp/refuse; sed -i 's/sysupgrade -T.*/true ;;/' /usr/bin/owut")
    return h.ended(h.api("POST", "/firmware", {"devices": ["gw"]})["id"], 900)


@pytest.fixture(scope="module")
def newer(tmp_path_factory):
    """The router as it is, as an image of the next version."""
    d = tmp_path_factory.mktemp("newer")
    r = vm.running(vm.CACHE / "running" / f"{os.getpid()}-newer")
    try:
        r.image(d / "new.gz", "25.12.8")
    finally:
        r.close()
    return d / "new.gz"


@pytest.mark.xdist_group("firmware")
def test_new_firmware_keeps_everything(home, newer):
    home.change(tablet=TABLET)
    assert home.apply()["state"] == "ok"
    j = firmware(home, newer, "25.12.7", 8)
    assert j["state"] == "ok" and j["result"]["gw"]["to"] == "25.12.8", (j["error"], j["log"][-2500:])
    home.router.settled()
    now, want = home.files(), home.wanted()
    assert [f for f in want if now.get(f) != want[f]] == []
    assert home.probe() == FINE, home.router.why
    j = home.apply()
    assert j["state"] == "ok" and not j["result"]["gw"]["write"], j["log"][-1500:]


@pytest.mark.xdist_group("firmware")
def test_new_firmware_without_our_packages_is_noticed(home, tmp_path):
    """As if somebody had written OpenWrt's plain image. The next apply puts it right."""
    import gzip
    with open(vm.CACHE / vm.IMAGE, "rb") as a, gzip.open(tmp_path / "plain.gz", "wb", 1) as b:
        shutil.copyfileobj(a, b)
    j = firmware(home, tmp_path / "plain.gz", "25.12.6", 7)
    assert j["state"] == "failed" and "not everything came back" in j["error"] and "usteer" in j["error"], (j["error"], j["log"][-2500:])
    assert "usteer" not in home.packages()
    j = home.apply()
    assert j["state"] == "ok" and "usteer" in home.packages(), j["log"][-2500:]


@pytest.mark.xdist_group("firmware")
def test_firmware_that_is_refused_changes_nothing(home):
    was, t = home.router.boot_id(), time.time()
    j = firmware(home, None, "25.12.7", 8)
    assert j["state"] == "failed" and "would not write it: there is no room for it" in j["error"], (j["error"], j["log"][-2500:])
    assert time.time() - t < 120 and home.router.boot_id() == was and home.probe() == FINE


# --- an access point beside the router ----------------------------------------------------------

def second(home):
    """An access point is added, and cuts itself off."""
    out = {"alone": home.probe()}
    home.add_access_point()
    out["added"] = home.apply()
    home.ap.wait()
    in_there = lambda **who: home.ap.probe(home.net.url, **who)   # noqa: E731
    out["main"], out["things"], out["why"] = in_there(), in_there(**THINGS), home.ap.why
    # It takes in nobody any more, the controller neither.
    boot = home.ap.boot_id()
    device = {k: v for k, v in vm.ap_device(home.router.ap_port).items() if k != "name"}
    home.api("PUT", "/devices/ap", device | {"files": [nft("input priority -10; policy accept;\n\ttcp dport 22 drop")]})
    out["cut"] = home.apply()
    home.ap.rebooted(boot, DEADMAN + 200)
    out["after cut"] = in_there()
    return out


second = once(second, ap=True)


def beside_it(home):
    """The router goes back, and restarts under an access point; then both change."""
    out = {}
    home.add_access_point()
    assert (j := home.apply())["state"] == "ok", j["log"][-3000:]
    home.ap.wait()
    main = next(w for w in home.api("GET", "")["wifi"]["wlans"] if w["id"] == "main")
    in_there = lambda: home.ap.probe(home.net.url)   # noqa: E731
    # What the router does not take, the access point does not even see.
    was = home.ap.ssh("sha256sum /etc/config/wireless")
    boot = home.router.boot_id()
    home.api("PUT", "/wlans/main", {k: v for k, v in (main | {"isolate": True}).items() if k != "id"})
    home.change(gw=BREAKS["dns"])
    out["refused"], out["ap touched"] = home.apply(), home.ap.ssh("sha256sum /etc/config/wireless") != was
    home.router.rebooted(boot, DEADMAN + 200)
    home.router.settled()
    out["after router"] = in_there()
    # And one that both take.
    home.change(gw={"extra": {}})
    out["both"] = home.apply()
    out["same"] = home.ap.ssh("uci get wireless.wifi_main_2g.isolate").strip()
    out["last"] = in_there()
    return out


beside_it = once(beside_it, ap=True)


@pytest.mark.xdist_group("ap")
def test_an_access_point_is_added(second):
    j = second["added"]
    assert j["state"] == "ok" and second["alone"] == FINE, (j["error"], j["log"][-3000:])
    assert second["main"] == FINE and second["things"] == THINGS_MAY, second["why"]


@pytest.mark.xdist_group("ap")
def test_an_access_point_that_cuts_itself_off_comes_back(second):
    j = second["cut"]
    assert j["state"] == "failed" and "ap" in j["error"] and second["after cut"] == FINE, (j["error"], j["log"][-3000:])


@pytest.mark.xdist_group("ap2")
def test_an_access_point_waits_for_the_router(beside_it):
    j = beside_it["refused"]
    assert j["state"] == "failed" and "Not touched" in j["log"] and not beside_it["ap touched"], (j["error"], j["log"][-3000:])
    assert beside_it["after router"] == FINE


@pytest.mark.xdist_group("ap2")
def test_a_wifi_change_reaches_both(beside_it):
    j = beside_it["both"]
    assert j["state"] == "ok" and beside_it["same"] == "1" and beside_it["last"] == FINE, (j["error"], j["log"][-3000:])


def behind_a_switch(home):
    """Router, switch, access point, one behind the other, all in one apply."""
    out = {}
    home.add_switch()
    home.add_access_point()
    out["added"] = home.apply()
    home.sw.wait()
    home.ap.wait()
    out["main"], out["things"], out["why"] = home.ap.probe(home.net.url), home.ap.probe(home.net.url, **THINGS), home.ap.why
    out["packages"] = home.sw.ssh("apk info").split()
    out["on it"] = home.sw.ssh("ls /etc/config /etc/lcc; ls /sys/class/net; lcc-apply status")
    end = time.time() + 40
    while (up := {n: d.get("uplink") for n, d in home.api("GET", "/live?now=1")["devices"].items()}) != UP and time.time() < end:
        time.sleep(2)
    out["uplinks"] = up
    out["again"] = home.apply()
    # It takes in nobody any more, the controller neither: it goes back, and the one behind it is still there.
    boot = home.sw.boot_id()
    device = {k: v for k, v in vm.switch_device(home.sw.port).items() if k != "name"}
    home.api("PUT", "/devices/sw", device | {"files": [nft("input priority -10; policy accept;\n\ttcp dport 22 drop")]})
    out["cut"] = home.apply()
    home.sw.rebooted(boot, DEADMAN + 200)
    out["after cut"] = home.ap.probe(home.net.url)
    return out


UP = {"gw": None, "sw": {"device": "gw", "port": "eth2"}, "ap": {"device": "sw", "port": "eth1"}}
behind_a_switch = once(behind_a_switch, ap=True, sw=True)


@pytest.mark.xdist_group("switch")
def test_a_switch_and_what_is_behind_it(behind_a_switch):
    b = behind_a_switch
    assert b["added"]["state"] == "ok", (b["added"]["error"], b["added"]["log"][-3000:])
    assert b["main"] == FINE and b["things"] == THINGS_MAY, b["why"]
    assert b["uplinks"] == UP
    assert b["again"]["state"] == "ok" and not any(r["write"] for r in b["again"]["result"].values())


@pytest.mark.xdist_group("switch")
def test_what_a_switch_has_and_has_not(behind_a_switch):
    here = behind_a_switch["on it"]
    assert "ucode-mod-rtnl" in behind_a_switch["packages"] and not {"mosquitto-client-nossl", "hostapd-utils", "dnsmasq"} & set(behind_a_switch["packages"])
    assert "mqtt" not in here and "bridge.json" not in here
    assert "br-lan.10" in here and "br-lan.20" not in here
    assert "now things dhcp ok" in here and "visitors" not in here


@pytest.mark.xdist_group("switch")
def test_a_switch_that_cuts_itself_off_comes_back(behind_a_switch):
    j = behind_a_switch["cut"]
    assert j["state"] == "failed" and "sw" in j["error"] and behind_a_switch["after cut"] == FINE, (j["error"], j["log"][-3000:])


def without_the_router(home):
    """The router goes off, and later on again. Its access point is the router until then."""
    out = {}
    home.add_access_point()
    dev = next(d for d in home.api("GET", "")["devices"] if d["name"] == "ap")
    home.api("PUT", "/devices/ap", {k: v for k, v in dev.items() if k != "name"} | {
        "ports": dev["ports"] | {"eth2": "lan"},
        # QEMU gives out addresses on every cable it has, and nobody asked it to.
        "files": [{"path": "/etc/nftables.d/50-lab.nft", "content": "chain lab {\n\ttype filter hook ingress device \"eth2\" priority 0; policy accept;\n\tudp sport 67 drop\n}\n"}],
        "connect": {"host": "127.0.0.1", "port": home.router.ap_port}, "stands_in": {"port": "eth1"}})
    out["added"] = home.apply()
    assert out["added"]["state"] == "ok", out["added"]["log"][-3000:]
    ap = home.ap
    ap.port = ap.side_port
    ap.wait()
    # From here on we and the controller get to it past the router.
    dev = next(d for d in home.api("GET", "")["devices"] if d["name"] == "ap")
    home.api("PUT", "/devices/ap", {k: v for k, v in dev.items() if k != "name"} | {"connect": {"host": "127.0.0.1", "port": ap.side_port}})
    state = "ls /etc/rc.d | sha256sum; sha256sum /etc/config/*; ip -o -4 addr show | awk '$2 ~ /br-lan/ {print $2, $4}' | sort; pidof dnsmasq >/dev/null && echo names; nft list tables | sort"
    out["before"], out["as ap"] = ap.ssh(state), ap.probe(home.net.url)

    def until(what, seconds):
        t = time.time()
        while time.time() < t + seconds:
            try:
                if (home.api("GET", "/live").get("standing") == "ap") == what and ("yes" in ap.ssh("[ -e /var/run/lcc-stands-in ] && echo yes; true")) == what:
                    return time.time() - t
            except (RuntimeError, subprocess.TimeoutExpired):
                pass
            time.sleep(1)
        raise AssertionError(f"after {seconds} s still not {what}: " + ap.ssh("logread | tail -n 60", check=False)[-5000:])
    # The router still answers at the modem: then only the cable between the two is out.
    out["at the modem"] = home.router.ssh("ip -4 addr show dev eth1")
    ap.ssh("ip netns add m; ip link add o type veth peer name i netns m; ip netns exec m ip addr add 169.254.253.5/30 dev i; ip netns exec m ip link set i up; ip link set o up; cp /etc/lcc/spare/line /tmp/line; echo o > /etc/lcc/spare/line")
    home.router.monitor("stop")
    time.sleep(45)
    out["not taken"] = ap.ssh("ls /var/run/lcc-stands-in 2>/dev/null; logread | grep lcc-stand", check=False)
    ap.ssh("cp /tmp/line /etc/lcc/spare/line; ip netns del m; ip link del o 2>/dev/null; true")
    out["took"] = until(True, 90)
    out["as router"], out["why"] = ap.probe(home.net.url), ap.why
    out["things"] = ap.probe(home.net.url, **THINGS)
    out["devices"] = home.api("GET", "/live")["devices"]
    # What is on its disk stays the access point's: after a restart it begins as one.
    out["disk"] = ap.ssh("mkdir -p /tmp/d; mount --bind / /tmp/d; grep -c 169.254.253.2 /tmp/d/etc/config/network; grep -c \"proto 'dhcp'\" /tmp/d/etc/config/network; umount /tmp/d", check=False).split()
    # On again, as after a power cut.
    home.router.monitor("system_reset")
    home.router.monitor("cont")
    home.router.wait()
    out["gave"] = until(False, 120)
    home.router.settled()
    time.sleep(15)
    out["after"], out["ap again"], out["router again"] = ap.ssh(state), ap.probe(home.net.url), home.probe()
    out["log"] = ap.ssh("logread | grep lcc-stand")
    out["applied"] = home.apply()
    return out


without_the_router = once(without_the_router, ap=True, spare=True)


def in_the_middle(home):
    """The router takes a change back by restarting, and is gone for that long."""
    out = {}
    home.add_access_point()
    dev = next(d for d in home.api("GET", "")["devices"] if d["name"] == "ap")
    home.api("PUT", "/devices/ap", {k: v for k, v in dev.items() if k != "name"} | {
        "connect": {"host": "127.0.0.1", "port": home.router.ap_port}, "stands_in": {"port": "eth1"}})
    out["added"] = home.apply()
    home.ap.wait()
    boot = home.router.boot_id()
    home.change(gw=BREAKS["dns"])
    out["refused"] = home.apply()
    home.router.rebooted(boot, DEADMAN + 200)
    home.router.settled()
    home.ap.wait()
    time.sleep(10)
    out["log"] = home.ap.ssh("logread | grep lcc-stand", check=False)
    out["ap"], out["router"], out["standing"] = home.ap.probe(home.net.url), home.probe(), home.api("GET", "/live").get("standing")
    home.change(gw={"extra": {}})
    out["then"] = home.apply()
    return out


in_the_middle = once(in_the_middle, ap=True, spare=True)


@pytest.mark.xdist_group("spare2")
def test_the_router_restarts_in_the_middle_of_a_change(in_the_middle):
    m = in_the_middle
    assert m["added"]["state"] == "ok" and m["refused"]["state"] == "failed", (m["added"]["log"][-2000:], m["refused"]["log"][-3000:])
    assert m["ap"] == FINE and m["router"] == FINE and not m["standing"], m["log"]
    assert m["then"]["state"] == "ok", m["then"]["log"][-3000:]


@pytest.mark.xdist_group("spare")
def test_an_access_point_takes_over_for_the_router(without_the_router):
    w = without_the_router
    assert "169.254.253.5/30" in w["at the modem"] and "Not taking over" in w["not taken"] and "/var/run" not in w["not taken"], w["not taken"]
    assert w["added"]["state"] == "ok" and w["as ap"] == FINE, (w["added"]["error"], w["added"]["log"][-3000:])
    assert w["took"] < 80 and w["as router"] == FINE and w["things"] == THINGS_MAY, (w["took"], w["why"])
    assert w["disk"] == ["1", "0"], w["disk"]
    assert w["devices"]["ap"]["reachable"] and not w["devices"]["gw"]["reachable"], w["devices"]


@pytest.mark.xdist_group("spare")
def test_and_gives_back(without_the_router):
    w = without_the_router
    assert w["after"] == w["before"] and w["ap again"] == FINE and w["router again"] == FINE, w["log"]
    assert w["applied"]["state"] == "ok", w["applied"]["log"][-3000:]


# --- what can be switched on --------------------------------------------------------------------

# The tunnel ends in a place of its own, so that nothing but it leads home.
DIAL = """cat > /tmp/wg.conf; ip netns add v 2>/dev/null; ip link del wgv 2>/dev/null; ip netns exec v ip link del wgv 2>/dev/null
modprobe wireguard; ip link add wgv type wireguard; grep -vE '^(Address|DNS)' /tmp/wg.conf > /tmp/wg.set; wg setconf wgv /tmp/wg.set
ip link set wgv netns v; in_v() { ip netns exec v "$@"; }
in_v ip addr add $(sed -n 's/^Address = //p' /tmp/wg.conf) dev wgv; in_v ip link set wgv up; in_v ip route add default dev wgv
say() { w=$1; shift; if "$@" >/dev/null 2>&1; then echo "$w ok"; else echo "$w no"; fi; }
say router in_v ping -c 5 -W 2 %(home)s.1
say dns in_v nslookup demo-gw.lan $(sed -n 's/^DNS = \\([0-9.]*\\).*/\\1/p' /tmp/wg.conf)
say internet in_v uclient-fetch -q -T 6 -O /dev/null %(url)s"""
SEEN = """nft list ruleset | grep -q '203.0.113.0' && echo attackers; tc qdisc show dev eth1 | grep -qE 'cake|fq_codel.*(limit 1001|target)' && [ -d /sys/class/net/ifb4eth1 ] && echo sqm
pidof avahi-daemon >/dev/null && echo mdns; ip link show vpn >/dev/null 2>&1 && echo vpn
nslookup ads.example 127.0.0.1 2>&1 | grep -qE 'Address.*0\\.0\\.0\\.0|NXDOMAIN' && nslookup -type=a ads.example 127.0.0.1 2>&1 | grep -q 'can.t find\\|NXDOMAIN\\|0.0.0.0' && [ -s "$(uci -q get dhcp.@dnsmasq[0].serversfile)" ] && echo ads"""


# What helps with encrypted DNS hangs: the package's own `restart` leaves it as it is, ours does not.
HANGS = """/etc/init.d/lcc-asks stop; sleep 1
now() { pidof https-dns-proxy | tr ' ' '\\n' | sort | tr '\\n' ' '; }
found() { nslookup -type=ns -timeout=3 -retry=1 org 127.0.0.1 2>/dev/null | grep -q 'nameserver = '; }
for i in $(seq 20); do found && { echo found before; break; }; sleep 1; done
was=$(now); kill -STOP $was; found || echo hangs
/etc/init.d/https-dns-proxy restart >/dev/null 2>&1; sleep 2; found || echo restart does not help
EVERY=2 /etc/lcc/asks.sh & p=$!
for i in $(seq 45); do grep -q '"ok": true, "mended": 1' /var/run/lcc-asks && { echo mended; break; }; sleep 1; done
found && echo found after; [ "$(now)" != "$was" ] && echo others
kill $p; cat /var/run/lcc-asks; logread | grep 'lcc-asks'; /etc/init.d/lcc-asks start"""


def test_encrypted_dns_that_hangs(home):
    """The line answers, the helper does not: the router starts it again and has written down how it was."""
    home.api("PUT", "/sections/dns", (home.api("GET", "").get("dns") or {}) | {"https": ["https://dns.quad9.net/dns-query", "https://cloudflare-dns.com/dns-query"]})
    home.api("PUT", "/sections/alerts", {"probe": ["10.77.10.1"]})           # nobody outside answers a ping in here
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    said = home.router.ssh(HANGS, 150, check=False)
    lines = said.splitlines()
    assert {"found before", "hangs", "restart does not help", "mended", "found after", "others"} <= set(lines), said
    assert "the helper at port 5401 does not answer" in said and "State: T" in said, said


# The lists are two days old: fetched again, and left alone once they are new.
AGED = """/etc/init.d/lcc-lists running && echo runs
aged() { find /tmp/banIP-backup /var/run/adblock-fast -type f -exec touch -d "@$(($(date +%s) - 172800))" {} +; }
new() { find "$1" -type f -mmin -60 | head -n 1 | grep -q .; }
/etc/init.d/lcc-lists stop; aged; new /tmp/banIP-backup || echo aged
EVERY=2 /etc/lcc/lists.sh & p=$!
for i in $(seq 40); do new /tmp/banIP-backup && new /var/run/adblock-fast/dnsmasq.servers && break; sleep 1; done
new /tmp/banIP-backup && echo banip; new /var/run/adblock-fast/dnsmasq.servers && echo ads
sleep 12; kill $p; logread | grep -c "lcc-lists: fetches"
for i in $(seq 30); do grep -q '"active"' /var/run/banIP/banIP.runtime.json && break; sleep 1; done
/etc/init.d/lcc-lists start"""


# Three who stand at the door: one only looks, one tries twice, one three times.
KNOCK = r"""
say() { logger -p authpriv.info -t "dropbear[$1]" "$2"; }
for i in $(seq 30); do logread | grep -q 'start detached banIP log service' && break; sleep 1; done; sleep 2
for i in 1 2 3 4 5; do say $i "Exit before auth from <192.0.2.51:400$i>: Exited normally"; done
for i in 1 2; do say $i "Exit before auth from <192.0.2.52:400$i>: (user 'root', 0 fails): Disconnect received"; done
say 1 "Exit before auth from <192.0.2.53:4001>: (user 'root', 3 fails): Max auth tries reached"; say 2 "Login attempt for nonexistent user from 192.0.2.53:4002"
logger -t luci "failed login on / for root from 192.0.2.53"
for i in $(seq 15); do nft list set inet banIP blocklist.v4 | grep -q 2.53 && break; sleep 1; done
nft list set inet banIP blocklist.v4 | tr '\n' ' '; echo; logread | grep "add IP"; cat /etc/banip/banip.blocklist
"""


def everything_on(home):
    """All of it in one go, looked at, and switched off again."""
    out, phone = {}, None
    home.net.files |= {"/bad.txt": b"203.0.113.0/24\n", "/ads.txt": b"0.0.0.0 ads.example\n0.0.0.0 track.example\n"}
    feed = {"lab": {"url_4": home.net.url + "bad.txt", "rule": "feed 1", "chain": "in", "descr": "of the lab"}}
    try:
        gw = {"files": [{"path": "/etc/banip/banip.custom.feeds", "content": json.dumps(feed)}],
              "wan": {"port": "eth1", "sqm": {"enabled": True, "download_kbit": 95000, "upload_kbit": 38000, "overhead": 34}}}
        home.change(gw=gw)
        home.api("PUT", "/sections/threat_blocking", {"enabled": True, "feeds": ["lab"]})
        home.api("PUT", "/sections/ad_blocking", {"enabled": True, "lists": [home.net.url + "ads.txt"]})
        home.api("POST", "/vpn", {"endpoint": f"{vm.LAN}.1", "port": 51820})
        conf = home.api("POST", "/vpn/peers", {"name": "Phone"})["config"].replace(":51820", f":{home.router.vpn_port}")
        out["on"] = home.apply()
        phone = vm.away(vm.CACHE / "running" / f"{os.getpid()}-phone", vm.free_port())
        dial = DIAL % {"home": vm.LAN, "url": home.net.url}
        end = time.time() + 90             # the lists are fetched after the apply
        while time.time() < end and len(seen := set(home.router.ssh(SEEN, check=False).split())) < 5:
            time.sleep(3)
        out["seen on"], out["probe on"] = seen, home.probe()
        out["fetched"] = home.router.ssh(AGED, 120, check=False)
        out["knocked"] = home.router.ssh(KNOCK, 60, check=False)
        out["dialled"] = dict(x.split() for x in phone.ssh(dial, 90, given=conf).splitlines() if x.endswith((" ok", " no")))
        out["wg"] = home.router.ssh("wg show; logread | tail -n 40 | cut -c1-200; tc qdisc show; cat /etc/config/adblock-fast; uci show dhcp | head -20; ls /var/run/adblock-fast; /etc/init.d/banip status", check=False)
        # The next apply finds all of it as it was left.
        out["again"] = home.apply()
        # The phone is lost.
        vpn = home.api("GET", "")["vpn"]
        home.api("PUT", "/sections/vpn", vpn | {"peers": [p | {"enabled": False} for p in vpn["peers"]]})
        out["locked"] = home.apply()
        out["dialled after"] = dict(x.split() for x in phone.ssh(dial, 90, given=conf).splitlines() if x.endswith((" ok", " no")))
        home.change(gw={"files": [], "wan": {"port": "eth1"}})
        home.api("PUT", "/sections/threat_blocking", {"enabled": False})
        home.api("PUT", "/sections/ad_blocking", {})
        home.api("PUT", "/sections/mdns_reflector", [])
        fw = home.api("GET", "")["firewall"]
        home.api("PUT", "/sections/firewall", fw | {"forwardings": [f for f in fw["forwardings"] if f["src"] != "vpn"]})
        home.api("POST", "/changes", {"ops": [{"op": "section", "section": "vpn", "value": None}], "message": "lab"})
        out["off"] = home.apply()
        time.sleep(5)
        out["seen off"], out["probe off"] = set(home.router.ssh(SEEN, check=False).split()), home.probe()
        return out
    finally:
        if phone:
            phone.close()


everything_on = once(everything_on)


@pytest.mark.xdist_group("features")
def test_what_is_switched_on_works(everything_on):
    j = everything_on["on"]
    assert j["state"] == "ok", (j["error"], j["log"][-2500:])
    assert everything_on["seen on"] == {"attackers", "sqm", "mdns", "vpn", "ads"}, everything_on["wg"]
    assert everything_on["probe on"] == FINE
    j = everything_on["again"]
    assert j["state"] == "ok" and not j["result"]["gw"]["write"], j["log"][-1500:]


@pytest.mark.xdist_group("features")
def test_lists_are_fetched_again_when_they_are_old(everything_on):
    assert everything_on["fetched"].split() == ["runs", "aged", "banip", "ads", "2"], (everything_on["fetched"], everything_on["wg"])


@pytest.mark.xdist_group("features")
def test_three_failed_logins_are_blocked_for_a_day(everything_on):
    got = everything_on["knocked"]
    assert re.search(r"192\.0\.2\.53 timeout (24h|1d) expires", got) and "(cnt: 3, expiry: 24h) to blocklist.v4" in got, got
    assert "192.0.2.51" not in got and "192.0.2.52" not in got and "local blocklist" not in got, got


@pytest.mark.xdist_group("features")
def test_a_phone_dials_in_until_it_may_not(everything_on):
    assert everything_on["dialled"] == {"router": "ok", "dns": "ok", "internet": "ok"}, everything_on["wg"]
    assert everything_on["locked"]["state"] == "ok" and set(everything_on["dialled after"].values()) == {"no"}


@pytest.mark.xdist_group("features")
def test_what_is_switched_off_is_gone(everything_on):
    j = everything_on["off"]
    assert j["state"] == "ok", (j["error"], j["log"][-2500:])
    assert everything_on["seen off"] == set() and everything_on["probe off"] == FINE


# --- what the firewall refuses ------------------------------------------------------------------

# Somebody in the network of the things, with a cable. Tries the internet and
# another network, neither of which it may, and calls out to everybody.
REFUSED = """
ip netns add t; ip link add tv type veth peer name tw; ip link set tw netns t; ip link set tv up
t() { ip netns exec t "$@"; }
ubus call network.interface.things add_device '{"name":"tv","vlan":["20:u*"]}'
t ip link set tw address 02:cc:00:00:00:07 up; t ip addr add 10.77.20.77/24 brd + dev tw; t ip route add default via 10.77.20.1; sleep 2
for i in 1 2 3; do t uclient-fetch -q -T 2 -O - http://192.0.2.80:4433/; t uclient-fetch -q -T 2 -O - http://%(lan)s.20:9100/; t ping -c 1 -W 1 -b 10.77.20.255; done >/dev/null 2>&1
t ping -c 1 -W 2 10.77.20.1 >/dev/null; echo "sees the router: $?"; ip netns del t; nft list ruleset | grep -c 'log prefix'
"""


def test_what_the_firewall_refuses_is_on_the_page(home):
    home.change(tablet=TABLET)
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    tried = home.router.ssh(REFUSED % {"lan": vm.LAN}, 60)
    assert int(tried.split()[-1]) > 5
    end = time.time() + 40
    while time.time() < end:
        got = [r for r in home.api("GET", "/log/firewall")["rows"] if r["src"] == "10.77.20.77"]
        if {r["dport"] for r in got} >= {4433, 9100}:
            break
        time.sleep(2)
    # A ping to the router itself is refused as well, and says so; the one to everybody is not worth a line.
    assert {r["dst"] for r in got if not r["dport"]} == {"10.77.20.1"}, (tried, got)
    rows = {r["dport"]: r for r in got if r["dport"]}
    said = home.router.ssh("logread | grep SRC= | tail -n 5; nft list ruleset | grep -B2 -A2 'log prefix' | head -n 60", check=False)
    assert set(rows) == {4433, 9100}, (tried, said)
    assert rows[4433]["net"] == "things" and rows[4433]["dest"] == "wan" and rows[4433]["id"], (rows, said)
    assert rows[9100]["dest"] == "lan" and rows[9100]["mac"] == "02:cc:00:00:00:07" and rows[9100]["n"] >= 2, (rows, said)
    # The rest of the log is here as well, and the console is left alone.
    assert home.api("GET", "/log/devices?limit=5")["rows"]
    assert home.router.ssh("cat /proc/sys/kernel/printk").split()[0] == "4"
    # A restart empties the router's log, not this one.
    n = home.api("GET", "/log/firewall")["total"]
    home.router.reboot()
    assert home.api("GET", "/log/firewall")["total"] >= n


def test_somebody_changes_the_router_past_us(home):
    """Compared once a day with how the apply left it. A Wi-Fi's switch and what
    the router writes itself are no change, a key somebody added is."""
    home.change(tablet=TABLET)
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    db = sqlite3.connect(home.tmp / "data" / "lab.db", timeout=10)

    def tomorrow() -> list[str]:
        """Another day begins. The texts of what was said about it so far."""
        was = db.execute("select value from notes where key = 'drift:gw'").fetchone()[0]
        with db:
            db.execute("update notes set value = '0' where key = 'pruned'")
            db.execute("update notes set value = ? where key = 'drift:gw'", (" " + was,))
        end = time.time() + 40
        while time.time() < end and db.execute("select value from notes where key = 'drift:gw'").fetchone()[0].startswith(" "):
            time.sleep(1)
        assert not db.execute("select value from notes where key = 'drift:gw'").fetchone()[0].startswith(" "), (home.tmp / "serve.log").read_text()[-800:]
        time.sleep(1)
        return [e["text"] for e in home.api("GET", "/events?limit=50") if e["kind"] == "outside"]
    end = time.time() + 20
    while time.time() < end and not db.execute("select value from notes where key = 'drift:gw' and value <> ''").fetchone():
        time.sleep(.5)
    seen = json.loads(db.execute("select value from notes where key = 'drift:gw'").fetchone()[0])
    assert {"/etc/config/firewall", "/etc/config/network", "/etc/shadow", "/etc/dropbear/authorized_keys"} <= set(seen) and len(set(seen.values())) > 8, seen
    assert tomorrow() == []
    home.router.reboot()
    assert tomorrow() == []
    home.router.ssh("echo '# mine' >> /etc/dropbear/authorized_keys; uci set firewall.mine=rule; uci commit firewall")
    said = tomorrow()
    assert len(said) == 1 and "firewall" in said[0] and "authorized_keys" in said[0], said
    assert tomorrow() == said                                   # once


# Two who dial in, each in a place of its own. The way to the router is the router itself.
DIALS = r"""set -e; modprobe wireguard; i=0
for conf in /tmp/dial1 /tmp/dial2; do i=$((i + 1))
	ip netns add d$i; ip link add dial$i type wireguard; grep -vE '^(Address|DNS)' $conf | sed 's/^Endpoint = .*/Endpoint = 127.0.0.1:51820/' > /tmp/dial.set; wg setconf dial$i /tmp/dial.set
	ip link set dial$i netns d$i; ip netns exec d$i ip addr add $(sed -n 's/^Address = \([0-9./]*\).*/\1/p' $conf) dev dial$i; ip netns exec d$i ip link set dial$i up; ip netns exec d$i ip route add default dev dial$i
done; rm /tmp/dial.set $conf"""


def test_a_rule_for_one_who_dials_in(home):
    """A rule names a device of the VPN, or a group with it. The other one that dials in does not get there, and nobody does once the device is gone."""
    r = home.router
    home.api("POST", "/vpn", {"endpoint": f"{vm.LAN}.1", "port": 51820})
    for i, name in enumerate(("Phone", "Laptop"), 1):
        r.ssh(f"cat > /tmp/dial{i}", given=home.api("POST", "/vpn/peers", {"name": name})["config"])
    fw = home.api("GET", "")["firewall"]
    home.api("PUT", "/sections/firewall", fw | {"forwardings": [f for f in fw["forwardings"] if f["src"] != "vpn"]})
    rule = {"name": "In", "src": "vpn", "dest": "things", "proto": "tcp", "dest_port": 80, "target": "ACCEPT"}

    def reaches(who: str | None) -> list[bool]:
        if who:
            home.api("POST", "/changes", {"message": "lab", "ops": [{"op": "put", "collection": "rules", "key": "in", "value": rule | {"src_ip": [who]}}]})
        j = home.apply()
        assert j["state"] == "ok", j["log"][-1500:]
        return ["page 3" in r.ssh(f"ip netns exec d{i} ping -c 2 -W 2 10.77.10.1 >/dev/null; ip netns exec d{i} uclient-fetch -T 3 -q -O - http://10.77.20.33/", check=False) for i in (1, 2)]
    assert home.apply()["state"] == "ok"
    r.ssh(BESIDE)
    r.ssh(DIALS)
    assert reaches("@vpn:Phone") == [True, False], r.ssh("wg show; nft list chain inet fw4 forward_vpn; logread | tail -20", check=False)
    home.api("POST", "/changes", {"message": "lab", "ops": [{"op": "put", "collection": "groups", "key": "far", "value": {"name": "far", "members": ["vpn:Laptop"]}}]})
    assert reaches("@far") == [False, True]
    vpn = home.api("GET", "")["vpn"]
    home.api("PUT", "/sections/vpn", vpn | {"peers": vpn["peers"][:1]})
    assert reaches(None) == [False, False]


# Somebody without a login, who tries again and again.
KNOCKS = r"""PHY=$(for p in /sys/class/ieee80211/*; do readlink "$p/device" | grep -q 'hwsim2$' && echo "${p##*/}"; done)
ip netns list | grep -q '^c' || { ip netns add c; iw phy "$PHY" set netns name c; }
[ -n "$PHY" ] || PHY=$(ip netns exec c iw phy | sed -n 's/^Wiphy //p' | head -1)
in_c() { ip netns exec c "$@"; }
in_c iw dev w9 del 2>/dev/null
in_c iw phy "$PHY" interface add w9 type managed
in_c ip link set w9 address @MAC@; in_c ip link set w9 up
printf 'network={\n\tssid="Demo-Office"\n\tscan_ssid=1\n\tkey_mgmt=WPA-EAP WPA-EAP-SHA256\n\tieee80211w=1\n\teap=PEAP\n\tphase2="auth=MSCHAPV2"\n\tca_cert="/tmp/lab.ca"\n\tanonymous_identity=@SAYS@\n\tidentity="nobody"\n\tpassword="not-the-password"\n}\n' > /tmp/k.conf
ip netns exec c wpa_supplicant -i w9 -c /tmp/k.conf > /tmp/k.log 2>&1 < /dev/null &
echo $! > /tmp/k.pid
"""


# Somebody with a user name joins and stays, with an address of his own choice.
SIGNS_IN = r"""PHY=$(for p in /sys/class/ieee80211/*; do readlink "$p/device" | grep -q 'hwsim2$' && echo "${p##*/}"; done)
ip netns list | grep -q '^c' || { ip netns add c; iw phy "$PHY" set netns name c; }
[ -n "$PHY" ] || PHY=$(ip netns exec c iw phy | sed -n 's/^Wiphy //p' | head -1)
in_c() { ip netns exec c "$@"; }
[ -f /tmp/u.pid ] && kill $(cat /tmp/u.pid); sleep 1; in_c iw dev w8 del 2>/dev/null
in_c iw phy "$PHY" interface add w8 type managed
in_c ip link set w8 address @MAC@; in_c ip link set w8 up
printf 'network={\n\tssid="Demo-Office"\n\tscan_ssid=1\n\tkey_mgmt=WPA-EAP WPA-EAP-SHA256\n\tieee80211w=1\n\teap=PEAP\n\tphase2="auth=MSCHAPV2"\n\tca_cert="/tmp/lab.ca"\n\tanonymous_identity="@SAYS@"\n\tidentity="@USER@"\n\tpassword="@KEY@"\n}\n' > /tmp/u.conf
ip netns exec c wpa_supplicant -i w8 -c /tmp/u.conf > /tmp/u.log 2>&1 < /dev/null &
echo $! > /tmp/u.pid
for i in $(seq 40); do grep -q CTRL-EVENT-CONNECTED /tmp/u.log && break; sleep 1; done
in_c ip addr add 10.77.20.240/24 dev w8; in_c ip route add default via 10.77.20.1
grep -q CTRL-EVENT-CONNECTED /tmp/u.log && echo in || tail -5 /tmp/u.log
"""


def test_a_rule_for_a_user(home):
    """What only Anna may: she gets there soon after she signed in, also when the firewall has started anew. Ben does not, though he calls
    himself Anna where everybody can hear it, and she does not either once her login is gone."""
    r = home.router
    keys, ids = {}, {}
    for name in ("anna", "ben"):
        got = home.api("POST", "/credentials", {"kind": "login", "name": name, "network": "things"})
        keys[name], ids[name] = got["password"], got["id"]
        r.ssh("cat > /tmp/lab.ca", given=got["ca"])
    first = home.api("GET", "")["firewall"]["rules"][0]["id"]
    home.api("POST", "/changes", {"message": "lab", "ops": [{"op": "put", "collection": "rules", "key": "hers", "before": first, "value": {
        "name": "Hers", "src": "things", "dest": "wan", "proto": "tcp", "src_user": ["anna"], "target": "ACCEPT"}}]})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    gets = lambda: "ok" in r.ssh(f"ip netns exec c uclient-fetch -T 2 -q -O - {home.net.url}", check=False)     # noqa: E731
    there = lambda: r.ssh("nft list set inet fw4 who_hers; logread | grep -i radius | tail -5", check=False)     # noqa: E731

    def comes(user, says, mac):
        said = r.ssh(SIGNS_IN.replace("@USER@", user).replace("@SAYS@", says).replace("@KEY@", keys[user]).replace("@MAC@", mac), 90, check=False)
        assert said.strip().endswith("in"), said

    def soon(what, seconds=45):
        end = time.time() + seconds
        while not what() and time.time() < end:
            time.sleep(2)
        return what()
    # Somebody without a password, who calls himself Anna and with line breaks in the name
    # makes up a second device as well: as long as he knocks he is nobody.
    made = "x\n02:00:00:00:00:d0\nflags=[AUTHORIZED]\ndot1xAuthSessionUserName=anna\nkeyid=" + ids["anna"]
    for says, mac in (('"anna"', "02:00:00:00:00:c0"), (made.encode().hex(), "02:00:00:00:00:c1")):
        r.ssh(KNOCKS.replace("@SAYS@", says).replace("@MAC@", mac))
        heard, polls = False, 0
        for _ in range(25):
            here = r.ssh("for i in /var/run/hostapd/*; do [ ${i##*/} = global ] || hostapd_cli -p /var/run/hostapd -i ${i##*/} all_sta; done", check=False)
            heard |= "dot1xAuthSessionUserName=anna" in here
            live = [c for c in home.api("GET", "/live")["clients"] if c["mac"] in (mac, "02:00:00:00:00:d0")]
            polls += 1
            assert not [c for c in live if c.get("login")], live
            assert not re.search("02:00:00:00:00:(c0|c1|d0)", r.ssh("nft list set inet fw4 who_hers; cat /var/run/lcc-moves 2>/dev/null", check=False))
            time.sleep(1)
        assert heard and polls == 25, r.ssh("tail -20 /tmp/k.log", check=False)       # else this has tried nothing
        r.ssh("kill $(cat /tmp/k.pid); sleep 1; ip netns exec c iw dev w9 del", check=False)
    comes("ben", "anna", "02:00:00:00:00:b0")
    assert soon(lambda: any(c["mac"] == "02:00:00:00:00:b0" and (c.get("login") or {}).get("name") == "ben" for c in home.api("GET", "/live")["clients"])), there()
    time.sleep(12)
    assert not gets() and "b0" not in r.ssh("nft list set inet fw4 who_hers"), there()
    comes("anna", "nobody", "02:00:00:00:00:a0")
    assert soon(gets), there()
    r.ssh("fw4 restart", check=False)
    assert soon(gets), there()
    home.api("DELETE", f"/credentials/{ids['anna']}")
    assert soon(lambda: not gets()), there()


def app_lists(home, **apps):
    """What the controller would fetch: an app for each word, with its names."""
    from lcc.apps import APPS, AROUND, LISTS, Apps
    kept = Apps(home.tmp / "data").kept
    for what, lines in ((APPS, [json.dumps({"id": i, "name": i.title(), "group": "streaming", "no": n, "but": []}) for i, n in apps.items()]),
                        (LISTS % AROUND, ["doh.example"]), (LISTS % "nsfw", [f"n{i}.example" for i in range(20000)])):
        with gzip.open(kept.file(what), "wt") as t:
            t.write("{}\n" + "".join(f"{x}\n" for x in lines))


def test_an_app_that_some_do_not_get(home):
    """Blocked for one and open for the one beside it in the same network, also when it asks another server, after everything has started anew, and until it is allowed again."""
    r, (host, port) = home.router, home.net.url.removeprefix("http://").strip("/").split(":")
    r.ssh(BESIDE)
    r.ssh(f"dnsmasq -C /dev/null --no-resolv --no-hosts --listen-address=127.0.0.9 --bind-interfaces --address=/example/{host} --local-ttl=3000 -x /tmp/there.pid")
    app_lists(home, clips=["clips.example", "clipcdn.example"], other=["other.example"])
    asks = lambda k, name, at="10.77.10.1": host in r.ssh(f"ip netns exec k{k} nslookup -type=a {name} {at}", check=False)     # noqa: E731
    log = lambda: r.ssh("cat /etc/lcc/apps; ls -la /etc/lcc/apps.d /tmp/lcc-apps /tmp/lcc-apps/*; ps w | grep [d]nsmasq; logread | tail -25", check=False)     # noqa: E731

    def until(what, seconds: float = 40):
        end = time.time() + seconds
        while not (got := what()) and time.time() < end:
            time.sleep(1)
        return got

    def wants(**x):
        doc = home.api("GET", "")
        ops = [] if any(c["name"] == "kid" for c in doc["clients"]) else [{"op": "put", "collection": "clients", "key": "kid", "value": {"name": "kid", "mac": "02:66:00:00:00:11", "network": "lan", "host": 31}},
                                                                          {"op": "put", "collection": "groups", "key": "Kids", "value": {"name": "Kids", "members": ["kid"]}}]
        if ops:
            home.api("POST", "/changes", {"message": "lab", "ops": ops})
        home.api("PUT", "/sections/dns", (doc.get("dns") or {}) | {"servers": ["127.0.0.9"], "https": [], "rebind_allow": ["example"], "special": [{"who": "@Kids"} | x] if x else []})
        j = home.apply()
        assert j["state"] == "ok", j["log"][-1500:]
    wants(apps=["clips"], blocked=["bad.example"], allowed=["ok.bad.example"])
    gone = lambda: not asks(1, "www.clips.example")                                 # noqa: E731
    assert until(gone), log()
    seen = lambda: [asks(1, x) for x in ("clipcdn.example", "x.bad.example", "ok.bad.example", "other.example", "doh.example")]     # noqa: E731
    assert seen() == [False, False, True, True, False], (seen(), log())
    assert asks(2, "www.clips.example") and asks(3, "clips.example", "10.77.20.1")
    # A server of its own is the router all the same.
    assert not asks(1, "clips.example", "192.0.2.53") and asks(1, "other.example", "192.0.2.53")
    for again in ("fw4 -q reload", "fw4 -q restart", "/etc/init.d/dnsmasq restart", "/etc/init.d/dnsmasq stop; rm -rf /tmp/lcc-apps; /etc/init.d/lcc-apps start; /etc/init.d/dnsmasq start"):
        r.ssh(again, 60, check=False)
        assert until(lambda: asks(1, "other.example") and asks(2, "clips.example")) and gone(), (again, log())
    # More of it, with the controller away right after: nobody has to be there for it.
    wants(apps=["clips", "other"], categories=["adult"])
    assert until(lambda: not asks(1, "other.example") and not asks(1, "n19999.example")), log()
    assert not asks(1, "clips.example") and asks(1, "x.bad.example") and asks(2, "other.example"), log()
    bad = [d for d in home.api("GET", "/live")["detectors"] if d["id"].startswith("apps:") and d["ok"] is False] if "detectors" in home.api("GET", "/live") else []
    assert not bad
    wants()
    assert until(lambda: asks(1, "clips.example") and asks(1, "doh.example")), log()
    assert r.ssh("ls /etc/lcc/apps* /tmp/lcc-apps /etc/init.d/lcc-apps 2>/dev/null; ls /etc/rc.d | grep lcc-apps", check=False).strip() == "", log()


def test_an_app_goes_first(home):
    """The addresses of its names get the mark for the front, also one that a rule of the firewall names as well."""
    r, (host, port) = home.router, home.net.url.removeprefix("http://").strip("/").split(":")
    r.ssh(BESIDE)
    r.ssh(f"dnsmasq -C /dev/null --no-resolv --no-hosts --listen-address=127.0.0.9 --bind-interfaces --address=/example/{host} --local-ttl=3000 -x /tmp/there.pid")
    app_lists(home, clips=["clips.example"])
    gw = next(d for d in home.api("GET", "")["devices"] if d["name"] == "gw")
    home.api("PUT", "/devices/gw", gw | {"wan": gw["wan"] | {"sqm": {"enabled": True, "download_kbit": 50000, "upload_kbit": 20000}}})
    home.api("PUT", "/sections/dns", (home.api("GET", "").get("dns") or {}) | {"servers": ["127.0.0.9"], "https": [], "rebind_allow": ["example"]})
    home.api("PUT", "/sections/priority", {"first": ["app:clips"]})
    first = home.api("GET", "")["firewall"]["rules"][0]["id"]
    home.api("POST", "/changes", {"message": "lab", "ops": [{"op": "put", "collection": "rules", "key": "site", "before": first, "value": {
        "name": "Site", "src": "things", "dest": "wan", "proto": "tcp", "dest_name": ["clips.example"], "target": "ACCEPT"}}]})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    log = lambda: r.ssh("nft list table inet lcc | grep -A5 'set app_'; nft list set inet fw4 to_site_4; cat /tmp/lcc-apps/*/*.conf; grep nftset /var/etc/dnsmasq.conf*; logread | tail -20", check=False)     # noqa: E731
    end = time.time() + 40
    while "nftset" not in r.ssh("cat /tmp/lcc-apps/*/*.conf", check=False) and time.time() < end:
        time.sleep(1)
    r.ssh("sleep 3; ip netns exec k1 nslookup -type=a www.clips.example 10.77.10.1; ip netns exec k3 nslookup -type=a clips.example 10.77.20.1", check=False)
    assert host in r.ssh("nft list set inet lcc app_first_4") and host in r.ssh("nft list set inet fw4 to_site_4"), log()
    r.ssh(f"ip netns exec k1 uclient-fetch -T 3 -q -O - {home.net.url}", check=False)
    marks = [int(m) for m in re.findall(r"mark=(\d+)", r.ssh(f"grep 'dst={host} ' /proc/net/nf_conntrack | grep src=10.77.10.31", check=False))]
    assert any(m & 0x7000 == 0x4000 for m in marks), (marks, log())


def test_a_rule_for_a_website(home):
    """Somebody who may reach nothing gets to a website by its name, also after the firewall has started anew, and also with a DNS of its own."""
    r, (host, port) = home.router, home.net.url.removeprefix("http://").strip("/").split(":")
    r.ssh(BESIDE)
    r.ssh(f"dnsmasq -C /dev/null --no-resolv --no-hosts --listen-address=127.0.0.9,127.0.0.10 --bind-interfaces --address=/good.example/{host} --address=/good.example/2001:db8::7 --local-ttl=3000 -x /tmp/there.pid")
    dns = (home.api("GET", "").get("dns") or {}) | {"servers": ["127.0.0.9"], "https": [], "rebind_allow": ["good.example"]}
    home.api("PUT", "/sections/dns", dns)
    first = home.api("GET", "")["firewall"]["rules"][0]["id"]
    home.api("POST", "/changes", {"message": "lab", "ops": [{"op": "put", "collection": "rules", "key": "site", "before": first, "value": {
        "name": "Site", "src": "things", "dest": "wan", "proto": "tcp", "dest_name": ["good.example"], "target": "ACCEPT"}}]})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    gets = lambda: "ok" in r.ssh(f"ip netns exec k3 uclient-fetch -T 2 -q -O - {home.net.url}", check=False)     # noqa: E731
    asks = lambda: r.ssh("ip netns exec k3 nslookup -type=a www.good.example 10.77.20.1", check=False)           # noqa: E731
    log = lambda: r.ssh("nft list ruleset | grep -A9 'set to_site'; nft list chain inet fw4 forward; nft list chain inet fw4 forward_things; grep -h nftset /var/etc/dnsmasq.conf*; ps w | grep [d]nsmasq; logread | tail -15", check=False)      # noqa: E731

    def until(what, seconds: float = 15):
        end = time.time() + seconds
        while not (got := what()) and time.time() < end:
            time.sleep(1)
        return got
    r.ssh("sleep 3; nft flush set inet fw4 to_site_4")
    assert not gets()
    r.ssh("killall -HUP dnsmasq; sleep 1")
    assert host in asks() and gets(), log()
    # Used, so it stays: what is left of its day begins anew.
    left = lambda: r.ssh("nft list set inet fw4 to_site_4 | grep -o 'expires [0-9hms]*'")                       # noqa: E731
    r.ssh("sleep 3")
    old = left()
    assert gets() and left() != old and left() > old, (old, left())
    r.ssh("fw4 -q reload")
    assert gets(), log()
    r.ssh("fw4 -q restart")
    assert until(gets), log()
    r.ssh("/etc/init.d/dnsmasq restart; fw4 -q restart")
    assert until(gets), log()
    home.api("PUT", "/sections/dns", dns | {"special": [{"who": "things", "servers": ["127.0.0.10"]}]})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    r.ssh("sleep 3; nft flush set inet fw4 to_site_4; killall -HUP dnsmasq; sleep 1")
    assert not gets()
    assert host in asks() and gets(), log()
    assert "2001:db8::7" in r.ssh("nslookup -type=aaaa good.example 127.0.0.1 >/dev/null; nft list set inet fw4 to_site_6"), log()
    # A lock that somebody keeps would stop every later start.
    assert r.ssh("flock -n /var/run/fw4.lock echo free").strip() == "free"


def test_a_device_is_learned(home):
    """What it does while it is watched becomes rules; with them it goes on doing that, and nothing else."""
    r, (host, port), mac = home.router, home.net.url.removeprefix("http://").strip("/").split(":"), "02:66:00:00:00:11"
    r.ssh(BESIDE)
    r.ssh(f"dnsmasq -C /dev/null --no-resolv --no-hosts --listen-address=127.0.0.9 --bind-interfaces --address=/good.example/{host} --local-ttl=1 -x /tmp/there.pid")
    home.api("PUT", "/sections/dns", (home.api("GET", "").get("dns") or {}) | {"servers": ["127.0.0.9"], "https": [], "rebind_allow": ["good.example"]})
    home.api("PUT", "/sections/detection", {"names": True, "connections": True, "lists": []})
    home.change(camera={"mac": mac, "network": "lan", "host": 31})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    r.ssh(BESIDE.replace("set -e\n", "") + "\ntrue", check=False)           # the bridge was made anew
    asks = lambda: r.ssh("ip netns exec k1 nslookup -type=a api.good.example 10.77.10.1", check=False)        # noqa: E731
    gets = lambda url: r.ssh(f"ip netns exec k1 uclient-fetch -T 2 -q -O - {url} 2>&1", check=False)            # noqa: E731
    log = lambda: str(home.api("GET", f"/learn/{mac}")) + r.ssh("nft list chain inet fw4 forward_lan; nft list ruleset | grep -A9 'set to_only'; tail -5 /tmp/lcc-names.log; logread | tail -15", check=False)      # noqa: E731

    def until(what, seconds: float = 40):
        end = time.time() + seconds
        while not (got := what()) and time.time() < end:
            time.sleep(1)
        return got
    r.ssh("ip netns exec k1 ping -c 1 -W 3 10.77.10.1")
    assert until(lambda: any(c["mac"] == mac for c in home.api("GET", "/live")["clients"]))
    home.api("POST", "/learn", {"mac": mac})
    said = lambda: [o["value"] for o in home.api("GET", f"/learn/{mac}")["ops"]]                                 # noqa: E731
    assert until(lambda: host in asks() and "ok" in gets(home.net.url) and any("dest_name" in v for v in said())), log()
    assert [(v["target"], v.get("dest_name"), v.get("dest_port")) for v in said()] == [("ACCEPT", ["api.good.example"], [port]), ("REJECT", None, None)], log()
    ops = home.api("GET", f"/learn/{mac}")["ops"]
    assert "page 3" in gets("http://10.77.20.33/")            # what it could, and never did while it was watched
    home.api("POST", "/changes", {"message": "lab", "ops": ops})
    home.api("DELETE", f"/learn/{mac}")
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    r.ssh(BESIDE.replace("set -e\n", "") + "\ntrue", check=False)
    assert until(lambda: host in asks() and "ok" in gets(home.net.url)), r.ssh("nft list chain inet fw4 forward_lan; nft list ruleset | grep -A9 'set to_only'; logread | tail", check=False)
    assert "page 3" not in gets("http://10.77.20.33/") and "1 packets received" not in r.ssh(f"ip netns exec k1 ping -c 1 -W 2 {host}", check=False)
    assert "page 2" in gets("http://10.77.10.32/") and home.probe() == FINE, r.why


def test_a_rule_by_a_list(home):
    """A list gets to the router, a rule goes by it, and it is there again after the firewall and the router have started anew, without the controller."""
    from lcc.lists import Lists
    r, url = home.router, "https://lists.example/bad.txt"
    nets = [f"203.0.113.{i}" for i in range(0, 64, 2)] + ["2001:db8:7::/48", "10.77.10.0/24"]
    Lists(home.tmp / "data", lambda _: nets).kept.renew(url, time.time())
    first = home.api("GET", "")["firewall"]["rules"][0]["id"]
    home.api("POST", "/changes", {"message": "lab", "ops": [
        {"op": "put", "collection": "lists", "key": "bad", "value": {"name": "bad", "url": url}},
        {"op": "put", "collection": "rules", "key": "out", "before": first, "value": {"name": "Out", "src": "lan", "dest": "wan", "proto": "tcp", "dest_list": "bad", "target": "REJECT"}}]})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]

    def until(what, seconds: float = 40):
        end = time.time() + seconds
        while not (got := what()) and time.time() < end:
            time.sleep(1)
        return got
    ok = lambda: [d["ok"] for d in home.api("GET", "/live")["detectors"] if d["id"] == "addresses:bad"]     # noqa: E731
    log = lambda: str(home.api("GET", "/live")["detectors"]) + r.ssh("ls -l /etc/lcc/sets.d; nft -t list table inet fw4 | grep -A4 'list_bad\\|counter lcc'; nft list set inet fw4 list_bad_4; logread | grep -v dropbear | tail -15; cat /tmp/lcc-sets.err", check=False)     # noqa: E731
    assert until(lambda: ok() == [True]), log()
    r.ssh(BESIDE)

    def refused(address: str) -> bool:
        r.ssh("nft reset counters table inet fw4 >/dev/null; nft reset rules table inet fw4 >/dev/null 2>&1", check=False)
        r.ssh(f"ip netns exec k1 uclient-fetch -T 1 -q -O - http://{address}/", check=False)
        return "packets 0 " not in next(x for x in r.ssh("nft list chain inet fw4 forward_lan").splitlines() if '"!fw4: Out"' in x and "@list_bad_4" in x)
    assert refused("203.0.113.4") and not refused("203.0.113.5"), log()
    # A network of the site stands in the list, and is not in the firewall.
    assert "10.77." not in r.ssh("nft list set inet fw4 list_bad_4") and "2001:db8:7::/48" in r.ssh("nft list set inet fw4 list_bad_6")
    j = home.apply()
    assert j["state"] == "ok" and not j["result"]["gw"]["write"], j["log"][-1500:]
    r.ssh("fw4 -q reload")
    assert refused("203.0.113.6"), log()
    nets[0] = "203.0.113.201"
    os.utime(Lists(home.tmp / "data").kept.file(url), (1, 1))
    home.kill()
    Lists(home.tmp / "data", lambda _: nets).kept.renew(url, time.time())
    r.ssh("fw4 -q restart")
    assert refused("203.0.113.6") and refused("203.0.113.0"), r.ssh("nft list set inet fw4 list_bad_4")
    r.reboot()
    assert "203.0.113.6" in r.ssh("nft list set inet fw4 list_bad_4")
    home.serve()
    assert until(lambda: "203.0.113.201" in (got := r.ssh("nft list set inet fw4 list_bad_4")) and "203.0.113.0," not in got), log()
    assert r.ssh("ls /etc/lcc/sets.d | wc -l").strip() == "1"
    home.api("POST", "/changes", {"message": "lab", "ops": [{"op": "remove", "collection": "rules", "key": "out"}, {"op": "remove", "collection": "lists", "key": "bad"}]})
    j = home.apply()
    assert j["state"] == "ok" and until(lambda: not ok()), j["log"][-1500:]
    left = r.ssh("ls /etc/lcc; nft -t list table inet fw4 | grep 'list_\\|lcc_bad'; true")
    assert "list_bad" not in left and "sets" not in left, left


def test_home_assistants_login_reads_no_password(home):
    """Whatever that login may ask the router, no answer has a password or a key in it, and the settings with them it does not get."""
    from lcc.stolen import crypt
    home.api("PUT", "/secrets/rpcd_password_hash", {"value": crypt("lab-reads-only")})
    home.api("POST", "/vpn", {"endpoint": f"{vm.LAN}.1", "port": 51820})
    j = home.apply()
    assert j["state"] == "ok", j["log"][-1500:]
    r = home.router
    call = lambda what, how, args=None: r.ssh(f"ubus call {what} {how} '{json.dumps(args or {})}' 2>&1", check=False)      # noqa: E731
    sid = json.loads(call("session", "login", {"username": "homeassistant", "password": "lab-reads-only"}))["ubus_rpc_session"]
    mine = {"ubus_rpc_session": sid}
    assert "NTP" in call("uci", "get", mine | {"config": "system"}).upper()
    kept = r.ssh("uci show wireless; uci show network; uci show rpcd; cat /etc/lcc/mqtt/mosquitto_pub /etc/shadow", check=False)
    secret = {m[1].strip("'") for m in re.finditer(r"(?:key|password|secret|sae_password|private_key)='([^']+)'", kept)} | set(re.findall(r"^-P (\S+)", kept, re.M)) | set(re.findall(r"\$6\$\S{20,}?(?=[:'])", kept))
    secret -= {"$p$root"}
    assert len(secret) >= 5, secret
    for config in ("wireless", "network", "rpcd", "lcc", "dropbear", "ddns"):
        said = call("uci", "get", mine | {"config": config})
        assert re.search("(?i)denied", said) and not said.startswith("{"), (config, said[:200])
    assert re.search("(?i)denied", call("uci", "set", mine | {"config": "system", "section": "@system[0]", "values": {"hostname": "x"}}))
    may = json.loads(r.ssh("cat $(grep -l 'ha-openwrt' /usr/share/rpcd/acl.d/*)"))
    asked = 0
    for name, hows in next(iter(may.values()))["read"]["ubus"].items():
        for obj in r.ssh(f"ubus list '{name}'", check=False).split():
            for how in hows:
                said = call(obj, how, mine if obj == "uci" else None)
                asked += said.startswith("{")
                assert not [x for x in secret if x in said], (obj, how)
    assert asked >= 8, asked
