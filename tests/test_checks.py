"""What is meant to work in a network, worked out from the site, and that
nobody hears about the client that looks."""
import json
import subprocess
from pathlib import Path

import pytest

from lcc.checks import PROBE, checks, meant
from lcc.load import edit_site, load_site
from lcc.monitor import without_probe

DEMO = Path(__file__).parent.parent / "examples" / "demo"
SCRIPT = Path(__file__).parent.parent / "src/lcc/files/lcc-check"


@pytest.fixture
def edit(tmp_path):
    import shutil
    shutil.copytree(DEMO, tmp_path / "demo")
    return lambda change: edit_site(tmp_path / "demo", change)


def of(site, name):
    return meant(site, site.network(name))


def test_the_demo():
    site = load_site(DEMO, None)
    assert of(site, "lan") == ["dhcp", "dns", "internet"] and of(site, "visitors") == ["dhcp", "dns", "internet"]
    assert of(site, "things") == ["dhcp", "dns"]                  # only the thermostat may get out
    said = checks(site, site.gateway).splitlines()
    assert said[:2] == ["at lan", "name demo-gw.lan"] and "net things 20 192.168.20.1 dhcp dns" in said


@pytest.mark.parametrize("rule,left", [
    ({"src": "lan", "dest": "wan", "target": "REJECT"}, ["dhcp", "dns"]),
    ({"src": "*", "dest": "*", "proto": "all", "target": "DROP"}, ["dhcp", "dns"]),
    ({"src": "lan", "dest": "wan", "dest_port": 25, "target": "REJECT"}, ["dhcp", "dns", "internet"]),
    ({"src": "lan", "dest": "wan", "dest_port": "400-500", "target": "REJECT"}, ["dhcp", "dns"]),
    ({"src": "lan", "dest": "wan", "src_mac": ["02:00:00:00:00:01"], "target": "REJECT"}, ["dhcp", "dns", "internet"]),
    ({"src": "lan", "dest": "wan", "dest_ip": ["192.168.178.0/24"], "target": "REJECT"}, ["dhcp", "dns", "internet"]),
    ({"src": "lan", "dest": "wan", "start_time": "22:00", "stop_time": "06:00", "target": "REJECT"}, ["dhcp", "dns"]),
    ({"src": "lan", "dest": "wan", "enabled": 0, "target": "REJECT"}, ["dhcp", "dns", "internet"]),
    ({"src": "lan", "dest_port": 53, "proto": ["tcp", "udp"], "target": "REJECT"}, ["dhcp", "internet"]),
])
def test_a_rule_that_takes_something_away_is_meant(edit, rule, left):
    site = edit(lambda doc: doc["firewall"]["rules"].insert(0, {"id": "mine", "name": "Mine", **rule}))
    assert of(site, "lan") == left


def test_without_addresses_there_is_nothing_to_look_at(edit):
    def none(doc):
        next(n for n in doc["networks"] if n["name"] == "lan")["dhcp"] = None
    assert of(edit(none), "lan") == []


def test_nobody_hears_about_the_one_that_looks():
    me, you = PROBE + "34:56:01", "02:00:00:00:00:01"
    assert PROBE in SCRIPT.read_text() and PROBE in (SCRIPT.parent / "90-lcc.hotplug").read_text()
    row = lambda m: {"mac": m, "ip": "10.0.0.1"}       # noqa: E731
    snap = {"leases": [row(me), row(you)], "neighbours": [row(me)], "fdb": {"br-lan": [row(me), row(you)]}, "usage": {me: [1, 1], you: [1, 1]}}
    left = without_probe(json.loads(json.dumps(snap)))
    assert left == {"leases": [row(you)], "neighbours": [], "fdb": {"br-lan": [row(you)]}, "usage": {you: [1, 1]}}


@pytest.mark.parametrize("comes, tries, there", [(1, 1, True), (3, 3, True), (99, 4, False)])
def test_it_asks_for_an_address_until_the_time_is_up(tmp_path, comes, tries, there):
    """The DHCP client of the router gives up after three unanswered requests, however long it was told to go on."""
    script = SCRIPT.read_text()
    leased = script[script.index("leased() {"):]
    leased = leased[:leased.index("\n}\n") + 3]
    # Each time it is asked four seconds go by, the pause between two is one of them.
    r = subprocess.run(["sh", "-c", f"""
i=1; lease={tmp_path}/lease; t=100; n=0
now() {{ echo $((100 + $(cat {tmp_path}/n | wc -l) * 4)); }}
sleep() {{ :; }}
in_it() {{ echo "$*" >> {tmp_path}/n; [ "$(wc -l < {tmp_path}/n)" -ge {comes} ] && echo it > "$lease"; }}
: > {tmp_path}/n
{leased}
leased"""], capture_output=True, text=True, timeout=10)
    asked = (tmp_path / "n").read_text().splitlines()
    assert (r.returncode == 0) == there and len(asked) == tries, r.stderr
    assert [int(a.split(" -t ")[1].split()[0]) for a in asked] == [15, 11, 7, 3][:tries]


@pytest.mark.parametrize("looks, wifi, taken_back, times", [
    (["no", "ok"], "ok", False, 2), (["no", "no"], "ok", True, 2), (["ok"], "ok", False, 1),
    (["ok"], "no", True, 1)])                               # a Wi-Fi has tries of its own
def test_one_bad_look_takes_nothing_back(tmp_path, looks, wifi, taken_back, times):
    """Each look takes longer here than there is time for all of them."""
    w = tmp_path
    (w / "new").mkdir()
    (w / "new/checks").write_text("seconds 15\nnet lan 10 192.0.2.1 dns\n")
    (w / "reload").write_text("")
    (w / "checks.before").write_text("lan dns ok\nwifi_main join ok\n")
    for i, x in enumerate(looks, 1):
        (w / f"look{i}").write_text(f"lan dns {x}\n")
    here, there = SCRIPT.read_text().split('case "$1" in\nbefore)')
    (w / "check").write_text(here + f"""
now() {{ echo $((100 + 20 * $(wc -l < {w}/looked))); }}
everything() {{ echo >> {w}/looked; cat {w}/look$(($(wc -l < {w}/looked))); }}
wifi() {{ echo "wifi_main join {wifi}"; }}
uci() {{ :; }}
sleep() {{ :; }}
case "$1" in\nbefore)""" + there)
    (w / "looked").write_text("")
    r = subprocess.run(["sh", str(w / "check"), "after", str(w)], capture_output=True, text=True, timeout=20)
    assert (r.returncode == 1) == taken_back == (w / "why").exists(), r.stderr
    assert len((w / "looked").read_text().splitlines()) == times
