"""Looking for known attacks: what goes onto the router, and what is made of what it finds."""
import subprocess
import time

from lcc import attacks
from lcc.load import load_site
from lcc.logs import Logs
from lcc.render import packages
from lcc.store import Store
from test_features import files, root  # noqa: F401
from test_next import PAGES, browser, phone  # noqa: F401

SEEN = '[1:24017:5] "{}MALWARE-OTHER Possible malicious redirect - rebots.php" [Classification: Misc activity] [Priority: 3] {{TCP}} {} -> {}'
RULES = """# alert tcp any any -> any any ( msg:"MALWARE-CNC off by itself"; metadata:policy security-ips drop; sid:1; )
alert tcp any any -> any any ( msg:"SERVER-OTHER not worth it"; metadata:policy max-detect-ips drop; sid:2; )
alert tcp any any -> any any ( msg:"SERVER-OTHER maybe"; metadata:policy security-ips drop; sid:3; )
alert tcp any any -> any any ( msg:"MALWARE-CNC for sure"; metadata:policy balanced-ips drop,policy security-ips drop; sid:4; )
alert tcp any any -> any any ( msg:"MALWARE-CNC wrong here"; metadata:policy balanced-ips drop,policy security-ips drop; sid:44; )
"""


def look(mode, *ignore):
    def change(d):
        next(x for x in d["devices"] if x["role"] == "gateway")["wan"].pop("sqm", None)       # that alone would switch offloading off
        d["intrusion"] = {"mode": mode, **({"ignore": list(ignore)} if ignore else {})}
    return change


def test_only_with_it(root):
    f = files(root, change=look("off"))
    assert not [x for x in f if "intrusion" in x] and "snort" not in f["/etc/lcc/own"].content
    assert "option flow_offloading '1'" in f["/etc/config/firewall"].content and "snort3" not in packages(load_site(root / "s"), "gateway")[0]
    f = files(root, change=look("watch", 24017, 5))
    conf = f["/etc/lcc/intrusion"].content
    assert 'IGNORE="5 24017"' in conf and "MODE=watch" in conf and "192.168.10.0/24" in conf and "br-lan.20" in conf and "FIRST=40\n" in conf
    # What is offloaded passes nobody who looks at it.
    assert "option flow_offloading '0'" in f["/etc/config/firewall"].content
    assert "service snort off" in f["/etc/lcc/own"].content and "file /etc/init.d/lcc-intrusion" in f["/etc/lcc/own"].content
    assert {"snort3", "procd-ujail"} <= set(packages(load_site(root / "s"), "gateway")[0])
    assert "/etc/rc.d/S96lcc-intrusion" in f["/etc/sysupgrade.conf"].content
    assert not [x for x in files(root, "ap-hall") if "intrusion" in x]


def picked(root, tmp_path, mode, *ignore):
    f = files(root, change=look(mode, *ignore))
    (tmp_path / "intrusion").write_text(f["/etc/lcc/intrusion"].content)
    script = f["/etc/lcc/intrusion.sh"].content.replace(". /etc/lcc/intrusion", f". {tmp_path}/intrusion").partition('case "$1" in')[0] + "pick\n"
    return subprocess.run(["sh", "-c", script], input=RULES, text=True, capture_output=True, check=True).stdout.splitlines()


def test_which_attacks(root, tmp_path):
    watch = picked(root, tmp_path, "watch")
    assert [x.split()[0] for x in watch] == ["alert"] * 3 and "sid:3;" in watch[0] and 'msg:"Sure: MALWARE-CNC for sure"' in watch[1]
    block = picked(root, tmp_path, "block", 44)               # 44 is not 4
    assert [x.split()[0] for x in block] == ["alert", "block"] and 'msg:"Cut off: MALWARE-CNC for sure"' in block[1]


def test_what_a_line_says():
    f = attacks.finding("snort[7]: " + SEEN.format("Cut off: ", "192.168.20.41:38486", "203.0.113.80:80"))
    assert f == {"sid": 24017, "cut": True, "sure": True, "kind": "malware", "answer": False, "what": "Possible malicious redirect - rebots.php", "proto": "tcp",
                 "src": "192.168.20.41", "sport": 38486, "dst": "203.0.113.80", "dport": 80}
    six = attacks.finding("snort[7]: " + SEEN.format("", "2001:db8::5:443", "fd00::7:50000"))
    assert (six["src"], six["sport"], six["dst"], six["dport"], six["cut"]) == ("2001:db8::5", 443, "fd00::7", 50000, False)
    ping = attacks.finding('snort[7]: [1:1:1] "PROTOCOL-ICMP x" [Priority: 3] {ICMP} 203.0.113.80 -> 192.168.10.10')
    assert (ping["src"], ping["dport"], ping["kind"]) == ("203.0.113.80", 0, "attack")
    assert attacks.finding("snort[7]: Fatal Error, Quitting..") is None


def test_said_once_and_not_without_end(root):
    site, store, logs, now = load_site(root / "s"), Store(None), Logs(), time.time()
    cam = {"mac": "02:c1:00:00:00:05", "ip": "192.168.20.41", "hostname": "camera"}

    def poll(*lines, at=now):
        got = logs.take(site, store, "gw", {"lines": [(at, 6, "snort[1]: " + x) for x in lines]}, [cam], 1e6, at)
        return [(e["text"], e["who"], e["level"]) for e in got if e["kind"] == "attack"]
    out = SEEN.format("Cut off: ", "192.168.20.41:1", "203.0.113.80:80")
    assert poll(out, out) == [("Malware traffic at camera: Possible malicious redirect - rebots.php, cut off", cam["mac"], "bad")]
    assert poll(out, at=now + 60) == [] and len(poll(out, at=now + 7 * 3600)) == 1
    into = '[1:{}:1] "SERVER-WEBAPP login bypass" [Priority: 1] {{TCP}} 203.0.113.9:5 -> 192.168.10.10:443'
    assert poll(into.format(5), at=now + 60)[0][:2] == ("Attack on 192.168.10.10 from 203.0.113.9: login bypass", None)
    assert len(poll(*(into.format(n) for n in range(100, 200)), at=now + 90)) < attacks.MOST


def test_on_the_page(phone):
    phone.open("#/blocked?attacks")
    pane = phone.page.locator(".pane")
    pane.get_by_text("known vulnerable router login bypass attempt").wait_for()
    phone.tap("Cut off")
    pane.get_by_text("Runs once it is applied.").wait_for()
    assert "2 times" in pane.inner_text()
    pane.get_by_text("known vulnerable router login bypass attempt").tap()
    assert "203.0.113.77" in pane.inner_text()
    phone.tap("Do not look for it")
    phone.wait()
    assert phone.api()["intrusion"]["ignore"] == [43287]
    assert pane.locator(".svc").count() == 1 and "Not looked for" in pane.inner_text()
    phone.tap("Only tell")
    phone.wait()
    assert phone.api()["intrusion"] == {"mode": "watch", "ignore": [43287]}
    phone.open("#/log")
    assert "Attack on nas from 203.0.113.77" in phone.page.locator("body").inner_text()
