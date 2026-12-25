"""What devices look up, as a sign of what is on them. The names are made up."""
import io
import random
import subprocess
import time
import urllib.error
from pathlib import Path

import pytest

from lcc import health, names
from lcc.fetched import Daily
from lcc.load import edit_site, load_site
from lcc.monitor import Monitor
from lcc.store import Store
from lcc.transport import Ssh
from lcc.words import german
from test_features import files, root  # noqa: F401

M, IP, NOW = "02:00:00:00:00:10", "192.168.10.10", 1_790_000_000.0
PHONE = {"mac": "02:c1:00:00:00:09", "ip": "192.168.20.41", "hostname": "phone"}
BY_IP = {PHONE["ip"]: PHONE}
LETTERS = "abcdefghijklmnopqrstuvwxyz"


@pytest.fixture
def look(root, tmp_path):          # noqa: F811
    edit_site(root / "s", lambda d: d.__setitem__("detection", {"names": True, "lists": ["https://lists.example/bad.txt"]}))
    site, n = load_site(root / "s"), names.Names(tmp_path, lambda url: ["bad.example", "x.shared.example"] if "bad" in url else ["dns.example"])
    for u in n.wanted(site):
        assert n.lists.renew(u, NOW)

    def go(asked, at=0.0, ip=PHONE["ip"]):
        return [(h["kind"], h["subject"], h["severity"]) for h in n.judge(site, {ip: asked}, BY_IP, NOW + at)]
    go.names, go.site = n, site
    return go


def test_a_name_on_the_list(look):
    assert look({"www.bad.example": [2, 0, 0, 0], "notbad.example": [1, 0, 0, 0], "shared.example": [1, 0, 0, 0], "a.x.shared.example": [1, 1, 0, 0]}) == [
        ("name", "bad.example", "likely"), ("name", "x.shared.example", "likely")]
    [h] = look.names.judge(look.site, {PHONE["ip"]: {"www.bad.example": [2, 2, 0, 0]}}, BY_IP, NOW)
    assert h["whose"] == PHONE["mac"] and h["who"] == "phone" and h["others"] == ["www.bad.example"] and h["more"] == {"cut": True}
    # What the router asks itself is nobody's fault, and the two old figures are enough.
    assert look({"bad.example": [1, 0, 0, 0]}, ip="127.0.0.1") == [] and look({"bad.example": [1, 0]}, ip="192.168.10.77") == [("name", "bad.example", "likely")]


def test_a_server_of_its_own(look):
    assert look({"dns.example": [1, 0, 0, 0]}) == [("own-dns", "dns.example", "look")] and look({"dns.example": [1, 1, 0, 0]}) == []


def made_up(n, seed=1, tld="example"):
    r = random.Random(seed)
    return ["".join(r.choices(LETTERS + "0123456789", k=14)) + "." + tld for _ in range(n)]


def test_names_that_do_not_exist(look):
    many = made_up(40)
    assert look({x: [1, 0, 0, 0] for x in many}) == []                                  # they exist
    assert look({x: [1, 0, 1, 0] for x in many[:15]}) == []
    assert look({x: [1, 0, 1, 0] for x in many[15:]}, at=1800) == [("made-up", "made-up", "likely")]
    assert look({x: [1, 0, 1, 0] for x in many[:15]}, at=1860) == []                    # it begins anew
    assert look({x: [1, 0, 1, 0] for x in many[15:30]}, at=1860 + 3700) == []           # and forgets after an hour


def test_what_people_mistype_or_a_scanner_asks(look):
    real = ["weather-berlin", "gardenbooks", "steuerberater", "football-news", "photoalbum", "kindergarten", "winterurlaub", "carpenter", "newsletter", "marketing"]
    assert look({f"{a}{b}.example": [1, 0, 1, 0] for a in real for b in ("", "24", "online", "shop")}) == []
    assert look({f"{x}.zen.spamhaus.org": [1, 0, 1, 0] for x in made_up(400)}) == []       # one name with many before it
    assert look({f"{x}.{look.site.dns.domain}": [1, 0, 1, 0] for x in made_up(400)}) == []
    assert look({"nosuchname": [1, 0, 5, 0]}) == []


def test_data_in_names(look):
    long = lambda n, k=40, under="tunnel.example": {"".join(random.Random(i).choices(LETTERS, k=k)) + f".{under}": [0, 0, 0, 1] for i in range(n)}     # noqa: E731
    assert look(long(200)) == [] and look(long(200), at=60) == []                       # the same ones again
    assert look(long(320), at=90) == [("hidden", "tunnel.example", "likely")]
    assert look(long(400, 12)) == [] and look(long(400, under="e5.sk")) == []
    assert look({"<name unprintable>": [0, 0, 0, 200]}, at=5000) == [] and look({"<name unprintable>": [0, 0, 0, 200]}, at=5030) == [("hidden", "?", "likely")]


@pytest.mark.parametrize("name, registered", [("a.b.example.com", "example.com"), ("shop.example.co.uk", "example.co.uk"), ("example.co.uk", "example.co.uk"),
                                              ("t.co", "t.co"), ("a.net.de", "a.net.de"), ("a.b.info", "b.info"), ("host", "host")])
def test_what_somebody_registered(name, registered):
    assert names.of(name) == registered


def test_reading_a_list():
    assert names.read("# a list\n! of another kind\n\nBad.Example\n*.wild.example # why\n0.0.0.0 host.example\n||ads.example^\ncom\n-x.example\n1.2.3.4\nbad.example\n") == [
        "bad.example", "wild.example", "host.example", "ads.example"]


@pytest.mark.parametrize("answer, why", [
    (urllib.error.HTTPError("u", 404, "", None, None), "answers 404"), (OSError("x"), "could not be fetched"), (b"<html>\n", "no names"), (b"a.example\n" * 100, "bigger")])
def test_a_list_that_is_none(answer, why, monkeypatch):
    def urlopen(*a, **k):
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(answer)
    monkeypatch.setattr(names, "BIG", 500)
    monkeypatch.setattr(names.urllib.request, "urlopen", urlopen)
    with pytest.raises(RuntimeError, match=why):
        names.fetch("https://lists.example/x")


def test_the_old_list_stays(tmp_path):
    asked, answer = [], [["a.example"], RuntimeError("the server answers 500"), ["b.example"]]

    def get(what):
        asked.append(what)
        if isinstance(answer[0], Exception):
            raise answer.pop(0)
        return answer.pop(0)
    d = Daily(tmp_path, "names", get)
    assert d.renew("u", NOW) and not d.renew("u", NOW + 80_000) and len(asked) == 1
    assert not d.renew("u", NOW + 90_000) and d.load("u") == ["a.example"] and d.why == {"u": "the server answers 500"} and d.at("u") == NOW
    assert not d.renew("u", NOW + 91_000) and len(asked) == 2                            # not again within the hour
    assert d.renew("u", NOW + 94_000) and d.load("u") == ["b.example"] and not d.why
    assert [f.name for f in tmp_path.iterdir()] == [d.file("u").name]


# --- from the poll to the message ----------------------------------------------

def test_a_poll(root, look):          # noqa: F811
    asked = {IP: {"www.bad.example": [1, 0, 0, 0], "secret.example": [1, 0, 0, 0]}}

    def poll(site, name):
        if name != "gw":
            raise RuntimeError("off")
        return {"time": time.time(), "netdevs": {}, "wifi": [], "interfaces": {}, "fdb": {}, "leases": [], "neighbours": [{"ip": IP, "mac": M, "device": "br-lan.10"}],
                "system": {}, "names": dict(asked)}
    m = Monitor(lambda: ["s"], lambda x: load_site(root / x), lambda x: set(), Ssh(), 30, poll)
    m.names = look.names
    m.poll_site("s")
    m.poll_site("s")
    s = m.store("s")
    text = "nas looked up bad.example, which is on a list of dangerous names"
    assert [e["text"] for e in s.events(20) if e["kind"] == "attack"] == [text]
    assert german(text) == "nas hat nach bad.example gefragt, das auf einer Liste gefährlicher Namen steht"
    [f] = s.findings()
    assert (f["kind"], f["whose"], f["severity"], f["n"], f["evidence"]["others"]) == ("name", M, "likely", 2, ["www.bad.example"])
    # Nothing of the rest is anywhere: not in the store, not in what a program can ask for.
    assert s.looked_up(None, 0) == [] and "secret" not in str(m.snaps("s")) + str(m.live("s", load_site(root / "s"))) and "secret" not in "".join(s.db.iterdump() if hasattr(s, "db") else [])
    edit_site(root / "s", lambda d: d["detection"].__setitem__("fine", [{"kind": "name", "what": "bad.example"}]))
    m.poll_site("s")
    assert s.findings()[0]["n"] == 3 and len([e for e in s.events(20) if e["kind"] == "attack"]) == 1


def test_a_click_is_one_thing(root, look):          # noqa: F811
    from lcc import findings
    s, p = Store(None), {"mac": PHONE["mac"], "src": PHONE["ip"], "who": "phone", "dst": "203.0.113.9"}
    one = [findings.name(PHONE, PHONE["ip"], "bad.example", "bad.example", False, NOW), findings.address(p, "hagezi", NOW)]
    assert findings.book(look.site, s, one) == [] and {f["severity"] for f in s.findings()} == {"likely"}
    snort = {"kind": "malware", "sid": 1, "from_inside": True, "sure": False, "mac": PHONE["mac"], "ip": PHONE["ip"], "who": "phone", "other": "203.0.113.9", "what": "x", "cut": False}
    assert len(findings.book(look.site, s, [findings.snort(snort, NOW)])) == 1


def test_its_health(look):
    now = time.time()
    said = lambda *lists, **more: {d["id"]: (d["ok"], d["why"]) for d in health.detectors(look.site, {"name_lists": list(lists)} | more, now) if "names" in d["id"]}   # noqa: E731
    assert said({"at": now - 60, "why": None}) == {"names": (True, ""), "all names": (True, "")}
    assert said({"at": 0, "why": None})["names"] == (None, "") and said({"at": 0, "why": "the server answers 404"})["names"] == (False, "the server answers 404")
    assert said({"at": now - 4 * 86400, "why": "the server answers 404"})["names"] == (False, "the list is 4 days old")
    assert said({"at": now, "why": None}, names_cut=True)["all names"] == (False, "there are more than the router can note")
    assert "names" not in {d["id"] for d in health.detectors(look.site.model_copy(update={"detection": type(look.site.detection)()}), {}, now)}


# --- the router ----------------------------------------------------------------

def test_what_the_router_gets(root):          # noqa: F811
    assert not any("names" in f for f in files(root))
    f = files(root, change=lambda d: d.__setitem__("detection", {"names": True}))
    assert "option logqueries '1'" in f["/etc/config/dhcp"].content and "file /etc/lcc/names.sh" in f["/etc/lcc/own"].content and "/etc/rc.d/S18lcc-names" in f["/etc/sysupgrade.conf"].content
    assert "/etc/lcc/names.sh" in files(root, change=lambda d: d.__setitem__("history", {"names": ["lan"]}))


def test_the_list_on_the_router_has_an_end(tmp_path):
    log = tmp_path / "names.log"
    script = (Path(names.__file__).parent / "files/lcc-names").read_text().replace("/tmp/lcc-names.log", str(log))
    log.write_text("x" * 900)
    p = subprocess.Popen(["sh", "-c", script], env={"EVERY": "0.1", "MOST": "1000", "PATH": "/usr/bin:/bin"})
    try:
        time.sleep(0.5)
        assert log.stat().st_size == 900
        log.write_text("x" * 1100)
        time.sleep(0.5)
        assert log.stat().st_size == 0 and (tmp_path / "names.log.cut").exists()
    finally:
        p.kill()
