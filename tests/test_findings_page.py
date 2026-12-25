"""The page "What needs doing" on a phone: every kind of finding there is, what
can be done about it, and what it says when nobody looks."""
import os
import re
import time
from typing import get_args

import pytest

from lcc import attacks, findings, model
from lcc.demo import CLIENTS
from lcc.load import load_site
from test_next import browser, phone  # noqa: F401

CAM = {"mac": "02:c1:00:00:00:05", "ip": "192.168.20.41", "hostname": "camera-yard"}
IP = CAM["ip"]
PACKET = {"mac": CAM["mac"], "src": IP, "who": "camera-yard", "dst": "192.168.10.10"}
SNORT = 'snort[1]: [1:{}:3] "{}" [Classification: x] [Priority: 1] {{TCP}} {} -> {}'
# The same word in both languages, or a name.
SAME = {"ms", "DHCP", "VPN", "WLAN", "Status", "Name", "Internet", "Port", "Start", "OK", "Text", "Test"}


def everything(site, now):
    """One of each kind, and of those that say different things one of each."""
    f = lambda sid, what, a, b: findings.snort(attacks.sides(site, attacks.finding(SNORT.format(sid, what, a, b)), {IP: CAM, "192.168.10.10": {"mac": "02:00:00:00:00:10", "name": "nas"}}), now)     # noqa: E731
    return [f(1, "Cut off: MALWARE-CNC beacon", IP + ":5", "203.0.113.9:80"), f(2, "PROTOCOL-FTP odd", IP + ":5", "203.0.113.9:21"), f(3, "SERVER-WEBAPP bypass", "203.0.113.9:5", IP + ":443"),
            f(4, "OS-WINDOWS share probe", IP + ":5", "192.168.10.10:445"), findings.address(PACKET | {"dst": "203.0.113.9"}, "feodo", now), findings.login("gw", IP, CAM, True, now),
            findings.login("gw", "203.0.113.9", None, False, now), findings.dhcp("things", IP, CAM["mac"], "camera-yard", now), findings.air("Demo", "0a:5e:00:00:00:21", "ap-hall", now),
            findings.scan(PACKET, "ports", 40, now), findings.scan(PACKET, "addresses", 41, now), findings.decoy(PACKET, True, now), findings.access("gw", IP, CAM, None, False, now),
            findings.access("ap-hall", IP, CAM, "laptop", True, now), findings.upload(CAM["mac"], "camera-yard", 9_000_000_000, 100_000_000, now), findings.router("things", PACKET, now),
            findings.name(CAM, IP, "bad.example", "x.bad.example", True, now), findings.made_up(CAM, IP, ["qkzjw.example", "wvxqp.example"], now), findings.hidden(CAM, IP, "tunnel.example", 90, now),
            findings.own_dns(CAM, IP, "doh.example", "doh.example", now), findings.calls(CAM, IP, "198.51.100.7", 8080, 600, True, now), findings.many(CAM, IP, 23, True, ["203.0.113.1", "203.0.113.2"], now),
            findings.many(CAM, IP, 445, False, ["192.168.10.77"], now), findings.mail(CAM, IP, ["203.0.113.25", "203.0.113.26"], now), findings.opened(CAM, IP, 23, True, True, now),
            findings.opened(CAM, IP, 5555, False, False, now), findings.report(CAM, "Scanner", "a file with a virus", now)]


@pytest.fixture
def asked(phone):  # noqa: F811
    """What the page looks up in its dictionary and does not find."""
    missing = set()
    phone.page.expose_function("notThere", lambda key: missing.add(key))

    def instrumented(route):
        r = route.fetch()
        body = r.text()
        was = "const text = Object.hasOwn(TEXT, key)"
        assert was in body
        route.fulfill(response=r, body=body.replace(was, "if (lang === 'de' && !Object.hasOwn(TEXT, key)) window.notThere(key);\n  " + was))
    phone.page.route("**/lang.js*", instrumented)
    yield missing
    if os.environ.get("MISSING"):
        open(os.environ["MISSING"], "a").write("\n".join(missing) + "\n")


def store_of(phone):  # noqa: F811
    ctl = phone.app.state.controller
    return ctl.store("demo"), load_site(ctl.site_dir("demo"), ctl.cfg.vault_password_file)


def clean(store):
    with store.lock, store.db:
        store.db.execute("delete from findings")


def speak(phone, lang):  # noqa: F811
    phone.open("#/map")
    phone.page.evaluate("l => localStorage.setItem('lcc.look', JSON.stringify({lang: l}))", lang)
    phone.page.reload()
    phone.page.locator("main").wait_for()


def rows(phone):  # noqa: F811
    phone.page.evaluate("location.hash = '#/findings'")
    phone.page.locator("main .svc .still").nth(1).wait_for()
    phone.wait(500)
    return phone.page.locator("main .svc .still")


def test_every_kind_says_what_it_is(phone, asked):  # noqa: F811
    store, site = store_of(phone)
    clean(store)
    hits = everything(site, time.time())
    kinds = set(get_args(model.Fine.model_fields["kind"].annotation))
    assert {h["kind"] for h in hits} == kinds
    # Each at a device of its own, or they would agree with each other.
    for i, h in enumerate(hits):
        h["whose"] = f"02:c2:00:00:00:{i:02x}" if h["role"] == "suspect" else h["whose"]
    findings.book(site, store, hits)
    for lang in ("en", "xx", "de"):
        speak(phone, lang)
        asked.clear()
        all_of = rows(phone)
        assert all_of.count() == len(hits) + 2
        told = set()
        for i in range(all_of.count()):
            all_of.nth(i).tap()
            box = phone.page.locator(".behind")
            box.wait_for()
            text = all_of.nth(i).inner_text() + "\n" + box.inner_text()
            assert not re.search(r"\bundefined\b|\bNaN\b|\[object |\bnull\b|Invalid Date|\{\d\}", text), text
            assert phone.page.evaluate("document.documentElement.scrollWidth") <= 390, text
            told.add(box.inner_text())
            if lang == "xx":
                r = text
                while (n := re.sub(r"⟦[^⟦⟧]*⟧", " ", r)) != r:
                    r = n
                left = [w for w in re.findall(r"[^\W\d_]\w{2,}", re.sub(r"\S+[./:]\S+", " ", r)) if w not in
                        "camera yard nas Demo hall Scanner file with virus December November October January February March April May June July August September".split()
                        and w.lower() not in "beacon odd bypass share probe tunnel example feodo ago min days".split()]
                assert not left, text
            all_of.nth(i).tap()
            box.wait_for(state="detached")
        assert len(told) >= len(hits), "two kinds say the same"
        assert not {k for k in asked if k not in SAME}, lang
    # What the settings call them.
    speak(phone, "en")
    said = phone.page.evaluate("""async (l) => { const m = await import(document.querySelector("script[src]").src.replace("app.js", "findings.js")); return l.map(m.kindTitle) }""", sorted(kinds))
    assert not set(said) & kinds and len(set(said)) == len(kinds)


def test_the_settings_are_there_in_german(phone, asked):  # noqa: F811
    speak(phone, "de")
    for where in ("detection", "attacks"):
        phone.page.evaluate("h => location.hash = h", f"#/blocked?{where}")
        phone.wait(500)
        assert phone.page.evaluate("document.documentElement.scrollWidth") <= 390
    assert not {k for k in asked if k not in SAME}


def test_two_signs_are_one_thing_to_do(phone):  # noqa: F811
    store, site = store_of(phone)
    clean(store)
    now = time.time()
    findings.book(site, store, [findings.snort(attacks.sides(site, attacks.finding(SNORT.format(1, "MALWARE-CNC beacon", IP + ":5", "203.0.113.9:80")), {IP: CAM}), now),
                                findings.calls(CAM, IP, "203.0.113.9", 80, 600, True, now), findings.upload("02:c1:00:00:00:02", "phone-ben", 9_000_000_000, 100_000_000, now)])
    phone.wait(100)
    assert phone.api("/live")["open_findings"] == 2
    speak(phone, "en")
    r = rows(phone)
    assert [r.nth(i).inner_text().splitlines()[0] for i in range(r.count())] == ["camera-yard", "phone-ben", "What is looked for", "Dealt with"]
    r.nth(0).tap()
    text = phone.page.locator(".behind").inner_text()
    assert "Two different signs" in text and "beacon" in text and "Every 10 minutes" in text
    phone.tap("Isolate for a day")
    phone.wait(800)
    assert [x["mac"] for x in phone.api("/live")["isolated"]] == [CAM["mac"]]
    assert "Isolated until" in phone.page.locator(".behind").inner_text()
    phone.tap("Let it back in")
    phone.wait(800)
    assert not phone.api("/live")["isolated"]
    # Both of them are done, not only the one that gives it its name.
    phone.tap("Done")
    phone.wait(800)
    assert {f["state"] for f in store.findings("whose = ?", (CAM["mac"],))} == {"done"} and phone.api("/live")["open_findings"] == 1


def test_fine_here_stays_when_something_else_is_changed(phone):  # noqa: F811
    store, site = store_of(phone)
    clean(store)
    findings.book(site, store, [findings.upload(CAM["mac"], "camera-yard", 9_000_000_000, 100_000_000, time.time())])
    speak(phone, "en")
    rows(phone).nth(0).tap()
    phone.tap("Fine here")
    phone.wait(800)
    assert "camera-yard" not in rows(phone).nth(0).inner_text()
    fine = phone.api()["detection"]["fine"]
    assert [(f["kind"], f["who"]) for f in fine] == [("upload", CAM["mac"])]
    phone.page.evaluate("location.hash = '#/blocked?detection'")
    phone.wait(400)
    phone.flip("Connections")
    phone.wait(800)
    d = phone.api()["detection"]
    assert d["connections"] is True and d["fine"] == fine
    phone.page.get_by_label("Remove camera-yard: Sent much more than usual").tap()
    phone.wait(800)
    assert not phone.api()["detection"].get("fine")


def test_an_isolated_device_can_come_back_without_a_finding(phone):  # noqa: F811
    store, _ = store_of(phone)
    clean(store)
    phone.open("#/map")
    phone.page.evaluate("async (mac) => (await import('./store.js')).api('POST', 'sites/demo/isolated', { mac, hours: 3 })", CAM["mac"])
    speak(phone, "en")
    r = rows(phone)
    r.nth(0).tap()
    phone.tap("Let it back in")
    phone.wait(800)
    assert not phone.api("/live")["isolated"]


def test_it_says_when_nobody_looks(phone):  # noqa: F811
    """A quiet page means something only if somebody looked."""
    store, _ = store_of(phone)
    clean(store)
    live = phone.api("/live")
    speak(phone, "en")

    def say(detectors, **doc):
        phone.page.route("**/live*", lambda route: route.fulfill(json=live | {"detectors": detectors, "isolated": [], "open_findings": 0}))
        phone.page.route(re.compile(r"/api/sites/demo$"), lambda route: route.fulfill(json=route.fetch().json() | doc))
        phone.page.reload()
        r = rows(phone)
        out = phone.page.locator("p.lead").inner_text(), r.nth(0).inner_text().splitlines()[-1]
        phone.page.unroute("**/live*")
        phone.page.unroute(re.compile(r"/api/sites/demo$"))
        return out
    one = lambda i, ok, why="", tell=True: {"id": i, "ok": ok, "why": why, "tell": tell}                    # noqa: E731
    on = {"intrusion": {"mode": "watch"}, "threat_blocking": {"enabled": True, "feeds": ["feodo"]}, "detection": {"names": True, "connections": True, "decoys": ["192.168.10.250"], "ports": ["lan"]}}
    good = [one("snort", True), one("rules", True), one("names", True), one("connections", True), one("list:feodo", True), one("outward", False, "none of the lists looks at what goes out", False)]
    assert say(good, **on) == ("Nothing. Every detector works.", "all works")
    assert say([one("snort", False, "Snort does not run"), *good[1:]], **on) == ("Nothing was found, but not every detector works.", "1 not working")
    assert say([one("snort", None), *good[2:]], **on) == ("Nothing was found.", "6 of 7 work")
    off = {"intrusion": {"mode": "off"}, "threat_blocking": {"enabled": False}, "detection": {}, "firewall": phone.api()["firewall"] | {"log": False}}
    assert say([], **off) == ("Nothing is looked for yet.", "all off")


def test_the_test_of_the_detection(phone):  # noqa: F811
    phone.open("#/map")
    phone.page.evaluate("async () => { const s = await import(document.querySelector('script[src]').src.replace('app.js', 'store.js')); while (!s.store.doc) await new Promise((r) => setTimeout(r, 50)); await s.editSection('intrusion', { mode: 'watch' }); }")
    r = rows(phone)
    r.nth(r.count() - 2).tap()
    phone.tap("Test the detection")
    phone.page.get_by_text("Snort found it").wait_for()
    assert not phone.page.locator("main .err").count()


def test_what_the_controller_says_of_a_detector_is_there_in_german():
    """The reasons of health.py and trial.py: the page shows them by themselves."""
    from pathlib import Path

    from lcc import health, trial
    from lcc.words import german
    code = lambda m: Path(m.__file__).read_text()                                          # noqa: E731
    why = re.findall(r'"((?:the|there|its|it|they|Snort|refused|none|a) [^"]{6,})"', code(health)) + [*trial.WHY.values()] + re.findall(r'"([^"{]+ [^"{]+)"\)', code(trial).partition("def go(")[2].partition("def add(")[0])
    said = [re.sub(r"\{[^}]*\}", "7", t) for t in why]
    assert len(said) > 20 and "messages about known attacks are switched off" in said
    assert not [t for t in said if german(t) == t]


def test_the_demo_has_something_to_show(phone):  # noqa: F811
    store, site = store_of(phone)
    kinds = {f["kind"] for f in store.findings()}
    assert {"malware", "calls", "name", "upload", "attack", "air"} <= kinds and findings.waiting(site, store) == 5
    assert {c[0] for c in CLIENTS} >= {f["whose"] for f in store.findings("role = 'suspect'")}
