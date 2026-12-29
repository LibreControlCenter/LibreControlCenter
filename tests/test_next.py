"""The page at /next/ on a phone, in a real browser, against the simulated
devices. Every line of every page is opened once; what can be said, tapped and
typed is looked up in the site afterwards."""

import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

pw = pytest.importorskip("playwright.sync_api")
from test_ui import serve  # noqa: E402

from lcc.server import Config, create_app  # noqa: E402

PAGES = ["#/" + p for p in ("map", "devices", "hardware", "networks", "wifi", "internet", "dns", "vpn", "rules", "ports", "blocked", "findings", "users", "fwlog", "devlog", "log", "settings", "sites", "menu", "review")]
DEMO = Path(__file__).parent.parent / "examples" / "demo"


class Phone:
    def __init__(self, page, base):
        self.page, self.base, self.errors = page, base, []
        page.set_default_timeout(6000 * float(os.environ.get("LCC_SLOW", 1)))
        page.on("pageerror", lambda e: self.errors.append(str(e)))
        page.on("console", lambda m: "Content Security Policy" in m.text and self.errors.append(m.text))
        self.sent, self.through = 0, 0                 # what the page saves, and what has been answered
        page.on("request", lambda r: r.method != "GET" and self._count("sent"))
        for ended in ("requestfinished", "requestfailed"):
            page.on(ended, lambda r: r.method != "GET" and self._count("through"))

    def _count(self, what):
        setattr(self, what, getattr(self, what) + 1)

    def api(self, path=""):
        return json.load(urllib.request.urlopen(f"{self.base}api/sites/demo{path}"))

    def wait(self, ms=500):
        self.page.wait_for_timeout(ms * float(os.environ.get("LCC_SLOW", 1)))        # a machine that is slower than ours
        # And until it has arrived what the page is saving, on a busy one too.
        end = time.time() + 15
        while self.sent > self.through and time.time() < end:
            self.page.wait_for_timeout(50)
            if self.sent == self.through:
                self.page.wait_for_timeout(200)        # shown as well

    def open(self, where):
        self.page.goto(self.base + "next/" + where)
        self.page.reload()
        self.page.locator("main").wait_for()
        self.wait(400)
        end = time.time() + 15                         # a busy machine takes longer to load what it shows
        while self.page.locator("main").get_by_text("Loading…", exact=True).count() and time.time() < end:
            self.page.wait_for_timeout(100)

    def tap(self, name, exact=True, inside="body"):
        self.page.locator(inside).get_by_role("button", name=name, exact=exact).first.tap()
        self.wait()

    def fill(self, label, value):
        e = self.page.get_by_label(label, exact=True).locator("visible=true").first
        e.fill(value)
        e.blur()
        self.wait()

    def flip(self, name):
        self.page.get_by_role("switch", name=name).first.tap()
        self.wait()

    def say(self, text):
        self.page.keyboard.press("Escape")
        self.page.get_by_role("button", name="Search").tap()
        self.page.get_by_label("Find, or say what should change").fill(text)
        self.wait(250)
        return self.page.locator(".found").inner_text()

    def clients_in(self, net):
        self.open(f"#/devices?by:net:{net}")
        return self.page.locator("a.tr b").all_inner_texts()

    def client(self, name):
        return next(c for c in self.api()["clients"] if c["name"] == name)


@pytest.fixture(scope="module")
def browser():
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except pw.Error as e:
            pytest.skip(f"no Chromium: {e}")
        yield b
        b.close()


@pytest.fixture
def phone(tmp_path, browser):
    root = tmp_path / "sites"
    shutil.copytree(DEMO, root / "demo")
    for args in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "start"]):
        subprocess.run(["git", "-C", str(root), *args], check=True)
    with serve(app := create_app(Config(root, monitor_interval=2, demo=True))) as base:
        for _ in range(40):
            if (json.load(urllib.request.urlopen(f"{base}api/sites/demo/live")).get("clients")):
                break
            __import__("time").sleep(0.25)
        context = browser.new_context(viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True)
        p = Phone(context.new_page(), base)
        p.app = app
        yield p
        context.close()
        assert not p.errors


def test_every_line_opens(phone):
    doc = phone.api()
    pages = PAGES + ["#/devices?week", "#/config/gw?running", "#/config/gw?diff", "#/config/gw?source"]
    pages += [f"#/networks/{n['name']}" for n in doc["networks"]] + ["#/devices/nas"]
    opened = 0
    phone.open("#/map")
    for where in pages:
        phone.page.evaluate("h => location.hash = h", where)
        phone.wait(250)
        lines = phone.page.locator("button.ln-h")
        for i in range(lines.count()):
            name = lines.nth(i).locator("b").inner_text()
            lines.nth(i).tap()                                 # it covers the list, and Back brings that back
            phone.wait(100)
            pane = phone.page.locator(".pane")
            assert pane.locator("h2").first.inner_text() == name, (where, i)
            assert len(pane.inner_text()) > len(name) + 7, (where, i)
            assert phone.page.evaluate("document.documentElement.scrollWidth") <= 390, (where, i)
            phone.page.go_back()
            pane.wait_for(state="detached")
            opened += 1
    assert opened > 30, opened


def test_addresses_from_before_still_lead_there(phone):
    """Links in messages and bookmarks: each old one ends on its line."""
    phone.open("#/map")
    pages = phone.page.evaluate("""async () => (await import(document.querySelector("script[src]").src.replace("app.js", "route.js"))).PAGE""")
    assert len(pages) > 8
    for page, ids in pages.items():
        for i in ids:
            for old in ("security", "router"):
                phone.page.evaluate("h => location.hash = h", f"#/{old}?{i}")
                phone.wait(60)
                assert phone.page.evaluate("location.hash") == f"#/{page}?{i}"
    for old, new in (("#/security", "#/rules"), ("#/router", "#/settings"), ("#/networks/lan?wifi:x", "#/wifi?wifi:x"), ("#/networks/lan?add-wifi", "#/wifi?add-wifi:lan")):
        phone.page.evaluate("h => location.hash = h", old)
        phone.wait(60)
        assert phone.page.evaluate("location.hash") == new


def pull(phone, far, start=200):
    """A finger that goes down the page by so much."""
    cdp = phone.page.context.new_cdp_session(phone.page)

    def touch(kind, y):
        cdp.send("Input.dispatchTouchEvent", {"type": kind, "touchPoints": [] if y is None else [{"x": 180, "y": y}]})
    touch("touchStart", start)
    for n in range(1, 11):
        touch("touchMove", start + far * n / 10)
    said = phone.page.locator(".pull").inner_text()
    touch("touchEnd", None)
    return said


def test_pulling_down_reads_everything_again(phone):
    asked = []
    phone.app.state.controller.monitor.interval = 3600                # nothing comes by itself any more
    phone.open("#/devices")
    phone.wait(2500)
    phone.page.on("request", lambda r: asked.append(r.url.split("/api/")[-1]))
    before = phone.api("/live")["time"], phone.api("/live")["devices"]["gw"]["last_seen"]
    assert pull(phone, 60) == "Pull to read again"
    phone.wait(400)
    assert not any("now=1" in a for a in asked) and phone.page.locator(".pull").bounding_box()["height"] < 1
    # Somebody else changes something, and this page has not heard of it.
    urllib.request.urlopen(urllib.request.Request(f"{phone.base}api/sites/demo/clients/pulled", method="PUT", headers={"content-type": "application/json"},
                                                  data=json.dumps({"mac": "02:00:00:00:00:77", "network": "lan", "host": 77}).encode()))
    assert not phone.page.get_by_text("pulled").count()
    assert pull(phone, 200) == "Let go to read again"
    phone.page.get_by_text("pulled").first.wait_for(timeout=6000)
    assert "sites/demo/live?now=1" in asked and phone.api("/live")["devices"]["gw"]["last_seen"] > before[1]
    # In the middle of a page it only scrolls.
    asked.clear()
    phone.page.evaluate("scrollTo(0, 300)")
    pull(phone, 200)
    phone.wait(400)
    assert not any("now=1" in a for a in asked)


def test_a_wifi_with_a_switch_shows_what_the_router_does(phone):
    """What the site allows is one thing, what is sent another: the page shows
    the second, and switches it without a change to the site and without an apply."""
    phone.open("#/networks/visitors?wifi:visitors")
    flip = phone.page.locator(".in-sheet").get_by_role("switch").first
    assert flip.get_attribute("aria-checked") == "true"
    before = phone.api("/pending")
    for want in ("false", "true", "false"):
        flip.tap()
        phone.page.locator(f'.in-sheet [role=switch][aria-checked="{want}"]').first.wait_for(timeout=8000)
        phone.page.locator(".toast", has_text=f"is {'on' if want == 'true' else 'off'}").wait_for(timeout=8000)
        assert flip.get_attribute("aria-checked") == want
        assert any(w["ssid"] == "Demo-Visitors" for d in phone.api("/live")["devices"].values() for w in d.get("wifi") or []) == (want == "true")
    assert phone.api("/pending") == before
    phone.open("#/networks/visitors")
    assert "off right now" in phone.page.locator("main").inner_text()


def test_somebody_new(phone):
    mac = next(c["mac"] for c in phone.api("/live")["clients"] if not c["known"])
    phone.open(f"#/devices?add-device:{mac.replace(':', '%3A')}")
    text = phone.page.locator(".sheet").inner_text()
    assert all(w in text for w in ("Add as a client", "Pause", "Ban"))
    phone.tap("Ban No address", exact=False)
    phone.page.locator(".sheet .btn.danger").tap()
    phone.wait(900)
    assert phone.api()["banned"][0]["mac"] == mac
    phone.open("#/security?door")
    phone.tap("Unban")
    assert not phone.api().get("banned")


def test_a_password_of_ones_own(phone):
    phone.open("#/map")
    phone.say("new guest Anna for 2 days")
    phone.tap("Go there")
    assert phone.page.get_by_label("Name", exact=True).input_value() == "Anna"
    phone.tap("Create password")
    anna = next(g for g in phone.api("/credentials") if g["name"] == "Anna")
    assert anna["wlan"] == "visitors" and 172000 < anna["until"] - anna["made"] < 173000
    pane = phone.page.locator(".opt-in")
    assert pane.locator(".qr svg").bounding_box()["width"] > 200 and len(pane.locator(".pass").inner_text()) == 14
    phone.open("#/devices")
    clara = phone.page.locator("a.tr", has_text="Clara")
    assert "Galaxy-Tab" in clara.inner_text()
    clara.tap()
    phone.wait()
    phone.page.locator("dialog, .sheet").get_by_role("link", name="Clara").tap()
    phone.wait()
    phone.tap("Revoke")
    phone.tap("Revoke")
    assert "Clara" not in [g["name"] for g in phone.api("/credentials")]


def test_a_login_is_paused_and_resumed(phone):
    clara = lambda: next(g for g in phone.api("/credentials") if g["id"] == "p1clara")                 # noqa: E731
    here = lambda: "Galaxy-Tab" in json.dumps(phone.api("/live")["clients"])                           # noqa: E731
    row = phone.page.locator(".opt-row", has_text="Clara")
    phone.open("#/wifi?logins:visitors:p1clara")
    word = phone.page.locator(".opt-in .pass").inner_text()
    phone.tap("Pause")
    phone.wait(900)
    phone.app.state.controller.monitor.poll_site("demo")
    assert clara()["paused"] and "paused since" in row.inner_text() and not phone.page.locator(".opt-in .qr").count() and not here()
    phone.tap("Resume")
    phone.wait(900)
    phone.app.state.controller.monitor.poll_site("demo")
    assert not clara()["paused"] and phone.page.locator(".opt-in .pass").inner_text() == word and here()

    # Its time is over: it says for how long before it goes on.
    store = phone.app.state.controller.store("demo")
    store.put_credential(next(c for c in store.credentials() if c["id"] == "p1clara") | {"until": int(time.time()) - 60, "paused": int(time.time()) - 60})
    phone.app.state.controller.monitor.poll_site("demo")
    phone.open("#/wifi?logins:visitors:p1clara")
    assert "ran out, paused since" in row.inner_text() and not phone.page.get_by_role("button", name="Resume").count()
    phone.page.get_by_role("group", name="Resume, valid for").get_by_role("button", name="3 days").tap()
    phone.wait(900)
    assert not clara()["paused"] and clara()["until"] > time.time() + 200000


OUTSIDE = """() => [...document.querySelectorAll(".elsewhere, .pane, .opt-in, .sheet")].map((e) => {
  const copy = e.cloneNode(true); copy.querySelectorAll("option, .qr, .pass").forEach((x) => x.remove()); return copy.textContent; }).join(" ")"""


def test_a_phone_with_a_new_address(phone):
    """Whether a password is only its own is asked once. Then there is a list of
    the addresses it was recognised under, and one of them can be taken back."""
    ctl, mac, ben = phone.app.state.controller, "02:c1:00:00:00:03", "02:c1:00:00:00:02"
    put = lambda key, **value: {"op": "put", "collection": "clients", "key": key, "value": value}      # noqa: E731
    body = {"message": "a test", "ops": [
        put("claras-tab", mac=mac, network="visitors", host=60), put("phone-ben", mac="02:be:00:00:00:77", network="lan", host=71),
        {"op": "section", "section": "limits", "value": [{"who": "@claras-tab", "minutes": 120}, {"who": "@phone-ben", "minutes": 90}]}]}
    urllib.request.urlopen(urllib.request.Request(f"{phone.base}api/sites/demo/changes", json.dumps(body).encode(), {"content-type": "application/json"}))
    ctl.monitor.poll_site("demo")
    whose = lambda: next(g for g in phone.api("/credentials") if g["id"] == "p1clara").get("client")       # noqa: E731
    now = int(time.time())
    ctl.store("demo").put_learned([{"mac": "a6:09:ff:9b:d0:bd", "client": "claras-tab", "how": "password", "at": now - 90, "last": now - 90, "says": ""}])

    # With brackets around all that can be translated, only names are left.
    phone.open("#/map")
    phone.page.evaluate("() => localStorage.setItem('lcc.look', JSON.stringify({lang: 'xx'}))")
    for where in ("#/devices/claras-tab", "#/devices/claras-tab?moves", "#/wifi?logins:visitors:p1clara", f"#/devices?add-device:{ben.replace(':', '%3A')}"):
        phone.open(where)
        said = phone.page.evaluate(OUTSIDE)
        while (less := re.sub(r"⟦[^⟦⟧]*⟧", " ", said)) != said:
            said = less
        words = set(re.findall(r"[^\W\d_]{3,}", re.sub(r"\S+[.:]\S+", " ", said.lower()))) - {"clara", "claras", "tab", "demo", "visitors", "lan", "phone", "ben", "plumber", "dbm", "mbit", "kbit", *time.strftime("%b %B").lower().split()}
        assert not words, (where, words)
    phone.page.evaluate("() => localStorage.clear()")

    phone.open("#/devices/claras-tab")
    assert not whose() and "Is the password “Clara” only for this device?" in phone.page.locator("main").inner_text()
    phone.tap("No, others use it too")
    phone.wait(900)
    ctl.monitor.poll_site("demo")
    phone.open("#/devices/claras-tab")
    assert not whose() and not phone.page.get_by_text("only for this device?").count()          # not asked twice
    ctl.store("demo").note("crowd:p1clara", "")
    phone.open("#/devices/claras-tab")
    phone.tap("Yes, only this one")
    phone.wait(900)
    assert whose() == "claras-tab" and not phone.page.get_by_text("only for this device?").count()

    phone.open("#/devices/claras-tab?moves")
    row = phone.page.locator(".opt-row", has_text="a6:09:ff:9b:d0:bd")
    assert "by its password" in row.inner_text()
    row.get_by_role("button").tap()
    phone.wait(900)
    assert not row.count() and [x["how"] for x in ctl.store("demo").learned() if x["mac"] == "a6:09:ff:9b:d0:bd"] == ["not"]
    phone.page.get_by_label("Its own password").select_option(label="None")
    phone.wait(900)
    assert not whose()
    phone.open("#/wifi?logins:visitors:p1clara")
    phone.page.get_by_label("Belongs to").select_option(value="claras-tab")
    phone.wait(900)
    assert whose() == "claras-tab"

    # Anybody can take a name. With limits on it, it is said what depends on the yes.
    phone.open(f"#/devices?add-device:{ben.replace(':', '%3A')}")
    it = phone.page.locator(".sheet button", has_text="It is phone-ben")
    assert "It has rules or limits" in it.inner_text() and not phone.client("phone-ben").get("macs")
    it.tap()
    phone.wait(900)
    assert phone.client("phone-ben")["macs"] == [ben]


def test_a_certificate(phone):
    phone.open("#/security?users")
    phone.tap("Add a user or device", exact=False)
    phone.page.get_by_label("User name").fill("dora")
    phone.tap("Issue certificate")
    phone.page.get_by_text("Save it now").wait_for()
    with phone.page.expect_download() as got:
        phone.tap("Certificate with its key", exact=False)
    assert got.value.suggested_filename == "dora.p12" and got.value.path().stat().st_size > 1500
    assert next(c for c in phone.api("/credentials") if c["name"] == "dora")["kind"] == "certificate"
    # A new one for a login that is paused can be saved too: there is no second time.
    phone.tap("Pause")
    phone.wait(900)
    phone.open(f"#/security?users:{next(c for c in phone.api('/credentials') if c['name'] == 'dora')['id']}")
    assert not phone.page.get_by_text("Save it now").count() and phone.page.get_by_role("button", name="Resume").count()
    phone.tap("Issue a new certificate")
    phone.tap("Issue a new certificate")
    phone.page.get_by_text("Save it now").wait_for()
    assert next(c for c in phone.api("/credentials") if c["name"] == "dora")["paused"]


def test_from_a_password_to_certificates(phone):
    wlan = lambda: phone.api()["wifi"]["wlans"][0]  # noqa: E731
    phone.open("#/networks/lan?wifi:main")
    assert "WPA2, because WPA3 knows only one password" in phone.page.locator(".pane").inner_text()
    phone.flip("Individual passwords (PPSK)")
    assert wlan()["ppsk"] and wlan()["encryption"] == "psk2+ccmp"
    phone.tap("802.1X")
    assert wlan()["encryption"] == "wpa3-mixed" and "ppsk" not in wlan()
    phone.flip("Network per user (dynamic VLAN)")
    assert wlan()["assign_network"] is True
    phone.tap("Password", inside=".pane")
    assert wlan()["encryption"] == "sae-mixed" and "assign_network" not in wlan()


def test_what_the_router_offers(phone):
    ids = lambda: [r["id"] for r in phone.api()["firewall"]["rules"] if r.get("src") == "things" and not r.get("dest") and r.get("enabled", 1)]  # noqa: E731
    before = ids()
    phone.open("#/networks/things?router")
    phone.tap("Allow a service")
    phone.tap("SSH", exact=False, inside=".cat")
    assert len(ids()) == len(before) + 1
    phone.flip("SSH")
    assert ids() == before
    phone.page.get_by_role("group", name="Everything else").get_by_role("button", name="Drop").tap()
    phone.wait()
    assert next(n for n in phone.api()["networks"] if n["name"] == "things")["zone"]["input"] == "DROP"


def test_what_is_allowed(phone):
    fw = lambda: phone.api()["firewall"]  # noqa: E731
    phone.open("#/rules")
    phone.page.get_by_role("rowheader", name="visitors").tap()
    phone.wait()
    phone.flip("visitors to lan")
    assert {"src": "visitors", "dest": "lan"} in fw()["forwardings"]
    phone.flip("visitors to lan")
    assert {"src": "visitors", "dest": "lan"} not in fw()["forwardings"]
    phone.page.get_by_role("cell", name="things to Internet: Only thermostat").tap()
    phone.wait()
    phone.page.reload()                                        # the address leads back to the same pair
    phone.wait()
    assert phone.page.get_by_role("cell").locator("a.picked").get_attribute("aria-label") == "things to Internet: Only thermostat"
    pane = phone.page.locator(".behind")
    assert "thermostat" in pane.inner_text() and "Everything else" in pane.inner_text()
    phone.page.get_by_role("link", name="Allow something").tap()
    phone.page.locator(".say").wait_for()


def test_one_connection_followed(phone):
    phone.open("#/security?test")
    verdict = phone.page.locator(".verdict")
    phone.page.get_by_label("From").select_option(label="Anything in visitors")
    phone.page.get_by_label("To").select_option(label="printer")
    phone.wait()
    assert "does not reach" in verdict.inner_text()
    phone.tap("Other port")
    phone.fill("Port", "631")
    assert "visitors reaches printer over TCP 631" in verdict.inner_text() and "Decided by rule 5" in verdict.inner_text()


def test_all_rules_by_where_they_start(phone):
    phone.open("#/security?rules")
    pane = phone.page.locator(".pane")
    assert "From things" in pane.inner_text() and "changes nothing" not in pane.inner_text()
    phone.page.get_by_label("Filter rules").fill("dhcp")
    phone.wait()
    assert pane.locator(".svc").count() == 2


def test_the_configuration_to_read(phone):
    phone.open("#/config/gw")
    doc = phone.page.locator(".cfg-doc")
    assert "config interface 'lan'" in doc.inner_text() and "/etc/config/firewall" in doc.inner_text()
    phone.page.get_by_label("Find in the configuration").fill("leasetime")
    phone.wait()
    assert "leasetime" in doc.inner_text() and "config zone" not in doc.inner_text()
    phone.page.get_by_label("Find in the configuration").fill("")
    phone.wait()
    doc.get_by_role("link", name="interface 'things'").tap()
    phone.wait()
    assert phone.page.url.endswith("#/networks/things?details")
    phone.open("#/router?wake")
    phone.open("#/networks/things?details")
    phone.fill("VLAN", "77")
    phone.open("#/config/gw?diff")
    assert phone.page.locator(".diff .add", has_text="77").count() and phone.page.locator(".diff .del", has_text="20").count()


def test_a_sentence_only_proposes(phone):
    phone.open("#/map")
    before = phone.api()
    said = phone.say("block ads except for printer")
    assert "Excluded" in said and "printer" in said and phone.api() == before
    phone.tap("Approve")
    phone.wait(900)
    doc = phone.api()
    assert doc["ad_blocking"]["enabled"] and doc["dns"]["special"] == [{"who": "@printer", "ads": False}]


def test_what_was_not_understood_is_named(phone):
    phone.open("#/map")
    assert "not understood" in phone.say("move nas to things tomorrow at tea").lower()
    assert "tea" in phone.page.locator(".missed").inner_text()
    assert "limit" in phone.say("limit nas to 20 mbit")
    assert not phone.page.get_by_role("button", name="Approve").count()


def test_several_sentences_keep_each_other(phone):
    phone.open("#/map")
    phone.say("block printer, block nas")
    phone.tap("Approve all 2")
    phone.wait(1200)
    cut = [r["src_mac"] for r in phone.api()["firewall"]["rules"] if r.get("dest") == "wan" and r["target"] == "REJECT" and r.get("src_mac")]
    assert ["@printer"] in cut and ["@nas"] in cut


def test_pause_counts_at_once(phone):
    phone.open("#/map")
    phone.say("pause nas for 30 minutes")
    phone.tap("Do it now")
    phone.wait(800)
    assert phone.api("/live")["paused"][phone.client("nas")["mac"]] and not phone.api("/pending")["changes"]


def test_group(phone):
    phone.open("#/devices?add-group")
    phone.fill("Name", "Quiet")
    phone.tap("nas", inside=".sheet")
    phone.tap("printer", inside=".sheet")
    phone.tap("Add group")
    assert phone.api()["groups"] == [{"name": "Quiet", "members": ["nas", "printer"]}]
    assert "Quiet" in phone.page.locator("h1").inner_text()


def test_any_option_there_and_back(phone):
    phone.open("#/router?inside:gw")
    phone.page.get_by_label("Find on this device").fill("max_requests")
    phone.tap("max_requests", exact=False)
    phone.fill("Value", "7")
    gw = lambda: next(d for d in phone.api()["devices"] if d["name"] == "gw")  # noqa: E731
    assert gw()["extra"]["uhttpd"] == [{"type": "uhttpd", "name": "main", "options": {"max_requests": "7"}}]
    phone.tap("Use the default")
    assert "extra" not in gw()
    phone.tap("Services")
    phone.flip("uhttpd")
    assert gw()["services"] == {"uhttpd": False}
    phone.tap("Files")
    phone.tap("Cron jobs", exact=False)
    phone.tap("Add")
    assert gw()["files"][0]["path"] == "/etc/crontabs/root"
    phone.tap("Packages")
    phone.page.get_by_label("Find on this device").fill("htop")
    phone.wait(700)
    phone.tap("Install")
    assert "htop" in phone.api()["packages"]["gateway"]["install"]


def test_wifi_off_and_only_for_some(phone):
    w = phone.api()["wifi"]["wlans"][0]
    wlan = lambda: phone.api()["wifi"]["wlans"][0]  # noqa: E731
    phone.open(f"#/networks/{w['network']}?wifi:{w['id']}")
    phone.flip("On")
    assert wlan()["enabled"] is False
    phone.flip("On")
    phone.tap("Allow list")
    phone.page.get_by_label("Add to Allowed", exact=True).select_option("@nas")
    phone.wait()
    assert "enabled" not in wlan() and wlan()["only"] == ["@nas"]
    phone.tap("All")
    assert "only" not in wlan()


def test_other_wifis_and_a_better_channel(phone):
    phone.open("#/router?radios")
    phone.tap("Scan for other Wi-Fis")
    phone.page.locator(".air").first.wait_for()
    phone.page.locator(".hump").last.evaluate("e => e.scrollIntoView({block: 'center'})")
    phone.page.locator(".hump").last.tap(force=True)
    assert "dBm" in phone.page.locator(".heard .hint").last.inner_text() or "dBm" in phone.page.locator(".heard").inner_text()
    use = phone.page.get_by_role("button", name="Use channel").first
    if use.count():
        n = int(use.inner_text().split()[-1])
        use.tap()
        phone.wait()
        s = phone.api()
        assert n in [s["wifi"]["radios"]["2g"]["channel"], *(d.get("radio_settings", {}).get("2g", {}).get("channel") for d in s["devices"])]


def test_join_and_hours(phone):
    wlan = lambda: next(w for w in phone.api()["wifi"]["wlans"] if w["id"] == "main")  # noqa: E731
    phone.open("#/networks/lan?wifi:main")
    phone.tap("QR code to join")
    phone.page.locator(".qr svg").wait_for()
    phone.tap("Done")
    phone.flip("Only at certain hours")
    assert wlan()["hours"] == [{"start": "07:00", "stop": "22:00"}]
    phone.tap("More hours")
    phone.wait()
    phone.page.get_by_role("button", name="All day", exact=True).last.tap()
    phone.wait()
    assert wlan()["hours"][1] == {"start": "00:00", "stop": "00:00", "days": ["sat", "sun"]}
    phone.flip("Only at certain hours")
    assert "hours" not in wlan()
    phone.open("#/networks/visitors?wifi:visitors")
    phone.flip("Only at certain hours")                         # instead of its MQTT switch
    w = next(w for w in phone.api()["wifi"]["wlans"] if w["id"] == "visitors")
    assert w["hours"] and "toggle" not in w and "initially_disabled" not in w


def test_a_stolen_access_point(phone):
    phone.open("#/hardware/ap-hall?setup:ap-hall")
    phone.page.get_by_role("link", name="It was stolen").tap()
    main = phone.page.locator("main")
    main.get_by_text("Demo-Visitors").wait_for()
    assert "Own passwords: Clara, Plumber" in main.inner_text() and "MQTT login router" in main.inner_text()
    assert any(d["name"] == "ap-hall" for d in phone.api()["devices"])      # nothing yet
    phone.tap("Make them new")
    main.get_by_role("heading", name="ap-hall is out").wait_for()
    assert not any(d["name"] == "ap-hall" for d in phone.api()["devices"])
    first = main.locator(".qr .pass").inner_text()
    assert main.locator(".qr svg").count() == 1
    phone.tap("Demo-Things")
    assert main.locator(".qr .pass").inner_text() != first
    # The router knows everything there is: no button there.
    phone.open("#/hardware/gw?setup:gw")
    assert phone.page.get_by_role("link", name="It was stolen").count() == 0


def test_the_line_to_the_internet(phone):
    """DHCP, static and PPPoE, each saved only once it is whole, with nothing left of the one before."""
    wan = lambda: phone.api()["devices"][0]["wan"]       # noqa: E731
    was = wan()
    pick = lambda name: (phone.page.get_by_role("radio", name=name, exact=True).or_(phone.page.get_by_role("button", name=name, exact=True)).first.tap(), phone.wait())       # noqa: E731
    phone.open("#/internet?internet")
    pick("PPPoE")
    phone.fill("User name", "me@isp")
    assert wan() == was
    phone.page.get_by_label("Password", exact=True).fill("dial-in-word")
    phone.tap("Save password")
    phone.wait(600)
    assert wan() == was | {"proto": "pppoe", "username": "me@isp", "password": {"$secret": "wan_password"}}
    phone.fill("VLAN tag", "7")
    assert wan()["vlan"] == 7
    phone.fill("VLAN tag", "5000")
    assert "from 1 to 4094" in phone.page.locator("main").inner_text() and wan()["vlan"] == 7
    pick("Static")
    phone.fill("Address", "198.51.100.7/29")
    assert wan()["proto"] == "pppoe"
    phone.fill("Gateway", "198.51.100.1")
    assert wan() == was | {"proto": "static", "vlan": 7, "address": "198.51.100.7/29", "gateway": "198.51.100.1"}
    pick("PPPoE")                         # both are still there
    assert wan()["proto"] == "pppoe" and "address" not in wan()
    pick("DHCP")
    assert wan() == was | {"proto": "dhcp", "vlan": 7}


def test_a_switch(phone):
    ports = {f"lan{i}": {"untagged": "lan", "tagged": ["things", "visitors"]} for i in range(1, 25)}
    body = json.dumps({"role": "switch", "address": "192.168.10.4", "ports": ports}).encode()
    urllib.request.urlopen(urllib.request.Request(f"{phone.base}api/sites/demo/devices/sw", body, {"Content-Type": "application/json"}, method="PUT"))
    sw = lambda: next(d for d in phone.api()["devices"] if d["name"] == "sw")       # noqa: E731
    phone.open("#/hardware/sw?box:sw:lan3")
    assert phone.page.get_by_text("Switch", exact=False).count()
    also = phone.page.get_by_role("group", name="Change these ports too")
    also.get_by_role("button", name="lan5", exact=True).click()
    phone.page.get_by_role("group", name="Untagged network").get_by_role("button", name="visitors").click()
    phone.wait(700)
    got = sw()["ports"]
    assert got["lan3"] == got["lan5"] == {"untagged": "visitors", "tagged": ["things"]} and got["lan4"] == ports["lan4"]
    # It sends no Wi-Fi, so it is not offered for one.
    phone.open("#/hardware/sw?tools:sw")
    assert phone.page.get_by_role("button", name="Restart", exact=True).count() and not phone.page.get_by_role("button", name="Restart Wi-Fi").count()


@pytest.fixture
def three(phone):
    """The demo, and two more sites like it."""
    from lcc import state
    root = phone.app.state.controller.cfg.sites
    for n in ("north", "south"):
        shutil.copytree(root / "demo", root / n)
        f = root / n / "site.yml"
        f.write_text(f.read_text().replace("name: demo", f"name: {n}", 1))
    for args in (["add", "."], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "more"]):
        subprocess.run(["git", "-C", str(root), *args], check=True)
    for n in ("demo", "north", "south"):
        state.record(root / n, ["gw", "ap-hall"], state.head(root / n))
    phone.ask = lambda path: json.load(urllib.request.urlopen(f"{phone.base}api/{path}"))
    return phone


def test_a_site_is_called_what_it_was_named(three):
    page = three.page
    three.open("#/settings?look")
    three.fill("Name of this site", "The cabin")
    three.wait(700)
    assert page.get_by_label("Site", exact=True).locator("option").all_inner_texts() == ["The cabin", "north", "south"]
    assert [s["name"] for s in three.ask("sites")] == ["The cabin", "north", "south"]
    three.open("#/sites")
    assert page.locator("main").get_by_text("The cabin", exact=True).count()


def test_settings_from_another_site(three):
    page = three.page
    three.open("#/settings?follow")
    page.get_by_label("Follows", exact=True).select_option(label="north")
    three.wait(800)
    page.get_by_role("group", name="Wi-Fi").get_by_role("button", name="Demo", exact=True).click()
    three.wait(700)
    page.get_by_role("group", name="Settings").get_by_role("button", name="Ad blocking").click()
    three.wait(700)
    w = three.ask("sites/north/wlans")[0]
    assert three.api()["follows"] == {"site": "north", "parts": [f"wlans:{w['id']}"]}
    req = urllib.request.Request(f"{three.base}api/sites/north/wlans/{w['id']}", json.dumps(w | {"ssid": "Everywhere"}).encode(), {"Content-Type": "application/json"}, method="PUT")
    urllib.request.urlopen(req)
    three.open("#/sites")
    page.get_by_text("1 new from north").wait_for()
    three.tap("demo 1 new from north", exact=False)
    assert page.get_by_text("Everywhere").count()
    three.tap("Take over from north")
    three.wait(900)
    assert three.api("/wlans")[0]["ssid"] == "Everywhere"
    page.get_by_text("2 changes not applied yet").wait_for()
    # The name it has now stays, whatever the other one calls it later.
    req.data = json.dumps(w | {"ssid": "Elsewhere"}).encode()
    urllib.request.urlopen(req)
    three.open("#/sites")
    three.tap("demo 1 new from north", exact=False)
    three.tap("Keep ours")
    page.get_by_text("1 new from north").wait_for(state="detached")
    assert three.api()["follows"]["own"] == [f"wlans:{w['id']}.ssid"]
    three.open("#/settings?follow")
    page.get_by_text("Stay as they are here").wait_for()
    three.tap("Remove Everywhere, ssid")
    three.wait(700)
    assert "own" not in three.api()["follows"]


def test_the_same_on_several_sites(three):
    page = three.page
    three.app.state.controller.rollouts.begin()
    for n in ("north", "south"):
        req = urllib.request.Request(f"{three.base}api/sites/{n}/clients/tablet", b'{"mac": "02:00:00:00:00:99", "network": "lan", "host": 77}', {"Content-Type": "application/json"}, method="PUT")
        urllib.request.urlopen(req)
    three.open("#/sites?send")
    three.tap("One by one")
    assert page.locator(".waves li").count() == 2                                  # the third has nothing that waits
    page.get_by_label("Watch after each wave", exact=True).select_option(label="not at all")
    three.tap("Apply on 2 sites")
    for _ in range(60):
        if three.ask("rollouts")[0]["state"] == "done":
            break
        three.wait(500)
    got = three.ask("rollouts")[0]
    assert got["state"] == "done" and {n: s["state"] for n, s in got["sites"].items()} == {"north": "ok", "south": "ok"}, got
    three.open("#/sites")
    page.locator(".rollout.done").wait_for()
    assert page.locator(".waves i.ok").count() == 2 and not three.ask("sites/north/pending")["changes"]


def test_changes_at_a_set_time(three):
    three.api("/clients")
    req = urllib.request.Request(f"{three.base}api/sites/demo/clients/tablet", b'{"mac": "02:00:00:00:00:99", "network": "lan", "host": 77}', {"Content-Type": "application/json"}, method="PUT")
    urllib.request.urlopen(req)
    three.open("#/review")
    three.tap("Apply at a set time")
    assert three.page.get_by_label("Time", exact=True).input_value().endswith("T03:00")
    three.tap("Apply then")
    three.page.get_by_text("Starts", exact=False).first.wait_for()
    r = three.ask("rollouts")[0]
    assert r["state"] == "waiting" and time.localtime(r["at"]).tm_hour == 3 and list(r["sites"]) == ["demo"]
    three.tap("Cancel")
    assert three.ask("rollouts")[0]["state"] == "stopped"


def test_mqtt_is_connected(phone):
    phone.open("#/settings?ha")
    phone.tap("Remove MQTT")
    phone.tap("Remove MQTT")
    phone.wait()
    assert not (phone.api().get("integrations") or {}).get("homeassistant")
    phone.page.get_by_label("Broker runs on", exact=True).select_option("nas")
    phone.fill("MQTT user", "router")
    phone.fill("MQTT password", "a-long-password")
    phone.tap("Connect")
    phone.wait(800)
    ha = phone.api()["integrations"]["homeassistant"]
    assert ha["client"] == "nas" and ha["mqtt_user"] == "router" and ha["rpcd_password_hash"] == {"$secret": "rpcd_password_hash"}, ha


def test_two_cables_as_one(phone):
    gw = lambda: phone.api()["devices"][0]       # noqa: E731
    was = gw()["ports"]
    phone.open("#/hardware?box:gw:lan1")
    phone.page.get_by_role("group", name="Together with").get_by_role("button", name="lan2", exact=True).click()
    phone.wait()
    assert gw()["ports"]["lan1"]["beside"] == ["lan2"] and "lan2" not in gw()["ports"], gw()["ports"]
    phone.page.get_by_text("lan1+lan2").first.wait_for()
    phone.page.get_by_role("group", name="Together with").get_by_role("button", name="lan2", exact=True).click()
    phone.wait()
    assert gw()["ports"]["lan2"] in (was["lan1"], {k: v for k, v in was["lan1"].items() if k != "label"} if isinstance(was["lan1"], dict) else was["lan1"])


def test_the_open_tab_is_on_the_screen(phone):
    phone.open("#/blocked?attacks")
    on = phone.page.get_by_role("navigation", name="On this page").get_by_role("button", pressed=True)
    on.wait_for()
    box = on.bounding_box()
    assert on.inner_text() == "Attacks" and box["x"] >= 0 and box["x"] + box["width"] <= phone.page.viewport_size["width"], box


def test_a_login_at_a_port(phone):
    gw = lambda: phone.api()["devices"][0]["ports"]       # noqa: E731
    phone.open("#/hardware?box:gw:lan2")
    phone.page.get_by_role("group", name="Untagged network").wait_for()
    for name in [x.inner_text() for x in phone.page.get_by_role("group", name="Tagged networks").get_by_role("button", pressed=True).all()]:
        phone.page.get_by_role("group", name="Tagged networks").get_by_role("button", name=name, exact=True).click()
        phone.wait()
    phone.flip("Only after a login")
    phone.wait(600)
    net = gw()["lan2"]["untagged"]
    assert gw()["lan2"]["login"] is True and phone.api()["radius"]["secret"]
    assert phone.page.get_by_role("group", name="Tagged networks").count() == 0
    phone.page.get_by_label("Without a login").select_option("visitors")
    phone.wait()
    assert {k: v for k, v in gw()["lan2"].items() if k != "label"} == {"untagged": net, "login": True, "others": "visitors"}
    phone.page.get_by_role("link", name="Users and certificates").wait_for()
    phone.flip("Only after a login")
    phone.wait()
    assert "login" not in str(gw()["lan2"]) and "others" not in str(gw()["lan2"])


def test_a_second_line(phone):
    gw = lambda: phone.api()["devices"][0]       # noqa: E731
    was = gw()
    phone.open("#/internet?second")
    phone.page.get_by_label("Port", exact=True).select_option("lan2")
    phone.tap("Use lan2 for a second line")
    phone.wait(600)
    assert gw()["wan2"] == {"port": "lan2"} and "lan2" not in gw()["ports"]
    phone.fill("VLAN tag", "7")
    assert gw()["wan2"]["vlan"] == 7 and gw()["wan"] == was["wan"]
    assert phone.page.get_by_role("switch", name="NAT").count() == 0
    phone.open("#/internet?second")
    phone.flip("Use both")
    assert gw()["wan2"]["share"] == 50
    phone.fill("Share of this line", "20")
    assert gw()["wan2"]["share"] == 20 and gw()["wan"] == was["wan"]
    phone.flip("Use both")
    assert "share" not in gw()["wan2"]
    phone.open("#/router?sqm")
    phone.flip("Shape the second line")
    assert gw()["wan2"]["sqm"]["enabled"] is True and gw()["wan"] == was["wan"]
    phone.page.get_by_label("Upload", exact=True).last.fill("5")
    phone.page.get_by_label("Upload", exact=True).last.blur()
    phone.wait()
    assert gw()["wan2"]["sqm"]["upload_kbit"] == 5000 and gw()["wan"] == was["wan"]
    phone.open("#/router?second")
    phone.tap("Remove the second line")
    phone.wait(600)
    assert "wan2" not in gw()


def test_a_network_grows_and_shrinks(phone):
    net = lambda name="things": next(n for n in phone.api()["networks"] if n["name"] == name)       # noqa: E731
    phone.open("#/networks/things?addresses")
    phone.fill("Router address", "192.168.20.1/22")
    phone.wait(600)
    assert net()["address"] == "192.168.20.1/22" and phone.client("thermostat")["host"] == 30
    phone.page.locator(".plan i").nth(200).tap()
    assert "192.168.23.32" in phone.page.locator(".read").first.inner_text()          # the first of the four behind that cell
    phone.fill("Router address", "192.168.20.1/28")
    assert "thermostat (192.168.20.30) has no place" in phone.page.locator("main").inner_text() and net()["address"] == "192.168.20.1/22"
    phone.open("#/networks/visitors?addresses")
    phone.fill("Router address", "192.168.30.1/28")
    phone.wait(600)
    assert {k: net("visitors")["dhcp"][k] for k in ("start", "limit")} == {"start": 6, "limit": 9}


def test_the_network_on_paper(phone):
    phone.open("#/settings?paper")
    sheet = phone.page.frame_locator("iframe.paper")
    sheet.get_by_role("heading", name="When it is down").wait_for()
    assert sheet.locator("h1").inner_text() == "demo: the network"
    with phone.page.expect_download() as got:
        phone.tap("Save the file")
    name = got.value.suggested_filename
    assert re.fullmatch(r"demo-network-[0-9-]+[.]html", name)
    assert "Demo-Visitors" in Path(got.value.path()).read_text()


def test_a_report_for_whoever_helps(phone):
    phone.open("#/settings?report")
    shown = phone.page.get_by_label("What is in it")
    shown.wait_for()
    with phone.page.expect_download() as got:
        phone.tap("Save the file")
    text = Path(got.value.path()).read_text()
    assert json.loads(text)["settings"]["networks"] and text == shown.inner_text()
    assert "Demo-Visitors" not in text and "192.168" not in text


def test_looks_stay_in_the_browser(phone):
    phone.open("#/router?look")
    before = phone.api()
    phone.tap("Light")
    assert phone.page.evaluate("document.documentElement.dataset.theme") == "light" and phone.api() == before
    phone.fill("Name of this site", "The cabin")
    assert phone.api()["title"] == "The cabin"


def bar(phone):
    b = phone.page.locator(".apply")
    return b.inner_text() if b.count() else ""


def test_apply_is_always_in_reach(phone):
    """Also on a controller that never applied: the devices may have been set
    up from another one, and then there is nothing to compare with."""
    phone.open("#/map")
    assert "Not applied yet" in bar(phone)
    phone.tap("Apply", inside=".apply")
    phone.page.locator(".apply").wait_for(state="detached")
    assert not phone.api("/pending")["never_applied"]

    phone.open("#/devices/printer?address")
    phone.page.get_by_role("button", name="things", exact=True).first.tap()
    phone.wait(800)
    assert phone.client("printer")["network"] == "things" and "not applied yet" in bar(phone)
    for where in PAGES[:-1] + ["#/devices/printer?address"]:
        phone.open(where)
        assert "not applied yet" in bar(phone), where
        b, m = phone.page.locator(".apply").bounding_box(), phone.page.locator(".tabs").bounding_box()
        assert b["y"] + b["height"] <= m["y"] + 3, "the bar is over the menu"
    phone.tap("Apply", inside=".apply")
    phone.page.locator(".apply").wait_for(state="detached")
    assert not phone.api("/pending")["changes"]


def test_what_was_applied_is_not_offered_again(phone):
    """Between the end of the apply and the fresh numbers the bar must not
    show the old ones with a button to send them."""
    phone.open("#/map")
    phone.page.evaluate("""() => { window.said = []; new MutationObserver(() => { const b = document.querySelector(".apply"), t = b ? b.innerText : "gone"; if (window.said.at(-1) !== t) window.said.push(t); }).observe(document.body, { subtree: true, childList: true, characterData: true }); }""")
    phone.page.route("**/pending", lambda r: (phone.wait(1500), r.continue_()))
    phone.tap("Apply", inside=".apply")
    phone.page.locator(".apply").wait_for(state="detached", timeout=20000)
    said = phone.page.evaluate("window.said")
    first = next(i for i, t in enumerate(said) if t.startswith("Applying"))
    assert all(t.startswith("Applying") or t == "gone" for t in said[first:]), said
    phone.page.unroute("**/pending")


def test_apply_says_what_went_wrong(phone):
    phone.open("#/map")
    phone.page.route("**/apply", lambda r: r.fulfill(status=409, json={"detail": "gw does not answer"}))
    phone.tap("Apply", inside=".apply")
    assert "gw does not answer" in bar(phone)
    phone.page.unroute("**/apply")
    phone.tap("Try again", inside=".apply")
    phone.page.locator(".apply").wait_for(state="detached")


def test_a_client_is_shown_where_it_is(phone):
    """Set up for one network, connected in another: the pages show the one it
    is in with the address it has there, and one tap makes that the plan."""
    mac, seen = phone.client("printer")["mac"].lower(), []

    def elsewhere(route):
        live = route.fetch().json()
        for c in live["clients"]:
            if c["mac"] == mac:
                c.update(network="things", ip="192.168.20.177")
                seen.append(1)
        route.fulfill(json=live)
    phone.page.route("**/live", elsewhere)
    lanes = {n: phone.clients_in(n) for n in ("lan", "things")}
    assert seen and "printer" in lanes["things"] and "printer" not in lanes["lan"]
    phone.open("#/devices")
    row = phone.page.locator("a.tr", has_text="printer").first.inner_text()
    assert "192.168.20.177" in row and "set up for lan" in row
    phone.open("#/devices/printer")
    assert "Connected in things, but set up for lan" in phone.page.locator(".elsewhere").inner_text()
    asked = []
    phone.page.on("request", lambda r: r.url.endswith("/do/ping") and asked.append(r.post_data))
    phone.tap("Ping")
    assert "192.168.20.177" in asked[0]
    phone.tap("Set it up for things")
    phone.wait(500)
    assert phone.client("printer")["network"] == "things" and not phone.page.locator(".elsewhere").count()
    phone.page.unroute("**/live")


def test_every_page_and_the_server_agree_about_every_client(phone):
    """Where it is and which address it has: one answer, wherever it is asked.
    One is somewhere else than planned, one there has no address yet."""
    nets = [n["name"] for n in phone.api()["networks"]]

    # The same two every time, the first with an address.
    def steady(route):
        live = route.fetch().json()
        for i, c in enumerate([c for c in sorted(live["clients"], key=lambda c: c.get("name") or "~") if c.get("known")][:2]):
            c["network"] = next(n for n in nets if n != phone.client(c["name"])["network"])
            c["ip"] = "10.254.0.9" if i == 0 else None
        steady.live = live
        route.fulfill(json=live)
    phone.page.route("**/live", steady)
    lanes = {n: phone.clients_in(n) for n in nets}
    here = {c["name"]: c for c in steady.live["clients"] if c.get("known")}
    assert len(here) > 2 and "10.254.0.9" in [c.get("ip") for c in here.values()] and None in [c.get("ip") for c in here.values()]
    phone.open("#/devices")
    rows = {r.locator("b").inner_text(): r.inner_text() for r in phone.page.locator("a.tr").all()}
    for name, c in here.items():
        shown = phone.client(name).get("title") or name
        assert [n for n in nets if shown in lanes[n]] == [c["network"]], name
        assert (c["ip"] or "") in rows[shown] and (c["ip"] or not re.search(r"\d+\.\d+\.\d+\.\d+", rows[shown])), rows[shown]
        phone.open(f"#/devices/{name}")
        says = phone.page.get_by_role("button", name="IP address").first.inner_text()
        assert f"{c['ip'] or 'no address yet,'} in {c['network']}" in says, says
        assert (c["ip"] or "") in phone.say(name)
    phone.page.unroute("**/live")


def test_two_pages_open_at_once(phone):
    """What somebody else changed in between stays; the same field twice is said."""
    def elsewhere(**fields):
        now = {k: v for k, v in phone.client("printer").items() if k != "name"} | fields
        q = urllib.request.Request(f"{phone.base}api/sites/demo/clients/printer", method="PUT", data=json.dumps(now).encode(), headers={"content-type": "application/json"})
        assert urllib.request.urlopen(q).status == 200
    host = phone.client("printer")["host"]
    phone.open("#/devices/printer")
    phone.page.get_by_role("button", name="Name and MAC").first.tap()
    elsewhere(host=host + 1)
    phone.fill("Note", "in the hall")
    assert phone.client("printer")["note"] == "in the hall" and phone.client("printer")["host"] == host + 1
    elsewhere(note="in the cellar")
    phone.fill("Note", "in the attic")
    assert phone.client("printer")["note"] == "in the cellar"
    assert "changed elsewhere in the meantime (note)" in phone.page.locator("body").inner_text()
    phone.fill("Note", "in the attic")
    assert phone.client("printer")["note"] == "in the attic"


def test_a_page_that_stays_open_over_an_update(phone):
    phone.open("#/devices/printer")
    phone.page.evaluate("window.old = true")
    phone.app.state.page = "a newer one"
    phone.wait(2500)
    old = lambda: phone.page.evaluate("window.old === true")  # noqa: E731
    phone.page.get_by_role("button", name="Name and MAC").first.tap()
    phone.fill("Note", "in the hall")
    assert old() and phone.client("printer")["note"] == "in the hall"
    phone.page.evaluate("location.hash = '#/log'")
    phone.wait(1500)
    assert not old() and phone.page.locator("h1").first.inner_text()
    phone.page.evaluate("window.old = true; location.hash = '#/map'")
    phone.wait(1500)
    assert old()


def picked(phone, side):
    return phone.page.get_by_label(f"Add to {side}", exact=True)


def test_a_rule_names_anybody(phone):
    """Who is picked in a rule comes from everywhere, and the network of the
    rule goes along: one about somebody somewhere else would never match."""
    rules = lambda: phone.api()["firewall"]["rules"]  # noqa: E731
    stranger = next(c for c in phone.api("/live")["clients"] if not c["known"] and c["network"])
    phone.open("#/security?rules:new-rule:lan:wan")
    box = picked(phone, "Everyone there, or only")
    names = box.locator("option").all_inner_texts()
    assert names.index("nas") < names.index("thermostat (things)") and any(n.endswith(", not added") or "not added (" in n for n in names)
    box.select_option("@nas")
    phone.wait()
    assert "nas" in phone.page.locator(".say").inner_text() and "nas" in phone.page.locator(".chip").inner_text()
    # A second one from another network cannot be in the same rule.
    picked(phone, "Only these").select_option("@thermostat")
    phone.wait()
    assert "different networks" in phone.page.locator(".err").first.inner_text()
    # Alone it takes the rule along to its network.
    phone.page.get_by_role("button", name="Remove nas").tap()
    phone.wait()
    picked(phone, "Everyone there, or only").select_option("@thermostat")
    phone.wait()
    before = {r["id"] for r in rules()}
    phone.tap("Add rule")
    phone.wait()
    new = next(r for r in rules() if r["id"] not in before)
    assert (new["src"], new["src_mac"], new["dest"]) == ("things", ["@thermostat"], "wan")
    # One already there is changed the same way, also for who was never added.
    phone.open(f"#/security?rules:rule:rules:{new['id']}")
    phone.page.locator(".say button").first.tap()
    phone.wait()
    phone.page.get_by_role("button", name="Remove thermostat").tap()
    phone.wait()
    picked(phone, "Everyone there, or only").select_option(stranger["mac"])
    phone.wait()
    got = next(r for r in rules() if r["id"] == new["id"])
    assert (got["src"], got["src_mac"]) == (stranger["network"], [stranger["mac"]])


def test_a_rule_towards_somebody(phone):
    phone.open("#/security?rules:new-rule:visitors:lan")
    phone.page.locator(".say button").nth(2).tap()
    phone.wait()
    picked(phone, "Everything there, or only").select_option("@thermostat")
    phone.wait()
    before = {r["id"] for r in phone.api()["firewall"]["rules"]}
    phone.tap("Add rule")
    phone.wait()
    new = next(r for r in phone.api()["firewall"]["rules"] if r["id"] not in before)
    assert (new["src"], new["dest"], new["dest_ip"]) == ("visitors", "things", ["@thermostat"])


def test_a_page_that_breaks_says_so(phone):
    phone.open("#/map")
    phone.page.evaluate("""async () => { const l = await import(document.querySelector("script[src]").src.replace("app.js", "store.js")); l.set({ doc: { ...l.store.doc, clients: 5 } }); }""")
    phone.page.get_by_role("heading", name="This page broke").wait_for()
    assert phone.errors
    phone.errors.clear()
    phone.page.evaluate("""async () => { const l = await import(document.querySelector("script[src]").src.replace("app.js", "store.js")); await l.loadSite("demo"); }""")
    phone.tap("Open it again")
    assert phone.page.locator(".stage").count()


def test_how_an_apply_goes_and_ends(phone):
    """What the router says about it, in words, and what somebody has to decide."""
    phone.open("#/map")
    show = lambda patch, live="{}": phone.page.evaluate(  # noqa: E731
        f"""async () => {{ const l = await import(document.querySelector("script[src]").src.replace("app.js", "store.js")); l.set({{ job: {patch}, live: {{ ...l.store.live, ...{live} }} }}); }}""")
    bar, page = phone.page.locator(".apply"), phone.page.locator("main")
    job = 'kind: "apply", started: Date.now() / 1000'
    show(f'{{ {job}, state: "running", step: {{ name: "reload", text: "Restarting what changed: dhcp" }} }}')
    assert "Restarting what changed: dhcp" in bar.inner_text()
    show(f'{{ {job}, state: "running", step: {{ name: "back", text: "Going back: no names in lan" }} }}')
    assert bar.inner_text().startswith("Going back\nNo names in lan")
    phone.page.evaluate("location.hash = '#/review'")
    phone.wait()
    show(f'{{ {job}, state: "ok", resumed: true, result: {{ gw: {{ write: [], reload: [], looked: {{ ok: [["lan", "names"]], "?": [["wifi_things", "getting in"]] }} }} }} }}')
    text = page.inner_text()
    assert "stopped in the middle" in text and "The rest works\nlan" in text and "Wi-Fi Demo-Things\nCould not be looked at: getting in" in text
    one = '{ commit: "%s", author: "x", date: "2026-01-01T10:00:00+00:00", subject: "%s" }'
    show("null", f'{{ copy: {{ state: "both", theirs: "t", here: [{one % ("a", "Move tv")}], there: [{one % ("b", "Rename tv")}] }} }}')
    assert "Changed in two places" in bar.inner_text() and not bar.locator(".btn").count()
    asked = []
    phone.page.route("**/api/sites/demo/copy", lambda r: (asked.append(r.request.post_data_json), r.fulfill(json={"state": "ok"})))
    phone.tap("Take that")
    assert asked == [{"side": "there", "theirs": "t"}]


def test_a_device_that_was_replaced(phone):
    gw = next(d["name"] for d in phone.api()["devices"] if d["role"] == "gateway")

    def other(r):
        got = r.fetch()
        d = got.json()
        d["devices"][gw] |= {"reachable": False, "replaced": True}
        r.fulfill(response=got, json=d)
    asked = []
    phone.page.route("**/api/sites/demo/live", other)
    phone.page.route("**/trust", lambda r: (asked.append(r.request.url), r.fulfill(json={})))
    phone.open(f"#/router?box:{gw}")
    phone.tap("I replaced it")
    assert not asked
    phone.tap("Yes, it is mine")
    assert len(asked) == 1 and asked[0].endswith(f"/devices/{gw}/trust")


def test_home_assistant_ended_the_session(phone):
    """After it restarts, its proxy refuses in words of its own. That is no
    missing token: the page around this one brings a new session."""
    page, ended, loads = phone.page, [True], []

    def around(route):
        loads.append(1)
        route.fulfill(content_type="text/html", body='<iframe src="next/" style="width:380px;height:800px"></iframe>')
    page.route("**/api/**", lambda r: r.fulfill(status=401, content_type="text/plain", body="401: Unauthorized") if ended else r.continue_())
    page.route(phone.base + "around", around)
    page.goto(phone.base + "around")
    inside = page.frame_locator("iframe")
    inside.get_by_role("heading", name="Home Assistant ended this session").wait_for()
    phone.wait(1500)
    assert len(loads) == 2                                 # by itself once, and not over and over
    assert "token" not in inside.locator("#root").inner_text()
    ended.clear()
    inside.get_by_role("button", name="Open again").tap()
    inside.locator("header.top").wait_for()
    assert len(loads) == 3


def test_accounts_and_the_way_in(phone):
    """The first account closes the door behind whoever makes it."""
    phone.open("#/router")
    phone.tap("Accounts", exact=False)
    phone.tap("Add an account", exact=False)
    phone.fill("Name", "kim")
    phone.fill("Password", "long-enough-password")
    phone.tap("Add account")
    form, page = phone.page.locator("form.locked"), phone.page

    def signed_out():
        for _ in range(40):                                # Playwright's own waiting gets lost when the page loads itself again
            phone.wait(100)
            if form.count() and form.is_visible():
                return
        raise AssertionError(page.locator("#root").inner_text())
    signed_out()
    assert page.evaluate("scrollY") == 0
    page.get_by_label("Name").fill("kim")
    page.get_by_label("Password").fill("not this one")
    page.get_by_role("button", name="Sign in").tap()
    form.get_by_text("The name or the password is wrong.").wait_for()
    page.get_by_label("Password").fill("long-enough-password")
    page.get_by_role("button", name="Sign in").tap()
    page.get_by_text("Sign-in, failed").wait_for()         # it opens where it was
    text = page.locator("main").inner_text()
    assert "Everything on all sites" in text and "Sign-in, failed" in text
    phone.open("#/settings")
    assert "signed in as kim" in page.locator("main").inner_text()
    phone.tap("Sign out", exact=False)
    phone.page.locator(".btn", has_text="Sign out").tap()
    signed_out()
    assert page.evaluate("scrollY") == 0


def in_the_app(page, at=0):
    """The code an authenticator would show, for the secret on the page."""
    from lcc import factor
    secret = page.locator(".qr .pass").inner_text().replace(" ", "")
    return secret, factor.code(secret, int(__import__("time").time() // 30) + at)


def test_the_sign_in_page_on_a_wide_screen(phone, browser):
    phone.app.state.controller.accounts.put("kim", {"*": "everything"}, "long-enough-password")
    page = browser.new_context(viewport={"width": 1280, "height": 720}).new_page()
    page.goto(f"{phone.base}next/")
    page.locator("form.locked").wait_for()                                         # with no height it counts as hidden
    box = page.locator("form.locked").bounding_box()
    assert box["width"] == 420 and abs(box["x"] - 430) < 2
    page.context.close()


def test_a_passkey_from_the_page(phone):
    app, page = phone.app, phone.page
    acc = app.state.controller.accounts
    acc.put("kim", {"*": "everything"}, "long-enough-password")
    phone.base = phone.base.replace("127.0.0.1", "localhost")                    # they need a name
    cdp = page.context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True}})
    page.goto(f"{phone.base}next/#t={acc.login('kim', 'long-enough-password', '')['token']}/")
    phone.open("#/settings?mine")
    phone.tap("Passkeys", exact=False)
    phone.fill("Name of this device", "My phone")
    phone.fill("Password", "long-enough-password")
    phone.tap("Add a passkey")
    page.get_by_text("1 device").wait_for()
    acc.end_all("kim")
    app.state.controller.cfg.second_factor = True
    page.reload()
    page.locator("form.locked").wait_for()
    phone.tap("Sign in with a passkey")
    page.locator("main").wait_for()
    # With the password alone it asks for the passkey, which gets on from there.
    acc.end_all("kim")
    page.reload()
    page.locator("form.locked").wait_for()
    phone.fill("Name", "kim")
    phone.fill("Password", "long-enough-password")
    page.get_by_role("button", name="Sign in", exact=True).tap()
    page.get_by_role("heading", name="Sign in with your passkey").wait_for()
    phone.tap("Sign in with a passkey")
    page.locator("main").wait_for()
    phone.open("#/settings?mine")
    phone.tap("Passkeys", exact=False)
    assert "last used" in page.locator("main").inner_text()
    phone.tap("Delete My phone")
    phone.tap("Delete My phone")
    page.get_by_text("sign in with a finger or a face").wait_for()
    assert not acc.passkeys("kim")


def test_a_second_factor_from_the_page(phone):
    app, page = phone.app, phone.page
    acc = app.state.controller.accounts
    acc.put("kim", {"*": "everything"}, "long-enough-password")
    phone.page.goto(f"{phone.base}next/#t={acc.login('kim', 'long-enough-password', '')['token']}/")
    phone.open("#/settings?mine")
    phone.tap("Second factor", exact=False)
    phone.fill("Password", "not this one at all")
    phone.tap("Set it up")
    page.get_by_text("The name or the password is wrong.").wait_for()     # and the page stays open
    phone.fill("Password", "long-enough-password")
    phone.tap("Set it up")
    secret, code = in_the_app(page)
    phone.fill("Code from the app", code)
    phone.tap("Switch on")
    spare = page.locator(".spare li").all_inner_texts()
    assert len(spare) == 10
    phone.tap("I have kept them")
    assert "a code from your phone" in page.locator("main").inner_text()
    acc.end_all("kim")
    page.reload()
    page.locator("form.locked").wait_for()
    phone.fill("Name", "kim")
    phone.fill("Password", "long-enough-password")
    page.get_by_role("button", name="Sign in").tap()
    page.get_by_role("heading", name="Second factor").wait_for()
    phone.fill("Code", "123")
    page.get_by_role("button", name="Sign in").tap()
    page.get_by_text("That is not the code").wait_for()
    phone.fill("Code", spare[3])
    page.get_by_role("button", name="Sign in").tap()
    page.locator("main").wait_for()
    # Phone and paper gone: whoever runs the controller takes it off.
    phone.open("#/settings?accounts")
    phone.tap("kim", exact=False)
    phone.tap("Take off the second factor")
    phone.tap("Take off the second factor")
    page.locator("form.locked").wait_for()
    # Where everybody has to have one, nothing else opens before.
    app.state.controller.cfg.second_factor = True
    phone.fill("Name", "kim")
    phone.fill("Password", "long-enough-password")
    page.get_by_role("button", name="Sign in").tap()
    page.get_by_text("Set up your second factor").wait_for()
    phone.fill("Password", "long-enough-password")
    phone.tap("Set it up")
    phone.fill("Code from the app", in_the_app(page)[1])
    phone.tap("Switch on")
    phone.tap("I have kept them")
    page.locator("main").wait_for()


def test_the_company_s_login_from_the_page(phone):
    from lcc import oidc
    from test_oidc import Office
    office, ctl, page = Office(), phone.app.state.controller, phone.page
    office.us = phone.base.rstrip("/")
    ctl.company = oidc.Company(oidc.Settings(issuer=office.url, client_id="lcc", client_secret="s&cret", url=office.us, label="Office login",
                                             rights={"network-admins": {"*": "everything"}}))
    ctl.accounts.by_company = True
    try:
        page.goto(phone.base + "next/")
        office.claims = {"groups": ["people"]}
        button = page.get_by_role("link", name="Office login")
        button.tap()
        page.get_by_text("none of your groups may do anything here, anna").wait_for()
        assert page.get_by_label("Password").count() == 0 and "#" not in page.url      # nobody has one here
        office.claims = {}
        button.tap()
        page.locator("main").wait_for()
        assert "in" not in page.url.split("#")[-1:][0].split("/") and not page.context.cookies()
        phone.open("#/settings?accounts")
        text = page.locator("main").inner_text()
        assert "company login" in text and "Company sign-in, failed" in text
        phone.tap("anna", exact=False)
        assert "follows from their groups" in page.locator("main").inner_text()
        phone.open("#/settings")
        assert "Your sign-in" not in page.locator("main").inner_text()
    finally:
        office.server.shutdown()


def test_a_fast_answer_is_not_missed(tmp_path, browser):
    """"No" comes faster than the page is drawn for the first time."""
    shutil.copytree(DEMO, tmp_path / "sites" / "demo")
    with serve(create_app(Config(tmp_path / "sites", monitor_interval=0, token="x"))) as base:
        page = browser.new_page()
        # As when it is not in front: what is drawn is only looked at late.
        page.add_init_script("window.requestAnimationFrame = (f) => setTimeout(f, 700); const later = window.setTimeout; window.setTimeout = (f, ms, ...a) => later(f, Math.max(ms || 0, 700), ...a);")
        page.goto(base + "next/")
        page.wait_for_timeout(2500)
        assert "wants its token" in page.locator("#root").inner_text()
        page.close()


@pytest.mark.parametrize("role", ["look", "everyday"])
def test_every_page_for_who_may_not_do_everything(phone, role):
    """What is refused is said, and nothing of the page breaks."""
    acc = phone.app.state.controller.accounts
    acc.put("root", {"*": "everything"}, "long-enough-password")
    acc.put("kim", {"demo": role}, "long-enough-password")
    phone.page.goto(f"{phone.base}next/#t={acc.token(acc.person('kim'), 'test', 1)['token']}/")
    refused = []
    phone.page.on("response", lambda r: r.status in (401, 403) and refused.append(r.url))
    pages = PAGES + ["#/networks/lan", "#/networks/things", "#/devices/nas"]
    for where in pages:
        phone.open(where)
        assert not refused, (where, refused)
        lines = phone.page.locator("button.ln-h")
        for i in range(lines.count()):
            lines.nth(i).tap()
            phone.wait(150)
            assert len(phone.page.locator(".pane").first.inner_text()) > 7, (where, i)
            assert "This page broke" not in phone.page.locator("#root").inner_text()
            phone.page.go_back()
            phone.page.locator(".pane").wait_for(state="detached")
        refused.clear()
    phone.open("#/config/gw?running")
    assert "this needs everything" in phone.page.locator("main").inner_text()
    phone.open("#/networks/lan?wifi:main")
    phone.flip("Hidden")
    text = phone.page.locator("#root").inner_text()
    assert ("this needs everyday" if role == "look" else "Somebody who may do everything on this site has to do that") in text, text[-900:]


def test_a_new_password_leaves_the_rights_alone(phone):
    acc = phone.app.state.controller.accounts
    acc.put("root", {"*": "everything"}, "long-enough-password")
    acc.put("sam", {"demo": "everyday", "cabin": "look"}, "long-enough-password")
    phone.page.goto(f"{phone.base}next/#t={acc.token(acc.person('root'), 'test', 1)['token']}/")
    phone.open("#/router?accounts")
    phone.tap("sam", exact=False)
    phone.fill("New password", "another-long-password")
    phone.tap("Save")
    assert acc.login("sam", "another-long-password", "") and {u["name"]: u["rights"] for u in acc.users()}["sam"] == {"demo": "everyday", "cabin": "look"}
    phone.tap("sam", exact=False)
    phone.page.get_by_role("group", name="On cabin").get_by_role("button", name="Not at all").tap()
    phone.wait()
    phone.tap("Save")
    assert {u["name"]: u["rights"] for u in acc.users()}["sam"] == {"demo": "everyday"}


def test_from_a_refused_line_to_the_rule_that_allows_it(phone):
    phone.open("#/fwlog?by:net:lan")
    rows = phone.page.locator("a.tr")
    assert rows.count() > 5
    # New ones come in all the time: one that is on the page already.
    there = set(rows.evaluate_all("l => l.map((a) => a.getAttribute('href').split(/[/?]/)[2])"))
    first = next(r for r in phone.api("/log/firewall?net=lan&limit=100")["rows"] if str(r["key"]) in there and r["who"] and r["dest"] != "router" and not r["whom"] and r["dport"])
    phone.page.evaluate("scrollTo(0, 300)")
    phone.wait(100)
    phone.page.locator(f'a[href^="#/fwlog/{first["key"]}?"]').tap()
    phone.wait()
    assert phone.page.evaluate("scrollY") == 0 and first["line"].split()[-1] in phone.page.locator(".raw").inner_text()
    phone.page.go_back()
    phone.wait()
    assert phone.page.evaluate("scrollY") > 100 and phone.page.locator(".tok").inner_text().split() == ["From", "network", "lan"]
    phone.page.evaluate("k => location.hash = '#/fwlog/' + k", str(first["key"]))
    phone.wait()
    phone.page.get_by_role("link", name="Allow this").tap()
    phone.wait()
    phone.tap("Add rule")
    r = phone.api()["firewall"]["rules"]
    r = next(x for x in r if x.get("target") == "ACCEPT" and x.get("src_mac") == ["@" + first["who"]] and x.get("dest") == first["dest"])
    assert str(first["dport"]) in str(r["dest_port"]) and first["proto"] in r["proto"]


def test_a_part_of_the_time_is_picked_in_the_log(phone):
    phone.open("#/fwlog")
    count = lambda: int(phone.page.locator(".find > .dim").inner_text().replace(",", ""))  # noqa: E731
    all_of_them, box = count(), phone.page.locator(".time > div").first.bounding_box()
    phone.page.mouse.move(box["x"] + box["width"] * .6, box["y"] + 20)
    phone.page.mouse.down()
    phone.page.mouse.move(box["x"] + box["width"] * .8, box["y"] + 20, steps=4)
    phone.page.mouse.up()
    phone.wait(700)
    assert 0 < count() < all_of_them
    phone.page.get_by_label("Find in the firewall log").fill("printer")
    phone.wait(700)
    assert all("printer" in t for t in phone.page.locator("a.tr").all_inner_texts())


def test_the_devices_log_in_sentences(phone):
    phone.open("#/devlog")
    main = phone.page.locator("main")
    text = main.inner_text()
    assert "joined the things Wi-Fi" in text and "times since" in text and "IEEE 802.11" not in text
    row = phone.page.locator("details.happened", has_text="joined the things Wi-Fi").first
    row.locator("summary").tap()
    assert "AP-STA-CONNECTED 02:c1:00:00:00:04" in row.locator("pre").inner_text() and "authenticated" in row.locator("pre").inner_text()
    phone.page.get_by_role("button", name="Needs a look").tap()
    phone.wait(500)
    assert "Wrong SSH password from" in main.inner_text() and "joined" not in main.inner_text() and "show:look" in phone.page.url
    phone.page.get_by_role("button", name="Routine lines").tap()
    phone.wait(500)
    assert phone.page.locator(".usual").count() > 5 and "IEEE 802.11: authenticated" in main.inner_text()
    phone.page.get_by_role("button", name="Routine lines").tap()
    phone.page.get_by_label("Find in the device log").fill("wrong ssh")
    phone.wait(700)
    assert phone.page.locator("details.happened").count() == 1
    assert phone.page.evaluate("document.documentElement.scrollWidth") <= 390


def test_a_public_name(phone):
    phone.open("#/internet?ddns")
    body = lambda: phone.page.locator(".pane").inner_text()        # noqa: E731
    phone.page.get_by_label("Provider").select_option(label="cloudflare.com")
    phone.fill("Name", "home.example.com")
    phone.tap("Save")
    assert "the domain the name is in" in body()
    phone.fill("Domain it is in", "example.com")
    phone.fill("API token", "a token")
    phone.tap("Save")
    phone.page.locator(".pane").get_by_text("not checked yet").wait_for()
    assert phone.api()["ddns"] == [{"name": "home.example.com", "service": "cloudflare.com-v4", "zone": "example.com", "password": {"$secret": "ddns_home_example_com"}}]
    phone.tap("home.example.com", exact=False)
    phone.tap("Seen from outside")
    phone.tap("Save")
    phone.page.locator(".opt-in").wait_for(state="detached")
    assert phone.api()["ddns"][0]["outside"] is True and phone.api()["ddns"][0]["password"]
    phone.tap("home.example.com", exact=False)
    phone.tap("Delete this name")
    phone.tap("Delete this name", exact=False)
    phone.wait()
    assert not phone.api().get("ddns")


def test_two_places_connected(phone, tmp_path):
    shutil.copytree(DEMO, tmp_path / "sites" / "north")
    f = tmp_path / "sites" / "north" / "site.yml"
    f.write_text(f.read_text().replace("192.168.", "172.20.").replace("name: demo", "name: north", 1))
    phone.open("#/vpn?links")
    phone.page.locator(".pane").get_by_text("north").first.wait_for()
    phone.fill("Public name or address here", "home.example.com")
    phone.page.get_by_label("Public name or address there").wait_for()
    phone.tap("Connect", exact=True)
    phone.page.locator(".opt-row").wait_for()
    here, there = phone.api()["links"], json.load(urllib.request.urlopen(f"{phone.base}api/sites/north"))["links"]
    assert here["endpoint"] == "home.example.com" and here["peers"][0]["site"] == "north" and there["peers"][0]["endpoint"] == "home.example.com"
    phone.page.locator(".opt-row").get_by_text("connected", exact=True).wait_for(timeout=15000)
    phone.tap("north", exact=False)
    phone.fill("Name", "North office")
    phone.page.locator(".opt-row").get_by_text("North office").wait_for()
    phone.tap("North office", exact=False)
    phone.tap("End this connection")
    phone.tap("End this connection", exact=False)
    phone.wait()
    assert not phone.api().get("links") and "links" not in json.load(urllib.request.urlopen(f"{phone.base}api/sites/north"))


def test_a_phone_in_the_vpn_gets_another_name(phone):
    phone.open("#/vpn")
    phone.fill("Public address or name", "home.example.com")
    phone.tap("Set up the VPN")
    phone.fill("New peer", "Phone")
    phone.tap("Add")
    phone.tap("Done")
    phone.tap("Phone", exact=False, inside=".pane")
    phone.fill("Name", "Old phone")
    phone.page.locator(".pane").get_by_text("Old phone").wait_for()
    assert [p["name"] for p in phone.api()["vpn"]["peers"]] == ["Old phone"]


def test_out_through_a_provider(phone):
    from lcc import wireguard
    (mine, _), (_, theirs) = wireguard.keypair(), wireguard.keypair()
    phone.open("#/vpn?exits")
    phone.page.get_by_label("The provider's file").fill(f"[Interface]\nPrivateKey = {mine}\nAddress = 10.64.7.9/32\n[Peer]\nPublicKey = {theirs}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.7:51820")
    phone.fill("Name", "sweden")
    phone.tap("Add")
    assert "No DNS server in it" in phone.page.locator(".pane").inner_text()
    phone.page.locator('input[type="file"]').set_input_files({"name": "sweden.conf", "mimeType": "text/plain", "buffer": f"[Interface]\nPrivateKey = {mine}\nAddress = 10.64.7.9/32\nDNS = 10.64.0.1\n[Peer]\nPublicKey = {theirs}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.7:51820".encode()})
    phone.tap("Add")
    phone.page.get_by_label("Add to Who goes out through it").select_option("things")
    phone.page.get_by_text("connected, for everyone in things").wait_for(timeout=15000)
    thing = next(c["name"] for c in phone.api()["clients"] if c["network"] == "things")
    phone.open(f"#/devices/{thing}")
    phone.tap("Internet through", exact=False)
    phone.tap("Straight out")
    e = phone.api()["exits"][0]
    assert e["who"] == ["things"] and e["without"] == ["@" + thing] and mine not in json.dumps(phone.api())
    phone.open("#/devices/nas")
    phone.tap("Internet through", exact=False)
    phone.tap("sweden")
    assert phone.api()["exits"][0]["who"] == ["things", "@nas"]


def test_limits_of_a_group(phone):
    phone.open("#/devices/nas")
    phone.tap("Speed and time limits", exact=False)
    phone.fill("Download", "20")
    phone.fill("Upload", "0.1")
    assert "from 0.5" in phone.page.locator("body").inner_text()
    phone.page.keyboard.press("Escape")
    phone.wait()
    assert phone.api()["limits"] == [{"who": "@nas", "down_kbit": 20000}]
    phone.page.get_by_label("Internet time a day").select_option(label="2 h")
    phone.wait()
    assert phone.api()["limits"] == [{"who": "@nas", "down_kbit": 20000, "minutes": 120}]
    phone.page.locator(".pane").get_by_text("of 2 h").wait_for()
    phone.tap("30 min")
    phone.page.locator(".pane").get_by_text("of 2 h 30 min").wait_for()
    phone.fill("Download", "")
    phone.page.get_by_label("Internet time a day").select_option(label="No limit")
    phone.wait()
    assert not phone.api().get("limits")


def test_alerts_go_out_by_mail(phone):
    phone.open("#/settings")
    phone.tap("By mail", exact=False)
    phone.fill("From", "net@example.com")
    phone.fill("Mail server", "mail.example.com")
    phone.page.get_by_label("Encryption").select_option(label="TLS from the start (465)")
    phone.wait()
    phone.fill("User", "net")
    phone.tap("Save")
    assert "who gets it" in phone.page.locator("body").inner_text()
    phone.page.get_by_placeholder("it@example.com").fill("it@example.com")
    phone.page.get_by_placeholder("it@example.com").press("Enter")
    phone.wait()
    phone.tap("Save")
    assert "needs a password" in phone.page.locator("body").inner_text()
    phone.fill("Password", "a secret")
    phone.tap("Save")
    assert phone.api()["alerts"]["mail"] == {"server": "mail.example.com", "port": 465, "security": "tls", "sender": "net@example.com",
                                             "to": ["it@example.com"], "user": "net", "password": {"$secret": "alerts_mail"}}
    phone.tap("Send a test")
    phone.page.locator(".toast", has_text="Simulated: nothing was sent").wait_for()
    phone.tap("Stop sending")
    assert not phone.api()["alerts"].get("mail")


def test_a_second_person_agrees(phone, browser):
    """Kim changes something and asks, Jo says no and then yes on another phone, and Kim's page notices."""
    ctl = phone.app.state.controller
    words = {"kim": "kim-has-a-long-password", "jo": "jo-has-a-long-password"}
    for n, w in words.items():
        ctl.accounts.put(n, {"*": "everything"}, w)
    others = browser.new_context(viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True)
    jo = Phone(others.new_page(), phone.base)


    def come(p, name, where):
        p.page.goto(p.base + "next/" + where)
        p.page.get_by_label("Name").fill(name)
        p.page.get_by_label("Password").fill(words[name])
        p.page.get_by_role("button", name="Sign in").tap()
        p.page.locator("main").wait_for()
    try:
        come(phone, "kim", "#/settings?agree")
        phone.tap("For every change")
        phone.page.locator('[aria-pressed=true]:has-text("For every change")').wait_for()
        phone.page.evaluate("location.hash = '#/devices/nas'")
        phone.wait(300)
        ctl.edit("demo", lambda d: d["clients"][0].__setitem__("note", "new"), "Change a note", "kim")
        phone.page.reload()
        bar = phone.page.locator("aside.apply")
        bar.get_by_text("Needs a second person").wait_for()
        assert bar.get_by_role("button", name="Apply").count() == 0
        bar.get_by_role("link", name="Ask").tap()
        phone.page.get_by_text("jo can agree.").wait_for()
        phone.fill("What it is about", "a note")
        phone.tap("Ask")
        phone.page.get_by_text("You asked just now").wait_for()
        come(jo, "jo", "#/map")
        jo.page.get_by_text("kim asks for a second person").first.tap()
        jo.fill("A word about it", "wrong device")
        jo.tap("Do not agree")
        jo.page.get_by_text("jo does not agree").wait_for()
        phone.page.get_by_text("jo does not agree").wait_for(timeout=15000)
        jo.tap("Agree")
        jo.page.get_by_text("jo agrees").wait_for()
        bar.get_by_role("button", name="Apply").wait_for(timeout=15000)
        bar.get_by_role("button", name="Apply").tap()
        phone.page.get_by_text("Applied", exact=True).first.wait_for()
        assert not ctl.accounts._all("select 1 from agreed where yes = 0") and not jo.errors
    finally:
        others.close()


def test_what_is_known_about_somebody(phone):
    """Handed out as a file, then deleted; the client itself stays."""
    phone.open("#/devices/nas?usage")
    with phone.page.expect_download() as got:
        phone.tap("Save all that is known")
    told = json.loads(Path(got.value.path()).read_text())
    assert got.value.suggested_filename == "nas.json" and told["settings"]["name"] == "nas" and told["there"]
    phone.tap("Delete all that is known")
    phone.page.get_by_text("Its settings stay.").wait_for()
    phone.tap("Delete all that is known")
    phone.page.get_by_text("Deleted").first.wait_for()
    now = phone.api("/clients/nas/about")
    assert len(now["there"]) <= 1 and phone.client("nas")
    phone.open("#/settings?memory")
    phone.flip("When a client was there")
    assert phone.api()["history"]["presence"] is False


def test_who_goes_first(phone):
    """Calls first, and a client picked for each end of the queue."""
    phone.open("#/internet?sqm")
    phone.flip("Calls and meetings first")
    phone.wait()
    assert phone.api()["priority"] == {"calls": True}
    phone.page.get_by_label("Add to First").select_option(value="@nas")
    phone.wait()
    assert phone.api()["priority"] == {"calls": True, "first": ["@nas"]}
    assert not phone.page.get_by_label("Add to Last").locator("option[value='@nas']").count()
    phone.page.locator(".chip button").first.tap()
    phone.wait()
    phone.flip("Calls and meetings first")
    phone.wait()
    assert not phone.api().get("priority")


def test_access_points_by_radio(phone):
    """Switched on: a key of its own, a channel that stays; and off again."""
    phone.open("#/wifi?mesh")
    phone.flip("Link access points by radio")
    phone.page.get_by_text("New key for the link").wait_for()
    doc = phone.api()
    assert doc["wifi"]["mesh"] == {"key": {"$secret": "mesh_key"}} and doc["wifi"]["radios"]["5g"]["channel"] == 36
    phone.flip("Link access points by radio")
    phone.page.get_by_text("New key for the link").wait_for(state="detached")
    assert not phone.api()["wifi"].get("mesh")


def test_an_access_point_that_takes_over(phone):
    """It gets the router's line over a port of its own, and gives it up again."""
    phone.open("#/internet?spare")
    phone.page.get_by_label("Access point").wait_for()
    phone.tap("Let ap-hall take over")
    phone.page.get_by_role("button", name="Nobody takes over").wait_for()
    dev = lambda n: next(d for d in phone.api()["devices"] if d["name"] == n)   # noqa: E731
    line, port = dict(dev("gw")["wan"]), dev("ap-hall")["stands_in"]["port"]
    assert dev("ap-hall")["stands_in"] == line | {"port": port} and port not in dev("ap-hall")["ports"]
    phone.tap("Nobody takes over")
    phone.page.get_by_label("Access point").wait_for()
    assert not dev("ap-hall").get("stands_in")


def test_a_page_for_guests(phone):
    """Switched on in the network, vouchers made, one taken back."""
    phone.open("#/networks/visitors?welcome")
    phone.tap("Type in a voucher")
    phone.page.get_by_label("Title").wait_for()
    net = lambda: next(n for n in phone.api()["networks"] if n["name"] == "visitors")   # noqa: E731
    assert net()["welcome"] == {"vouchers": True}
    phone.page.get_by_label("Text", exact=True).fill("Be kind.")
    phone.page.get_by_label("Note").fill("Room 4")
    phone.page.get_by_label("How many").fill("2")
    phone.page.get_by_label("How many").blur()
    phone.tap("Make 2 vouchers")
    phone.page.get_by_text("Room 4, not used yet, 1 day").first.wait_for()
    assert net()["welcome"] == {"vouchers": True, "text": "Be kind."}
    assert len(phone.api("/vouchers")) == 2
    phone.page.get_by_role("button", name=re.compile("^Take back")).first.tap()
    phone.tap("Take it back")
    phone.page.get_by_role("button", name="Take it back").wait_for()
    phone.tap("Take it back")
    phone.page.wait_for_function("document.querySelectorAll('.pass').length === 1")
    assert len(phone.api("/vouchers")) == 1
    phone.tap("Accept terms")
    phone.page.get_by_label("Accepted for").wait_for()
    phone.tap("Nothing")
    phone.page.get_by_label("Title").wait_for(state="detached")
    assert "welcome" not in net()


def test_a_site_from_nothing(tmp_path, browser):
    """An empty controller asks for its first site; the next one is made on the page about the sites."""
    (root := tmp_path / "sites").mkdir()
    app = create_app(Config(root, monitor_interval=2, demo=True))         # which puts its two sites there
    for f in root.iterdir():
        shutil.rmtree(f)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    with serve(app) as base:
        context = browser.new_context(viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True)
        p = Phone(context.new_page(), base)
        p.page.goto(f"{base}next/")
        p.page.get_by_role("heading", name="Your first site").wait_for()
        for n in ("Bäckerei Süd", "Lager"):
            p.fill("Name", n)
            p.page.get_by_role("radio", name="Not here yet").or_(p.page.get_by_role("button", name="Not here yet")).first.tap()
            p.fill("Password for the devices", "correct horse")
            p.fill("Wi-Fi name", "Shop")
            p.page.get_by_role("button", name="Create the site").tap()
            p.page.get_by_role("status").filter(has_text=f"{n} is there").wait_for()
            p.wait(400)
            assert p.page.locator(".err").count() == 0
            if n == "Lager":
                break
            p.open("#/settings?another")
        assert p.page.get_by_label("Site", exact=True).locator("option").all_inner_texts() == ["Bäckerei Süd", "Lager"]
        assert sorted(f.name for f in root.iterdir() if f.name != ".git") == ["baeckerei-sued", "lager"]
        assert not p.errors
        context.close()
