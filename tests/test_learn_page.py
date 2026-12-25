"""Learning what a device needs, on its page on a phone: watching, taking the rules, and all of it in German."""
import json
import time
import urllib.request

import pytest

from lcc import learn
from test_findings_page import SAME, asked, speak, store_of  # noqa: F401
from test_next import browser, phone  # noqa: F401

LINE = "Only what it needs"


def put(phone, *ops):  # noqa: F811
    r = urllib.request.Request(f"{phone.base}api/sites/demo/changes", json.dumps({"ops": ops}).encode(), {"Content-Type": "application/json", "X-Requested-With": "lcc"}, method="POST")
    return json.load(urllib.request.urlopen(r))


def detection(phone, **what):  # noqa: F811
    put(phone, {"op": "section", "section": "detection", "value": (phone.api().get("detection") or {}) | what})


def said(phone):  # noqa: F811
    return phone.page.locator("main").inner_text()


def test_a_device_is_watched_and_forgotten(phone):  # noqa: F811
    detection(phone, names=False, connections=False)
    phone.open("#/devices/printer?learn")
    phone.page.get_by_role("link", name="Switch on names and connections first").wait_for()
    detection(phone, names=True, connections=True)
    phone.open("#/devices/printer?learn")
    phone.tap("Watch it for 14 days")
    phone.page.get_by_text("Nothing was seen of it yet.").wait_for()
    store, _ = store_of(phone)
    (mac, x), = [(m, x) for m, x in learn.noted(store).items() if x["name"] == "printer"]
    # Something is seen: it is shown, and not offered before the days are over.
    learn._put(store, learn.noted(store) | {mac: x | {"names": ["ink.example"], "doors": ["tcp 443"]}})
    phone.open("#/devices/printer?learn")
    phone.page.get_by_text("ink.example").wait_for()
    assert not phone.page.get_by_role("button", name="Take these rules").count() and "nothing is noted right now" not in said(phone)
    detection(phone, names=False)
    phone.open("#/devices/printer?learn")
    phone.page.get_by_text("nothing is noted right now").wait_for()
    phone.tap("Stop and forget")
    phone.page.get_by_role("button", name="Stop and forget").last.tap()
    phone.wait()
    assert mac not in learn.noted(store)


def test_the_rules_are_taken_and_the_notes_go_with_the_apply(phone):  # noqa: F811
    store, _ = store_of(phone)
    was = [r["id"] for r in phone.api()["firewall"]["rules"]]
    phone.open("#/devices/thermostat?learn")
    phone.page.get_by_text("warm.example").wait_for()
    text = said(phone)
    assert "everything else" in text and "refused" in text and "Some addresses have no name, and they may change." in text
    phone.tap("Take these rules")
    phone.page.get_by_text("Once they are applied, what was noted is deleted").wait_for()
    now = [r["id"] for r in phone.api()["firewall"]["rules"]]
    new = now[:len(now) - len(was)]
    assert now[len(new):] == was and new[-1] == "only_thermostat_rest" and all(i.startswith("only_thermostat_") for i in new)
    assert not phone.page.get_by_role("button", name="Take these rules").count() and learn.noted(store)
    r = urllib.request.Request(f"{phone.base}api/sites/demo/apply", b"{}", {"Content-Type": "application/json", "X-Requested-With": "lcc"}, method="POST")
    urllib.request.urlopen(r)
    end = time.time() + 20
    while learn.noted(store) and time.time() < end:
        time.sleep(.2)
    assert not learn.noted(store)
    phone.open("#/devices/thermostat")
    assert "not watched" in said(phone)


def test_only_who_may_do_everything_sees_it(phone):  # noqa: F811
    """What a device looks up is not for everybody who may isolate one."""
    asked_for = []
    phone.page.on("request", lambda r: asked_for.append(r.url))
    phone.open("#/devices/thermostat")
    assert LINE in said(phone) and any(u.endswith("/learn") for u in asked_for)

    def everyday(route):
        r = route.fetch()
        route.fulfill(response=r, json=r.json() | {"rights": {"*": "everyday"}})
    phone.page.route("**/api/me", everyday)
    asked_for.clear()
    phone.open("#/devices/thermostat")
    assert LINE not in said(phone) and not any(u.endswith("/learn") for u in asked_for)


def test_all_of_it_is_german(phone, asked):  # noqa: F811
    detection(phone, names=True, connections=True)
    store, _ = store_of(phone)
    (mac, x), = learn.noted(store).items()
    learn._put(store, {mac: x | {"much": True, "own": True}})
    speak(phone, "de")
    wide = lambda: phone.page.evaluate("document.documentElement.scrollWidth")          # noqa: E731
    phone.open("#/devices/thermostat?learn")
    phone.page.get_by_text("alles andere").wait_for()
    text = said(phone)
    assert "Einige Adressen haben keinen Namen" in text and "Es fragt einen eigenen DNS-Server" in text and "wie ein Computer oder ein Handy" in text and wide() <= 390
    phone.tap("Diese Regeln übernehmen")
    phone.page.get_by_text("Die Regeln sind gespeichert").wait_for()
    phone.open("#/devices/printer?learn")
    phone.tap("14 Tage beobachten")
    phone.page.get_by_text("Von ihm war noch nichts zu sehen").wait_for()
    detection(phone, names=False)
    for where in ("#/devices/printer?learn", "#/devices/nas?learn", "#/devices/printer"):
        phone.open(where)
        assert wide() <= 390, where
    assert not asked - SAME - {"Ping"}


@pytest.fixture(autouse=True)
def no_errors(phone):  # noqa: F811
    yield
    assert not phone.errors
