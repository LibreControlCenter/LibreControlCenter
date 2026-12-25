"""The newer choices of a rule and of the DNS filter on a phone: websites, countries,
lists, who is signed in, apps, and a network whose devices are kept apart. Nothing
may be let through on the way to a choice."""
import json
import time
import urllib.error
import urllib.request

import pytest

from test_findings_page import SAME, asked, speak  # noqa: F401
from test_next import browser, phone  # noqa: F401

RULE = "thermostat_wan"                    # things to the internet, allowed


def put(phone, ops):  # noqa: F811
    r = urllib.request.Request(f"{phone.base}api/sites/demo/changes", json.dumps({"ops": ops}).encode(), {"Content-Type": "application/json", "X-Requested-With": "lcc"}, method="POST")
    try:
        return json.load(urllib.request.urlopen(r))
    except urllib.error.HTTPError as e:
        raise AssertionError(e.read().decode()) from None


def rule(phone, id=RULE, kind="rules"):  # noqa: F811
    return next(r for r in phone.api()["firewall"][kind] if r["id"] == id)


def lists(phone):  # noqa: F811
    return {x["name"]: x.get("countries") or x["url"] for x in phone.api()["firewall"].get("lists", [])}


def add(phone, label, value):  # noqa: F811
    phone.page.get_by_label(f"Add to {label}", exact=True).select_option(value)
    phone.wait()


def write(phone, label, value):  # noqa: F811
    box = phone.page.locator(".f", has=phone.page.get_by_text(label, exact=True)).last.locator("input")
    box.fill(value)
    box.press("Enter")
    phone.wait()


def choose(phone, group, name):  # noqa: F811
    phone.page.get_by_role("group", name=group).get_by_role("button", name=name, exact=True).tap()
    phone.wait()


def to(phone, id=RULE):  # noqa: F811
    phone.open(f"#/security?rules:rule:rules:{id}")
    phone.page.locator(".say button").nth(2).tap()
    phone.wait()


def test_countries_only_count_with_the_first_one(phone):  # noqa: F811
    was = rule(phone)
    to(phone)
    choose(phone, "Which part of it", "countries")
    assert rule(phone) == was and "Nothing has changed yet" in phone.page.locator("body").inner_text()
    add(phone, "In these countries", "DE")
    assert rule(phone)["dest_list"] == "from_de" and lists(phone) == {"from_de": ["DE"]}
    assert "Germany" in phone.page.locator(".say").inner_text() and "Nothing has changed yet" not in phone.page.locator("body").inner_text()
    add(phone, "In these countries", "AT")
    assert lists(phone) == {"from_at_de": ["DE", "AT"]}                # the other one went with its last rule
    # Another kind leaves it as it is, until there is something of that kind.
    choose(phone, "Which part of it", "websites")
    assert rule(phone)["dest_list"] == "from_at_de"
    write(phone, "These websites", "https://www.example.org/there")
    assert rule(phone)["dest_name"] == ["example.org"] and "dest_list" not in rule(phone) and lists(phone) == {}
    # Without the last one it would be for everything, and nobody said that.
    phone.page.get_by_role("button", name="Remove example.org").tap()
    phone.wait()
    assert rule(phone)["dest_name"] == ["example.org"] and "Then it would be for everything" in phone.page.locator(".err").first.inner_text()
    choose(phone, "Which part of it", "addresses")
    write(phone, "At these addresses", "203.0.113.0/24")
    assert rule(phone)["dest_ip"] == ["203.0.113.0/24"] and "dest_name" not in rule(phone)
    choose(phone, "Which part of it", "everything")
    assert rule(phone) == was


def test_a_port_from_outside_is_not_open_to_everybody_on_the_way(phone):  # noqa: F811
    put(phone, [{"op": "put", "collection": "redirects", "key": "web", "value": {"id": "web", "name": "Web", "src": "wan", "src_dport": 443, "dest": "lan", "dest_ip": ["@nas"], "src_ip": ["203.0.113.7"], "target": "DNAT"}}])
    was = rule(phone, "web", "redirects")
    phone.open("#/security?ports:rule:redirects:web")
    phone.page.locator(".say button").first.tap()
    phone.wait()
    for other in ("countries", "a list"):
        choose(phone, "Who from there", other)
        assert rule(phone, "web", "redirects") == was
    write(phone, "Add a list by its web address", "https://lists.example/ours.txt")
    got = rule(phone, "web", "redirects")
    (name, url), = lists(phone).items()
    assert got["src_list"] == name and "src_ip" not in got and url == "https://lists.example/ours.txt"
    # The same address is the same list, another one of the same server is not.
    to(phone)
    choose(phone, "Which part of it", "a list")
    write(phone, "Add a list by its web address", "https://lists.example/ours.txt")
    assert rule(phone)["dest_list"] == name and len(lists(phone)) == 1
    write(phone, "Add a list by its web address", "https://lists.example/more.txt")
    assert len(lists(phone)) == 2 and rule(phone, "web", "redirects")["src_list"] == name
    assert "ours.txt" in phone.page.get_by_label("On this list").inner_text()
    # And who opens the rule again sees which it is.
    phone.page.reload()
    phone.page.locator(".say button").nth(2).tap()
    phone.wait()
    assert phone.page.get_by_label("On this list").input_value() == rule(phone)["dest_list"]
    phone.tap("Delete")
    phone.page.get_by_role("button", name="Delete").last.tap()
    phone.wait()
    assert list(lists(phone)) == [name]


def test_a_new_rule_brings_its_list(phone):  # noqa: F811
    phone.open("#/security?rules:new-rule:things:wan")
    phone.page.locator(".say button").nth(2).tap()
    phone.wait()
    choose(phone, "Which part of it", "countries")
    codes = ["DE", "AT", "CH", "FR", "IT", "NL", "BE", "LU", "DK"]
    for c in codes:
        add(phone, "In these countries", c)
    assert "Germany" in phone.page.locator(".say").inner_text() and lists(phone) == {}
    before = {r["id"] for r in phone.api()["firewall"]["rules"]}
    phone.tap("Add rule")
    new = next(r for r in phone.api()["firewall"]["rules"] if r["id"] not in before)
    assert lists(phone) == {new["dest_list"]: codes} and new["dest_list"].startswith("from_9_")
    assert "Denmark" in phone.page.locator("main").inner_text()


def test_a_rule_for_who_is_signed_in(phone):  # noqa: F811
    ctl = phone.app.state.controller
    ctl.store("demo").put_credential({"id": "u1", "kind": "login", "wlan": "office", "name": "anna", "key": "invented-words", "made": int(time.time())})
    put(phone, [{"op": "put", "collection": "rules", "key": "desk", "value": {"id": "desk", "name": "Desk", "src": "lan", "dest": "things", "target": "ACCEPT"}}])
    phone.open("#/security?rules:rule:rules:desk")
    phone.page.locator(".say button").first.tap()
    phone.wait()
    add(phone, "Or only who is signed in as", "anna")
    assert rule(phone, "desk")["src_user"] == ["anna"] and "anna (signed in)" in phone.page.locator(".say").inner_text()
    # A user and a device do not go together, nor a user and a country.
    assert phone.page.get_by_label("Add to Everyone there, or only", exact=True).count() == 0
    put(phone, [{"op": "put", "collection": "rules", "key": "desk", "value": rule(phone, "desk") | {"dest": "wan"}}])
    to(phone, "desk")
    assert [x.strip() for x in phone.page.get_by_role("group", name="Which part of it").get_by_role("button").all_inner_texts()] == ["everything", "addresses"]


def test_apps_are_blocked_for_a_network_and_not_for_one_in_it(phone):  # noqa: F811
    special = lambda: {x["who"]: x for x in phone.api().get("dns", {}).get("special", [])}  # noqa: E731
    phone.open("#/networks/things?answers")
    add(phone, "Blocked apps", "tiktok")
    phone.page.get_by_role("button", name="gambling", exact=True).tap()
    phone.wait()
    write(phone, "Blocked websites", "https://games.example/play")
    write(phone, "Allowed all the same", "good.games.example")
    got = special()["things"]
    assert (got["apps"], got["categories"], got["blocked"], got["allowed"]) == (["tiktok"], ["gambling"], ["games.example"], ["good.games.example"])
    phone.open("#/devices/thermostat?answers")
    text = phone.page.locator("body").inner_text()
    assert "From things: TikTok, gambling, games.example" in text
    phone.flip("Block nothing here all the same")
    assert special()["@thermostat"]["open"] is True
    phone.flip("Block nothing here all the same")
    assert "@thermostat" not in special()
    # With the last one what was allowed beside it goes as well.
    phone.open("#/networks/things?answers")
    for name in ("Remove TikTok", "Remove games.example"):
        phone.page.get_by_role("button", name=name).tap()
        phone.wait()
    phone.page.get_by_role("button", name="gambling", exact=True).tap()
    phone.wait()
    assert "things" not in special()


def test_without_the_list_of_apps_the_rest_goes_on(phone):  # noqa: F811
    phone.app.state.controller.apps.kept.given.clear()
    phone.app.state.controller.apps.kept.why["https://adguardteam.github.io/HostlistsRegistry/assets/services.json"] = "the server answers 503"
    phone.open("#/networks/things?answers")
    assert "The list of apps is not there: the server answers 503" in phone.page.locator("body").inner_text()
    write(phone, "Blocked websites", "games.example")
    assert phone.api()["dns"]["special"][0]["blocked"] == ["games.example"]


def test_a_network_keeps_its_devices_apart(phone):  # noqa: F811
    phone.open("#/networks/things?apart")
    for name, value in (("kept apart", "on"), ("only through the router", "rules"), ("reach each other", "off")):
        choose(phone, "Devices in this network", name)
        got = next(n for n in phone.api()["networks"] if n["name"] == "things").get("apart", "off")
        assert got == value
    phone.open("#/networks/lan")
    assert "Between its devices" not in phone.page.locator("main").inner_text()        # ours are in there


def test_all_of_it_is_german(phone, asked):  # noqa: F811
    put(phone, [{"op": "put", "collection": "redirects", "key": "web", "value": {"id": "web", "name": "Web", "src": "wan", "src_dport": 443, "dest": "lan", "dest_ip": ["@nas"], "target": "DNAT"}},
                {"op": "section", "section": "dns", "value": {"domain": "lan", "special": [{"who": "things", "apps": ["tiktok"], "categories": ["adult"]}]}}])
    speak(phone, "de")
    for where, nth, group, names in ((f"#/security?rules:rule:rules:{RULE}", 2, "Welcher Teil davon", ["Websites", "Länder", "eine Liste", "Adressen"]),
                                     ("#/security?ports:rule:redirects:web", 0, "Wer von dort", ["Länder", "eine Liste", "Adressen"])):
        phone.open(where)
        phone.page.locator(".say button").nth(nth).tap()
        phone.wait()
        for name in names:
            choose(phone, group, name)
            assert phone.page.evaluate("document.documentElement.scrollWidth") <= 390, name
    for where in ("#/networks/things?answers", "#/devices/thermostat?answers", "#/networks/things?apart"):
        phone.open(where)
        assert phone.page.evaluate("document.documentElement.scrollWidth") <= 390
    choose(phone, "Geräte in diesem Netz", "getrennt")
    assert not asked - SAME - {"Ping", "example.org", "https://example.org/list.txt"}


@pytest.fixture(autouse=True)
def no_errors(phone):  # noqa: F811
    yield
    assert not phone.errors
