"""What the radios hear, the hours a Wi-Fi is on, and the code to join it."""
import json

import pytest
from fastapi.testclient import TestClient

from lcc import air
from lcc.load import edit_site, load_site
from lcc.server import Config, create_app
from test_features import files, root  # noqa: F401


def wlan(d, wid):
    return next(w for w in d["wifi"]["wlans"] if w["id"] == wid)


def raw(channel, heard, band="2g", htmode="HE20", channels=None, **more):
    return {"radios": [{"band": band, "channel": channel, "htmode": htmode, "channels": channels or list(range(1, 14)), "neighbours": heard, **more}]}


def test_how_wide_a_wifi_is():
    assert air.block("2g", 6, 20) == (2427, 2447)
    assert air.block("2g", 1, 40) == (2402, 2442) and air.block("2g", 11, 40) == (2432, 2472)
    assert air.block("5g", 44, 80) == (5170, 5250) and air.block("5g", 149, 80) == (5735, 5815)
    assert air.block("5g", 100, 160) == (5490, 5650) and air.block("6g", 37, 160) == (6105, 6265)
    assert air.spread("5g", {"channel": 40, "vht": {"channel_width": 80}}) == (5170, 5250)
    assert air.spread("2g", {"channel": 6, "width": 2040, "side": "below"}) == (2407, 2447)
    assert air.spread("2g", {"channel": 6, "width": 20, "side": "below"}) == (2427, 2447)


def test_which_channel(root):
    site = load_site(root / "s")
    loud = lambda c, s=-50, **k: {"ssid": "x", "bssid": "02:00:00:00:00:01", "channel": c, "signal": s, **k}  # noqa: E731
    r = air.judge(site, raw(1, [loud(1), loud(1), loud(6, -85)]), 5)["radios"][0]
    assert r["suggest"] == 11 and r["crowd"] == 2 and [c["crowd"] for c in r["channels"]][2] == 0
    # A little better is no reason to move everybody.
    assert air.judge(site, raw(1, [loud(1, -75)]), 5)["radios"][0]["suggest"] is None
    # A block that is not allowed as a whole is no choice, and weather radar counts against one.
    five = air.judge(site, raw(36, [loud(36, vht={"channel_width": 80}), loud(40)], "5g", "HE80", [36, 40, 44, 48, 52, 56, 60, 100, 104, 108, 112]), 5)["radios"][0]
    assert [c["channel"] for c in five["channels"]] == [36, 100] and five["suggest"] == 100 and five["channels"][1]["radar"]
    ours = site.wifi.wlans[0].ssid
    assert air.judge(site, raw(1, [loud(1) | {"ssid": ours}]), 5)["radios"][0]["neighbours"][0]["ours"]


def test_how_strong_it_may_send_counts(root):
    site = load_site(root / "s")
    every = [*range(36, 65, 4), *range(100, 145, 4), *range(149, 166, 4)]
    germany = {str(c): 23 if c < 52 else 20 if c < 100 else 26 if c < 144 else 13 for c in every}
    look = lambda heard=(), **k: air.judge(site, raw(149, list(heard), "5g", "HE80", every, **k), 5)["radios"][0]   # noqa: E731
    r = look(power=germany)
    # Empty, and hardly heard in the next room. The block from 132 is as weak at its end.
    assert r["crowd"] == 0 and r["power"] == 13 and r["suggest"] == 36
    assert {c["channel"]: c["power"] for c in r["channels"]} == {36: 23, 52: 20, 100: 26, 116: 26, 132: 13, 149: 13}
    full = [{"ssid": "x", "bssid": "02:00:00:00:00:01", "channel": c, "signal": -50, "vht": {"channel_width": 80}} for c in (36, 40, 52, 100)]
    assert look(full, power=germany)["suggest"] == 116
    # Where all may send alike, or the site wants less anyway, or nobody knows: as empty as it is, it stays.
    for k in ({"power": dict.fromkeys(germany, 23)}, {"power": germany, "most": 10}, {}):
        assert look(**k)["suggest"] is None
    linked = site.model_copy(update={"wifi": site.wifi.model_copy(update={"mesh": type("M", (), {"band": "5g"})()})})
    assert {c["channel"] for c in air.judge(linked, raw(149, [], "5g", "HE80", every, power=germany), 5)["radios"][0]["channels"]} == {36, 149}


def test_automatic_keeps_off_the_weak_channels(root):
    def on(country, channel="auto", htmode="HE80"):
        def change(d):
            d["wifi"]["country"] = country
            d["wifi"]["radios"]["5g"].update(channel=channel, htmode=htmode)
        return files(root, change=change)["/etc/config/wireless"].content
    assert "list channels '36-64'" in on("DE") and "list channels '100-128'" in on("DE") and "list channels '100-140'" in on("DE", htmode="HE40")
    assert "list channels" not in on("US") and "list channels" not in on("DE", 149)


def test_apart_on_every_band(root):
    wifi = files(root, change=lambda d: wlan(d, "main").update(isolate=True))["/etc/config/wireless"].content
    for part in wifi.split("config wifi-iface ")[1:]:
        assert ("option isolate '1'" in part) == ("option bridge_isolate '1'" in part)
    assert "option bridge_isolate '1'" in wifi.split("'wifi_main_2g'")[1].split("config ")[0]


def test_a_scan_in_the_demo(tmp_path):
    api = TestClient(create_app(Config(tmp_path / "sites", demo=True, monitor_interval=0)))
    assert api.get("/api/sites/demo/air").json() == {}
    got = api.post("/api/sites/demo/devices/gw/air").json()
    assert {r["band"] for r in got["radios"]} == {"2g", "5g"}
    assert api.get("/api/sites/demo/air").json()["gw"] == got
    assert api.post("/api/sites/demo/devices/nobody/air").status_code == 404
    j = api.post("/api/sites/demo/wlans/main/join").json()
    assert j["password"] and "<svg" in j["qr"]
    assert "own" in api.post("/api/sites/demo/wlans/office/join").json()["detail"]
    assert j["password"] not in json.dumps(api.get("/api/sites/demo").json())


def test_hours(root):
    def change(d):
        w = wlan(d, "main")
        w["hours"] = [{"start": "07:00", "stop": "22:00", "days": ["mon", "fri"]}, {"start": "20:00", "stop": "02:00"}]
    f = files(root, change=change)
    assert f["/etc/lcc/hours"].content.splitlines()[:2] == ["wifi_main_2g mon,fri 07:00 22:00", "wifi_main_2g mon,tue,wed,thu,fri,sat,sun 20:00 02:00"]
    wifi = f["/etc/config/wireless"].content
    # What comes and goes is last, and whether it is off is the device's to say.
    assert wifi.index("wifi_things_2g") < wifi.index("wifi_main_2g") and "option disabled '0'" in wifi.split("'wifi_main_2g'")[1].split("config ")[0]
    assert "file /etc/lcc/hours" in f["/etc/lcc/own"].content and "/etc/rc.d/S18lcc-hours" in f["/etc/sysupgrade.conf"].content
    edit_site(root / "s", lambda d: wlan(d, "main").update(enabled=False))
    assert "/etc/lcc/hours" not in files(root)
    with pytest.raises(ValueError, match="either a schedule or an MQTT switch"):
        edit_site(root / "s", lambda d: wlan(d, "main").update(toggle="x"))
    with pytest.raises(ValueError):
        edit_site(root / "s", lambda d: wlan(d, "main").update(hours=[{"start": "7:00", "stop": "24:00"}]))


def test_the_order_that_disturbs_the_fewest(root):
    f = files(root, change=lambda d: wlan(d, "main").update(hours=[{"start": "07:00", "stop": "22:00"}]))
    wifi = f["/etc/config/wireless"].content
    # Steady ones first, of them a WPA2 one last; `visitors` (WPA2) has a switch.
    at = [wifi.index(f"'wifi_{x}'") for x in ("office_5g", "things_2g", "main_2g", "visitors_2g")]
    assert at == sorted(at)


def test_a_switch_goes_to_every_device(tmp_path, monkeypatch):
    import shutil
    from pathlib import Path

    from fastapi.testclient import TestClient

    from lcc import actions
    from lcc.server import Config, create_app
    shutil.copytree(Path(__file__).parents[1] / "examples/demo", tmp_path / "sites/demo")
    api, ran, says = TestClient(create_app(Config(tmp_path / "sites"))), [], {"gw": "done", "ap-hall": "done"}
    monkeypatch.setattr(actions, "shell", lambda site, dev, cmd, *a, **k: ran.append((dev, cmd)) or says[dev])
    go = lambda wlan="visitors", on=True: api.post(f"/api/sites/demo/wlans/{wlan}/switch", json={"on": on})   # noqa: E731
    assert go().json() == {"failed": {}} and {d for d, _ in ran} == {"gw", "ap-hall"}
    assert "wifi_visitors_2g wifi_visitors_5g" in ran[0][1] and "disabled=0" in ran[0][1] and "/all/set/visitors_wifi" in ran[0][1] and "-m ON" in ran[0][1]
    go(on=False)
    assert "disabled=1" in ran[-1][1] and "-m OFF" in ran[-1][1]
    says["ap-hall"] = "uci: Entry not found"
    assert go().json()["failed"] == {"ap-hall": "uci: Entry not found"}
    says |= {"gw": "none", "ap-hall": "done"}                 # it is only on the access point
    assert go().json() == {"failed": {}}
    says["ap-hall"] = "none"
    assert go().status_code == 422 and "Apply first" in go().json()["detail"]
    was = len(ran)
    assert go("main").status_code == 422 and go("nobody").status_code == 404 and len(ran) == was


def test_a_stranger_with_our_name(tmp_path):
    app = create_app(Config(sites=tmp_path, demo=True, monitor_interval=0))
    with TestClient(app) as c:
        name = c.get("/api/sites").json()[0]["id"]
        ctl = app.state.controller
        site, store = load_site(ctl.site_dir(name)), ctl.store(name)
        ours = site.wifi.wlans[0].ssid
        heard = [{"ssid": ours, "bssid": b, "channel": 1, "signal": -60} for b in ("02:AA:00:00:00:01", "02:66:00:00:00:01")]
        judged = lambda s: {n["bssid"]: (n["ours"], n["foreign"]) for n in air.hear(ctl, name, s, "gw", raw(1, heard))["radios"][0]["neighbours"]}   # noqa: E731
        foreign = lambda: [e for e in store.events() if e["kind"] == "air"]                                                                       # noqa: E731
        # Before the first poll nobody knows our own addresses: no false alarm.
        assert judged(site) == {"02:AA:00:00:00:01": (True, False), "02:66:00:00:00:01": (True, False)} and not foreign()
        air.remember(store, ["02:aa:00:00:00:01"], 1_800_000_000)
        assert judged(site) == {"02:AA:00:00:00:01": (True, False), "02:66:00:00:00:01": (False, True)}
        judged(site)
        assert len(foreign()) == 1 and "02:66:00:00:00:01" in foreign()[0]["text"]
        fine = site.model_copy(update={"wifi": site.wifi.model_copy(update={"also_ours": ["02:66:00:00:00:01"]})})
        assert judged(fine)["02:66:00:00:00:01"] == (True, False)


def test_an_access_point_that_is_off_stays_ours():
    from lcc.store import Store
    store, now = Store(), 1_800_000_000
    air.remember(store, ["02:aa:00:00:00:01"], now)
    air.remember(store, [], now + 7 * 86400)
    assert "02:aa:00:00:00:01" in store.note("bssids")
    air.remember(store, [], now + 40 * 86400)
    assert store.note("bssids") == "{}"
