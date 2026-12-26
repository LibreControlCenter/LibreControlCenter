"""An access point in other hands: nothing it reports becomes a command on
another device, and it cannot keep the controller from looking at the rest."""
import copy
import json
import random
import subprocess
import time
from types import SimpleNamespace as N

import pytest
from fastapi.testclient import TestClient

from lcc import credentials, heard, people, signed_in, transport
from lcc.load import edit_site, load_site
from lcc.server import Config, create_app
from test_features import root  # noqa: F401
from test_monitor import PRINTER, ap_snap, gw_snap

EVIL = ["02:00:00:00:00:99; touch /tmp/x", "02:00:00:00:00:99\nis 02:00:00:00:00:98 nas said", "$(reboot)", "`reboot`", "02:00:00:00:00:99 }\nflush ruleset\n#",
        "02:00:00:00:00:99\n", "'; reboot; '", "", None, 7, ["02:00:00:00:00:99"], {"a": 1}]


@pytest.fixture
def house(root, monkeypatch):
    """A network where new devices wait, a password of its own, and all that goes to a device."""
    def change(d):
        next(n for n in d["networks"] if n["name"] == "visitors")["new_devices"] = "wait"
    edit_site(root / "s", change)
    sent = []

    def ssh(argv, seconds, given=None, **k):
        sent.append((argv[-2], argv[-1], (given or b"").decode()))
        return subprocess.CompletedProcess(argv, 0, b"done\n", b"")
    from lcc import limit
    monkeypatch.setattr(limit, "answer", ssh)
    app = create_app(Config(sites=root, monitor_interval=0, data=root / "data"))
    api = TestClient(app)
    cred = api.post("/api/sites/s/credentials", json={"minutes": 0, "kind": "password", "wlan": "visitors", "name": "Anna"}).json()["id"]
    sent.clear()
    return N(app=app, ctl=app.state.controller, api=api, cred=cred, sent=sent)


def joined(cred, *macs):
    s = ap_snap(time.time())
    s["wifi"] = [{"iface": "phy0-ap0", "ssid": "Demo-Visitors", "band": "2g", "channel": 1,
                  "stations": [{"mac": m, "key": cred, "signal": -50, "rx": 1, "tx": 1} for m in macs]}]
    return s


def look(house, ap):
    house.ctl.monitor._poll = lambda site, name: gw_snap(time.time(), 0, 0) if name == "gw" else copy.deepcopy(ap)
    house.ctl.monitor.poll_site("s")
    return [cmd for at, cmd, _ in house.sent if "cut.sh allow" in cmd]


def status(house):
    return house.ctl.monitor.live("s", house.ctl.running("s"))


def test_whoever_has_a_password_is_let_in(house):
    assert "cut.sh allow 02:00:00:00:00:99 &&" in look(house, joined(house.cred, "02:00:00:00:00:99"))[0]


def test_what_is_no_address_reaches_no_command(house):
    got = look(house, joined(house.cred, *EVIL, "02:00:00:00:00:97"))
    assert len(got) == 1 and "cut.sh allow 02:00:00:00:00:97 &&" in got[0]
    assert not [x for x in house.sent if "reboot" in str(x) or "flush ruleset" in str(x) or "touch" in str(x)]
    live = status(house)
    assert "02:00:00:00:00:97" in {c["mac"] for c in live["clients"]} and all(heard.MAC.match(c["mac"]) for c in live["clients"])


@pytest.mark.parametrize("mac", [m for m in EVIL if isinstance(m, str)])
def test_the_commands_look_for_themselves(mac):
    for make in (lambda: people.cut_command("allow", [mac]), lambda: people.kick_command([mac], 0)):
        with pytest.raises(ValueError):
            make()
    site = N(firewall=N(rules=[N(id="r", users=["ben"])]))
    said = signed_in.told(site, {"clients": [{"mac": m, "login": {"name": "ben", "kind": "login"}} for m in (mac, "02:00:00:00:00:01")]}, {"r": {}})
    assert said == "flush set inet fw4 who_r\nadd element inet fw4 who_r { 02:00:00:00:00:01 timeout 600s }\n"


def test_an_honest_answer_stays_as_it_is():
    for s in (gw_snap(1000, 5, 5), ap_snap(1000)):
        assert heard.checked(json.loads(json.dumps(s))) == s


@pytest.mark.parametrize("bad", [None, [], "x", 5, {}, {"time": "now"}, {"time": None}, {"time": float("nan")}])
def test_no_answer_at_all(house, bad):
    look(house, bad)
    live = status(house)
    assert "makes no sense" in live["devices"]["ap-hall"]["error"] and live["devices"]["gw"]["error"] is None


def places(x, at=()):
    """Every place in an answer."""
    yield at
    for k, v in x.items() if isinstance(x, dict) else enumerate(x) if isinstance(x, list) else ():
        yield from places(v, (*at, k))


def test_nonsense_anywhere_does_not_blind_the_controller(house):
    """One value after another is replaced; the router is still looked at."""
    whole = joined(house.cred, "02:00:00:00:00:99") | {"programs": {"a": {"memory": 1, "ticks": 1, "count": 1}}, "mesh": [{"mac": PRINTER, "signal": -40, "quiet": 5}],
                                                       "apart": {"macs": {PRINTER: 5}, "ports": {"lan": True}}, "asker": "192.168.10.9", "standing": None, "credentials": "x",
                                                       "doors": {"lan": {"mac": PRINTER, "user": "ben", "vlan": 10}}, "log": {"last": 5, "missed": 0, "lines": [[1.0, 30, "x"]]}}
    failed = []
    for at in [p for p in places(whole) if p]:
        for bad in ("x", None, [1], {"a": 1}, -1):
            ap = copy.deepcopy(whole)
            y = ap
            for k in at[:-1]:
                y = y[k]
            y[at[-1]] = bad
            try:
                look(house, ap)
                ok = status(house)["devices"]["gw"]["error"] is None
            except Exception as e:  # noqa: BLE001
                ok = False
                bad = f"{bad!r}: {type(e).__name__} {e}"
            if not ok:
                failed.append((".".join(map(str, at)), bad))
    assert not failed, "\n".join(map(str, failed))
