"""What is known about one client, and how long things are kept (lcc.privacy)."""
import time

from test_access import come, ctl, quick          # noqa: F401

NOW = int(time.time()) // 3600 * 3600 - 1800          # in the middle of an hour, or a minute can count for two
OTHER = "02:00:00:00:0f:0f"


def fill(ctl):                                   # noqa: F811
    s = ctl.store("a")
    c = ctl.doc("a")["clients"][0]
    who, mac = c["name"], c["mac"].lower()
    s.usage(NOW - 60, {mac: (0, 0), OTHER: (0, 0)})
    s.usage(NOW, {mac: (1000, 100), OTHER: (2000, 200)})
    s.here(NOW, 60, [{"mac": mac}, {"mac": OTHER}])
    s.names(NOW, [(mac, "example.com", 3, 0), (OTHER, "example.org", 1, 0)])
    s.event("away", f"{who} has gone", who=who)
    s.event("new", f"A device with {mac.upper()} is new")
    s.event("line", "The line is down")
    s.log([(NOW, "gw", 6, "dnsmasq", f"DHCPACK(br-lan) 10.0.0.9 {mac}"), (NOW, "gw", 6, "kernel", "nothing")],
          [(NOW, "gw", {"act": "reject", "rule": "x", "from": "lan", "to": "wan", "src": "10.0.0.9", "sport": 1, "dst": "9.9.9.9", "dport": 25,
                        "proto": "tcp", "mac": mac, "who": who, "whom": "", "line": ""})])
    return who, mac


def test_all_that_is_known_and_then_nothing(ctl, come):          # noqa: F811
    who, mac = fill(ctl)
    c, s = come("olga"), ctl.store("a")
    got = c.get(f"/api/sites/a/clients/{who}/about").json()
    assert got["addresses"][0] == mac and got["settings"]["name"] == who
    assert [len(got[k]) for k in ("seen", "there", "traffic", "names", "events", "refused", "log")] == [1, 1, 1, 1, 2, 1, 1], got
    assert "example.org" not in str(got) and OTHER not in str(got)
    assert c.delete(f"/api/sites/a/clients/{who}/about").json()["deleted"]["events"] == 2
    got = c.get(f"/api/sites/a/clients/{who}/about").json()
    assert not any(got[k] for k in ("seen", "there", "traffic", "names", "events", "refused", "log")) and got["settings"]
    assert len(s.known()) == 1 and len(s.lines(0)) == 1 and len(s.events()) == 1          # the others are as they were
    s.usage(NOW + 5, {mac: (1500, 100)})
    assert s.totals(0)[mac] == (500, 0)                                                   # and nothing is booked twice


def test_who_was_there_is_kept_only_if_it_should_be(ctl):        # noqa: F811
    s = ctl.store("a")
    assert s.here(NOW, 60, [{"mac": OTHER}], keep=False) == [OTHER] and s.here(NOW, 60, [{"mac": OTHER}], keep=False) == []
    assert not s.heard(0) and OTHER in s.known()


def test_names_are_not_for_who_may_only_look(ctl, come):         # noqa: F811
    who, _ = fill(ctl)
    for name, sees in (("leo", False), ("eve", True)):
        c = come(name)
        assert bool(c.get(f"/api/sites/a/clients/{who}/history").json()["names"]) is sees
        assert bool(c.get("/api/sites/a/usage?period=week").json()["top"]) is sees


def test_the_record_does_not_grow_for_ever(ctl, come):           # noqa: F811
    acc, c = ctl.accounts, come("root")
    for days in (10, 100, 800):
        acc._do("insert into record (at, user, address, site, what, args, status) values (?, 'x', '', null, ?, '{}', 200)", NOW - days * 86400, str(days))
    left = lambda: {r["what"] for r in acc.record() if r["user"] == "x"}          # noqa: E731
    assert c.get("/api/record/keep").json() == {"days": 730}
    acc._swept = 0
    acc.note("root", "", None, "y", {}, 200)
    assert left() == {"10", "100"}
    assert c.put("/api/record/keep", json={"days": 5}).status_code == 422
    assert c.put("/api/record/keep", json={"days": 60}).json() == {"days": 60}
    assert left() == {"10"}                                       # its own line in the record did it
    acc._do("insert into record (at, user, address, site, what, args, status) values (1, 'x', '', null, 'old', '{}', 200)")
    c.put("/api/record/keep", json={"days": 0})
    assert "old" in left()
