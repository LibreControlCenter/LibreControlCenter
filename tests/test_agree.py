"""A second person who has to agree (lcc.agree)."""
import pytest

from lcc import state
from test_access import PASSWORDS, come, ctl, quick          # noqa: F401

NOTE = {"ops": [{"op": "change", "collection": "clients", "key": "laptop", "changes": {"note": "x"}}]}


@pytest.fixture
def two(ctl, come):                      # noqa: F811
    """Root and olga may do everything on a, eve everyday things. The site is on its devices."""
    ctl.accounts.put("olga", {"a": "everything"}, PASSWORDS["olga"])
    d = ctl.site_dir("a")
    state.record(d, [x["name"] for x in ctl.doc("a")["devices"]], state.head(d))
    ctl.pushed = []
    ctl.start = lambda site, kind, user, names, work: ctl.pushed.append((kind, str(user))) or type("J", (), {"view": lambda s: {"id": "j"}, "id": "j"})()
    return ctl, come("root"), come("olga"), come("eve")


def big(c, n=1):
    r = c.put("/api/sites/a/sections/access", json=c.get("/api/sites/a").json()["access"] | {"ssh_keys": [f"ssh-ed25519 {'A' * 60}{n} k"]})
    assert r.status_code == 200, r.text


def small(c, note="x"):
    who = c.get("/api/sites/a").json()["clients"][0]
    r = c.put(f"/api/sites/a/clients/{who['name']}", json=who | {"note": note})
    assert r.status_code == 200, r.text


stand = lambda c: c.get("/api/sites/a/pending").json()["agree"]                         # noqa: E731
apply = lambda c, **kw: c.post("/api/sites/a/apply", json=kw)                           # noqa: E731
says = lambda c, yes=True, **kw: c.post("/api/sites/a/agree", json={"seen": stand(c)["digest"], "yes": yes} | kw)      # noqa: E731
rule = lambda c, needs, site="a": c.put("/api/agree", json={"site": site, "needs": needs})     # noqa: E731
said = lambda ctl: [e["text"] for e in ctl.store("a").events() if e["kind"] == "agree"]         # noqa: E731,F811


def test_without_the_rule_nothing_is_different(two):
    ctl, root, _, _ = two                # noqa: F811
    big(root)
    assert stand(root) is None and apply(root).status_code == 202 and ctl.pushed == [("apply", "root")]
    assert root.post("/api/sites/a/apply").status_code == 202                           # without a body, as before


def test_nobody_puts_their_own_change_onto_the_devices(two):
    ctl, root, olga, _ = two             # noqa: F811
    assert rule(root, "all").json() == {"rules": {"a": "all"}}
    big(root)
    r = apply(root)
    assert r.status_code == 403 and "second person" in r.json()["detail"] and not ctl.pushed
    assert says(root).status_code == 403 and not stand(root)["may"] and stand(root)["people"] == ["olga"]
    assert root.post("/api/sites/a/agree/ask", json={"note": "new key"}).json()["asked"]["note"] == "new key"
    now = stand(olga)
    assert now["may"] and now["asked"]["user"] == "root" and now["authors"] == ["root"] and not now["enough"]
    assert apply(olga).status_code == 403                                                # looking comes first
    assert says(olga).json()["enough"]
    assert apply(root).status_code == 202 and ctl.pushed == [("apply", "root")]
    assert said(ctl)[:2] == ["olga agrees to the changes", "root asks for a second person to look at changes: new key"]


def test_one_more_change_and_it_is_asked_again(two):
    ctl, root, olga, _ = two             # noqa: F811
    rule(root, "all")
    big(root)
    old = stand(olga)["digest"]
    assert says(olga).json()["enough"]
    big(root, 2)
    assert not stand(root)["enough"] and apply(root).status_code == 403
    assert olga.post("/api/sites/a/agree", json={"seen": old, "yes": True}).status_code == 409


def test_two_who_both_changed_something_need_each_other(two):
    ctl, root, olga, _ = two             # noqa: F811
    rule(root, "all")
    big(root)
    small(olga)
    assert stand(root)["authors"] == ["olga", "root"]
    assert not says(root).json()["enough"] and apply(root).status_code == 403
    assert says(olga).json()["enough"] and apply(root).status_code == 202


def test_a_no_holds_it(two):
    ctl, root, olga, _ = two             # noqa: F811
    ctl.accounts.put("kim", {"a": "everything"}, "kim-has-everything-too")
    rule(root, "all")
    big(root)
    assert not says(olga, False, note="wrong key").json()["enough"]
    assert stand(root)["said"][0] | {"at": 0} == {"user": "olga", "at": 0, "yes": False, "note": "wrong key"}
    ctl.accounts._do("insert into agreed values ('a', ?, 'kim', 1, 1, '')", stand(root)["digest"])
    assert not stand(root)["enough"]
    assert says(olga).json()["enough"]


def test_only_what_goes_beyond_everyday(two):
    ctl, root, olga, eve = two           # noqa: F811
    rule(root, "big")
    small(eve)
    assert stand(eve) is None and apply(eve).status_code == 202
    big(root)
    assert stand(root)["people"] == ["olga"]                                             # eve could not apply it, so she cannot agree
    assert says(eve).status_code == 403


def test_everyday_people_agree_to_everyday_things(two):
    ctl, root, olga, eve = two           # noqa: F811
    rule(root, "all")
    small(root)
    assert says(eve).json()["enough"] and apply(root).status_code == 202


def test_alone_with_a_reason_and_everybody_hears_of_it(two):
    ctl, root, olga, eve = two           # noqa: F811
    rule(root, "all")
    big(root)
    assert apply(root, alone="  ").status_code == 403
    assert apply(root, alone="the line is down").status_code == 202
    assert said(ctl)[0] == "root applied changes without a second person: the line is down"
    ctl.pushed.clear()
    small(eve)
    assert apply(eve, alone="me too").status_code == 403 and not ctl.pushed


def test_a_yes_goes_with_the_account(two):
    ctl, root, olga, _ = two             # noqa: F811
    rule(root, "all")
    big(root)
    assert says(olga).json()["enough"]
    ctl.accounts.put("olga", {"a": "look"})
    assert not stand(root)["enough"] and apply(root).status_code == 403


def test_the_rule_needs_two_and_whoever_runs_the_controller(two):
    ctl, root, olga, _ = two             # noqa: F811
    assert rule(olga, "all").status_code == 403
    assert rule(root, "all", "b").status_code == 422 and rule(root, "all", "*").status_code == 422
    ctl.accounts.put("olga", {"*": "everything"})
    assert rule(root, "all", "*").status_code == 200
    assert rule(root, "none").json()["rules"] == {"*": "all", "a": "none"}
    big(root)
    assert stand(root) is None and "Nobody has to agree to changes any more" in said(ctl)[0]
    assert rule(root, None).json()["rules"] == {"*": "all"} and stand(root)["needs"] == "all"


def test_a_set_time_wants_it_too(two):
    ctl, root, olga, _ = two             # noqa: F811
    rule(root, "all")
    big(root)
    new = lambda: root.post("/api/rollouts", json={"sites": ["a"], "what": "apply", "sizes": [1], "pause": 0, "at": None})      # noqa: E731
    r = new()
    assert r.status_code == 403 and r.json()["detail"].startswith("a: A second person")
    says(olga)
    assert new().status_code == 200


def test_whoever_comes_with_the_token_is_nobody_s_second_person(two, come):         # noqa: F811
    ctl, root, olga, _ = two             # noqa: F811
    from lcc.access import anybody
    from lcc.agree import look
    rule(root, "all")
    big(root)
    d = ctl.site_dir("a")
    assert not look(ctl, "a", d, state.pending(d, [x["name"] for x in ctl.doc("a")["devices"]]), anybody("api"))["may"]
