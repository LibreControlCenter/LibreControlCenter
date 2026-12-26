"""What comes over the git server: whoever may push there can write any name
onto a commit, and say of any commit that the devices have it."""
import pytest
from fastapi.testclient import TestClient

from lcc import state
from lcc.server import Config, create_app
from lcc.store import Store
from test_access import PASSWORDS
from test_server import git, outside_commit, remote, sites          # noqa: F401


@pytest.fixture
def house(remote, tmp_path):             # noqa: F811
    """Root and olga may do everything, eve everyday things. All of it is on the devices."""
    bare, clone, outside = remote
    app = create_app(Config(clone, git_push=True, data=tmp_path / "data", monitor_interval=0))
    ctl = app.state.controller
    for name, role in (("root", "everything"), ("olga", "everything"), ("eve", "everyday")):
        ctl.accounts.put(name, {"*": role}, PASSWORDS.get(name, "a long password"))
    d = ctl.site_dir("demo")
    ctl.mark_applied(d, [x["name"] for x in ctl.doc("demo")["devices"]], state.head(d))
    ctl.handed()
    git(outside, "pull", "-q")
    ctl.pushed = []
    ctl.start = lambda site, kind, user, names, work: ctl.pushed.append((kind, str(user))) or type("J", (), {"view": lambda s: {"id": "j"}, "id": "j"})()

    def come(name):
        who = ctl.accounts.person(name)
        return TestClient(app, headers={"Authorization": f"Bearer {ctl.accounts.token(who, 't', 1)['token']}"})
    return ctl, d, outside, come


def note(c, text):
    who = c.get("/api/sites/demo").json()["clients"][0]
    r = c.put(f"/api/sites/demo/clients/{who['name']}", json=who | {"note": text})
    assert r.status_code == 200, r.text


stand = lambda c: c.get("/api/sites/demo/pending").json()["agree"]                      # noqa: E731
apply = lambda c: c.post("/api/sites/demo/apply")                                       # noqa: E731
agrees = lambda c: c.post("/api/sites/demo/agree", json={"seen": stand(c)["digest"], "yes": True})     # noqa: E731


def pushed_as(outside, name, text="renamed"):
    git(outside, "config", "user.name", name)
    p = outside / "demo" / "site.yml"
    p.write_text(p.read_text().replace("name: demo", f"name: {text}", 1))
    git(outside, "-c", "user.email=x@x", "commit", "-qam", "outside")
    git(outside, "push", "-q")


@pytest.mark.parametrize("name", ["root", "nobody here"])
def test_a_name_on_a_pushed_commit_counts_for_nothing(house, name):
    ctl, d, outside, come = house
    root, olga = come("root"), come("olga")
    assert root.put("/api/agree", json={"site": "demo", "needs": "all"}).status_code == 200
    pushed_as(outside, name)
    ctl.synced("demo")
    now = stand(olga)
    assert now["foreign"] and now["authors"] == [] and set(now["people"]) == {"root"} and now["may"]
    assert not agrees(olga).json()["enough"] and apply(olga).status_code == 403          # it may be olga's own
    assert agrees(root).json()["enough"] and apply(root).status_code == 202


def test_what_was_made_here_stays_known_on_top_of_a_push(house):
    ctl, d, outside, come = house
    root, olga = come("root"), come("olga")
    root.put("/api/agree", json={"site": "demo", "needs": "all"})
    ctl._hand_over = lambda d: None
    note(root, "x")
    assert stand(olga)["authors"] == ["root"] and not stand(olga)["foreign"]
    was = state.head(d)
    git(outside, "-c", "user.name=o", "-c", "user.email=o@o", "commit", "-q", "--allow-empty", "-m", "nothing")
    git(outside, "push", "-q")
    ctl.synced("demo")
    assert state.head(d) != was                                                          # put on top of theirs
    now = stand(olga)
    assert now["authors"] == ["root"] and not now["foreign"] and agrees(olga).json()["enough"]


def test_the_git_server_does_not_say_what_the_devices_have(house):
    ctl, d, outside, come = house
    root, eve = come("root"), come("eve")
    pushed_as(outside, "root")
    head = git(outside, "rev-parse", "HEAD").strip()
    for x in ctl.doc("demo")["devices"]:
        git(outside, "push", "-q", "-f", "origin", f"{head}:refs/lcc/applied/demo/{x['name']}")
    ctl.synced("demo")
    assert not state.pending(d, [x["name"] for x in ctl.doc("demo")["devices"]])["changes"]
    note(eve, "x")                                                                       # and theirs would go along
    r = apply(eve)
    assert r.status_code == 403 and "name" in r.json()["detail"] and not ctl.pushed
    root.put("/api/agree", json={"site": "demo", "needs": "big"})
    assert stand(root)["foreign"] and apply(root).status_code == 403


def test_a_merge_that_brings_an_old_state_back_is_somebody_s(house):
    ctl, d, outside, come = house
    root = come("root")
    old = state.head(d)
    note(root, "x")
    ctl.handed()
    ctl.mark_applied(d, [x["name"] for x in ctl.doc("demo")["devices"]], state.head(d))
    ctl.handed()
    root.put("/api/agree", json={"site": "demo", "needs": "all"})
    git(outside, "pull", "-q")
    new = git(outside, "-c", "user.name=root", "-c", "user.email=x@x", "commit-tree", "-p", old, "-p", "HEAD", "-m", "m", f"{old}^{{tree}}").strip()
    git(outside, "push", "-q", "origin", f"{new}:main")
    ctl.synced("demo")
    assert state.head(d) == new and stand(root)["foreign"]


def test_an_error_does_not_say_the_password():
    from pydantic import ValidationError
    from test_boundary import site
    with pytest.raises(ValidationError) as e:
        site(lambda x: x["wifi"]["wlans"][0].update(password="shrt7x"))
    assert "shrt7x" not in str(e.value) and "shrt7x" not in repr(e.value)


def test_secrets_are_closed_to_others_from_the_start(tmp_path, monkeypatch):
    from pathlib import Path
    from lcc.load import write_secrets
    p, modes = tmp_path / "secrets.yml", []
    p.write_text("a: b\n")
    p.chmod(0o644)
    real = Path.replace
    monkeypatch.setattr(Path, "replace", lambda s, t: modes.append(s.stat().st_mode & 0o777) or real(s, t))
    write_secrets(tmp_path, lambda s: s.update(c="d"))
    assert modes == [0o600] and p.stat().st_mode & 0o777 == 0o600 and [x.name for x in tmp_path.iterdir()] == ["secrets.yml"]


def test_a_link_in_the_repository_leads_nowhere(house, tmp_path):
    ctl, d, outside, come = house
    (tmp_path / "private").write_text("of the controller")
    (outside / "demo" / "facts" / "gw.json").unlink(missing_ok=True)
    (outside / "demo" / "facts").mkdir(exist_ok=True)
    (outside / "demo" / "facts" / "gw.json").symlink_to(tmp_path / "private")
    git(outside, "add", "-A")
    git(outside, "-c", "user.name=o", "-c", "user.email=o@o", "commit", "-qm", "link")
    git(outside, "push", "-q")
    ctl.synced("demo")
    got = d / "facts" / "gw.json"
    assert not got.is_symlink() and got.read_text() == str(tmp_path / "private")
    ctl.origin.ready(d)                                                                  # and git sees no change in it


@pytest.mark.parametrize("role,small,fine,big", [("look", 403, 403, 403), ("everyday", 200, 403, 403), ("home", 200, 200, 403), ("everything", 200, 200, 200)])
def test_what_the_token_may_do(sites, tmp_path, role, small, fine, big):          # noqa: F811
    app = create_app(Config(sites, token="t0ken", token_role=role, data=tmp_path / "data", monitor_interval=0))
    c, ctl = TestClient(app, headers={"Authorization": "Bearer t0ken"}), app.state.controller
    who = c.get("/api/sites/demo").json()["clients"][0]
    number = ctl.store("demo").put_finding(dict.fromkeys(Store.FOUND, 0) | {"kind": "scan", "whose": who["mac"], "who": "x", "ip": "", "role": "client", "subject": "x", "state": "open", "evidence": []})
    assert c.put(f"/api/sites/demo/clients/{who['name']}", json=who | {"note": "n"}).status_code == small
    assert c.post(f"/api/sites/demo/findings/{number}/fine").status_code == fine
    assert c.put("/api/sites/demo/sections/name", json="other").status_code == big
    assert c.put("/api/sites/demo/sections/detection", json={"fine": []}).status_code == big
    assert c.get("/api/users").status_code == (200 if role == "everything" else 403)
    assert ctl.rollouts._person({"by": "token", "user": "api"}).rights == c.get("/api/me").json()["rights"]
