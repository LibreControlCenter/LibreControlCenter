"""Who may do what (lcc.access)."""
import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from lcc import access, cli, server, state, visit
from lcc.server import Config, create_app

DEMO = Path(__file__).parent.parent / "examples" / "demo"
PASSWORDS = {"root": "root-has-everything", "olga": "olga-has-everything-on-a", "eve": "eve-does-everyday-things", "leo": "leo-only-looks-at-it"}


PLAIN = {"company": False, "password": False, "passkeys": 0, "factor": False, "factor_needed": False}


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setitem(access.SCRYPT, "n", 2 ** 4)


@pytest.fixture
def ctl(tmp_path):
    d = tmp_path / "sites"
    for n in ("a", "b"):
        (d / n).mkdir(parents=True)
        for f in ("site.yml", "secrets.yml"):
            shutil.copy(DEMO / f, d / n)
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "start"]):
        subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True)
    c = create_app(Config(d, data=tmp_path / "data", monitor_interval=0)).state.controller
    c.accounts.put("root", {"*": "everything"}, PASSWORDS["root"])
    c.accounts.put("olga", {"a": "everything"}, PASSWORDS["olga"])
    c.accounts.put("eve", {"a": "everyday"}, PASSWORDS["eve"])
    c.accounts.put("leo", {"a": "look"}, PASSWORDS["leo"])
    return c


@pytest.fixture
def come(ctl, monkeypatch):
    """A browser of somebody who has logged in."""
    app = None

    def make(name=None, **kw):
        nonlocal app
        if app is None:
            monkeypatch.setattr(server, "Controller", lambda cfg: ctl)
            app = create_app(ctl.cfg)
        c = TestClient(app, raise_server_exceptions=False, **kw)
        if name:
            r = c.post("/api/login", json={"name": name, "password": PASSWORDS[name]})
            assert r.status_code == 200, r.text
            c.headers["Authorization"] = f"Bearer {r.json()['token']}"
        return c
    return make


def applied(ctl, site="a"):
    d = ctl.site_dir(site)
    state.record(d, ["gw", "ap-hall"], state.head(d))


def client(c, name="tablet", site="a", **what):
    return c.put(f"/api/sites/{site}/clients/{name}", json={"mac": "02:00:00:00:00:99", "network": "lan", "host": 77} | what)


# --- every route has its role ------------------------------------------------

def test_every_route_says_who_may_use_it(ctl, come):
    routes = {f"{m} {r.path}" for r in come().app.routes if isinstance(r, APIRoute) for m in r.methods}
    assert routes == set(access.ROUTES)


def test_a_route_nobody_thought_of_is_refused(ctl, come):
    c = come("root")
    c.app.router.routes.insert(0, APIRoute("/api/new", lambda: {}, methods=["GET"], dependencies=c.app.router.dependencies))
    assert c.get("/api/new").status_code == 403


def fill(path):
    return path.replace("{site}", "a").replace("{device}", "gw").replace("{action}", "log").replace("{collection}", "clients") \
        .replace("{who}", "tv").replace("{commit}", "0" * 40).replace("{key}", "tv").replace("{name}", "x").replace("{section}", "dns") \
        .replace("{cid}", "x").replace("{wlan}", "main").replace("{job}", "x").replace("{token}", "x")


@pytest.mark.parametrize("name, role", [("leo", 0), ("eve", 1)])
def test_who_has_less_is_refused_everywhere_else(ctl, come, monkeypatch, name, role):
    def nobody_there(*a, **k):
        raise RuntimeError("no answer")
    monkeypatch.setattr(server.actions, "shell", nobody_there)
    monkeypatch.setattr(server, "gather_facts", nobody_there)
    more = {r: come(who) for r, who in (("everything", "olga"), ("controller", "root"))}
    c, outsider = come(name), come()
    for route, need in access.ROUTES.items():
        method, path = route.split(" ")
        if need not in ("open", "self"):
            assert outsider.request(method, fill(path), json={}).status_code == 401, route
            if need == "controller" or access.ROLES.index(need) > role:
                assert c.request(method, fill(path), json={}).status_code == 403, route
                if method == "GET":
                    assert more["everything" if need != "controller" else need].get(fill(path)).status_code != 403, route


def test_other_sites_are_not_there(ctl, come):
    c = come("olga")
    assert [s["id"] for s in c.get("/api/sites").json()] == ["a"]
    for path in ("/api/sites/b", "/api/sites/b/pending", "/api/sites/nothing"):
        assert c.get(path).status_code == 404
    assert client(c, site="b").status_code == 404
    assert c.get("/api/sites/b").json() == {"detail": "no site 'b'"} and c.get("/api/sites/nothing").json() == {"detail": "no site 'nothing'"}
    ctl.start("b", "plan", "root", ["gw"], lambda job: {})
    job = next(iter(ctl.jobs))
    assert c.get("/api/jobs").json() == [] and c.get(f"/api/jobs/{job}").status_code == 404
    assert [j["site"] for j in come("root").get("/api/jobs").json()] == ["b"]


# --- everyday ----------------------------------------------------------------

def test_everyday_is_what_is_changed_not_where(ctl, come):
    c = come("eve")
    doc = c.get("/api/sites/a").json()
    wlan = next(w for w in doc["wifi"]["wlans"] if w["id"] == "main")
    assert client(c).status_code == 200 and client(c, title="Tablet").status_code == 200
    assert client(c, "other", mac="02:00:00:00:00:98", host=78, options=["6,1.1.1.1"]).status_code == 403
    ops = lambda *o: c.post("/api/sites/a/changes", json={"ops": list(o), "message": "x"})   # noqa: E731
    put = lambda coll, key, value: {"op": "put", "collection": coll, "key": key, "value": {k: v for k, v in value.items() if k not in ("id", "name")}}  # noqa: E731
    assert ops(put("wlans", "main", wlan | {"enabled": False})).status_code == 200
    r = ops(put("wlans", "main", wlan | {"network": "things"}))
    assert r.status_code == 403 and "wlans main (network)" in r.json()["detail"], r.text
    # One change that is not allowed takes the allowed ones with it.
    text = lambda: (ctl.site_dir("a") / "site.yml").read_text()   # noqa: E731
    before = text()
    r = ops(put("clients", "nice", {"mac": "02:00:00:00:00:97", "network": "lan", "host": 79}), {"op": "section", "section": "dns", "value": {"domain": "x"}})
    assert r.status_code == 403 and text() == before
    for coll in ("networks", "devices", "rules"):
        value = c.get(f"/api/sites/a/{coll}").json()[0]
        assert c.delete(f"/api/sites/a/{coll}/{value.get('id') or value.get('name')}").status_code in (403, 422), coll
    assert text() == before


def test_everyday_applies_only_everyday_changes(ctl, come, monkeypatch):
    went = []
    monkeypatch.setattr(server, "push", lambda *a, **k: went.append(a) or server.Result(True))
    c, root = come("eve"), come("olga")
    go = lambda who: who.post("/api/sites/a/apply", json={})   # noqa: E731
    assert go(c).status_code == 403                       # nothing was ever applied
    applied(ctl)
    assert client(c).status_code == 200
    assert root.put("/api/sites/a/sections/dns", json={"domain": "home"}).status_code == 200
    r = go(c)
    assert r.status_code == 403 and "dns" in r.json()["detail"] and not went
    assert c.post("/api/sites/a/discard", json={}).status_code == 403
    assert c.post("/api/sites/a/discard", json={"objects": [{"section": "dns"}]}).status_code == 403
    assert root.post("/api/sites/a/discard", json={"objects": [{"section": "dns"}]}).status_code == 200
    assert root.put("/api/sites/a/secrets/other", json={"value": "something"}).status_code == 200
    assert go(c).status_code == 403                       # a password waits
    assert c.post("/api/sites/a/discard", json={"objects": [{"secret": "other"}]}).status_code == 403
    assert root.post("/api/sites/a/discard", json={"objects": [{"secret": "other"}]}).status_code == 200
    assert go(c).status_code == 202


def test_changes_keep_their_names_for_everybody(ctl, come):
    c = come("eve")
    applied(ctl)
    assert client(c).status_code == 200
    come("olga").put("/api/sites/a/secrets/other", json={"value": "something"})
    got = c.get("/api/sites/a/pending").json()["changes"]
    assert ("clients", "tablet") in [(x.get("collection"), x.get("key")) for x in got] and "other" in [x.get("secret") for x in got]
    assert c.post("/api/sites/a/discard", json={"objects": [{"collection": "clients", "key": "tablet"}]}).status_code == 200
    assert "tablet" not in c.get("/api/sites/a").text


def test_who_may_not_see_everything_sees_no_password_in_clear(ctl, come):
    d = ctl.site_dir("a")
    text = (d / "site.yml").read_text()
    applied(ctl)
    (d / "site.yml").write_text(text.replace("!secret wifi_main", "written-in-clear"))
    assert "written-in-clear" in (d / "site.yml").read_text(), "the demo names it otherwise"
    c, all_of_it = come("leo"), come("olga")
    for path in ("", "/pending", "/wlans"):
        assert "written-in-clear" in all_of_it.get(f"/api/sites/a{path}").text
        assert "written-in-clear" not in c.get(f"/api/sites/a{path}").text
    assert c.get("/api/sites/a").json()["networks"] == all_of_it.get("/api/sites/a").json()["networks"]


# --- coming in ---------------------------------------------------------------

def test_a_wrong_password_and_a_wrong_name_look_the_same(ctl, come):
    c = come()
    a = c.post("/api/login", json={"name": "root", "password": "not this one"})
    b = c.post("/api/login", json={"name": "nobody", "password": "not this one"})
    assert (a.status_code, a.json()) == (b.status_code, b.json()) and a.status_code == 401
    for _ in range(4):
        c.post("/api/login", json={"name": "root", "password": "not this one"})
    assert c.post("/api/login", json={"name": "root", "password": PASSWORDS["root"]}).status_code == 429
    assert come("olga").get("/api/me").json()["name"] == "olga"          # nobody else is locked out


def test_passwords_only_go_over_https(ctl, come):
    say = {"name": "root", "password": PASSWORDS["root"]}
    assert come(client=("192.168.1.7", 5)).post("/api/login", json=say).status_code == 403
    far = come(client=("192.168.1.7", 5), base_url="https://lcc")
    token = far.post("/api/login", json=say).json()["token"]
    plain = come(client=("192.168.1.7", 5))
    plain.headers["Authorization"] = f"Bearer {token}"
    assert plain.get("/api/me").status_code == 200
    assert plain.put("/api/users/new", json={"rights": {"a": "look"}, "password": "long-enough-password"}).status_code == 403
    assert plain.post("/api/me/password", json={"old": PASSWORDS["root"], "new": "long-enough-password"}).status_code == 403


def test_rights_end_at_once(ctl, come):
    c, root = come("eve"), come("root")
    assert client(c).status_code == 200
    assert root.put("/api/users/eve", json={"rights": {"a": "look"}}).status_code == 200
    assert client(c, host=78).status_code == 403
    assert root.delete("/api/users/eve").status_code == 200
    assert c.get("/api/sites").status_code == 401


def test_a_login_ends(ctl, come):
    c = come("eve")
    assert c.post("/api/logout").json() == {"ok": True} and c.get("/api/me").status_code == 401
    c = come("eve")
    ctl.accounts._do("update sessions set used = ?", int(time.time()) - access.IDLE - 5)
    assert c.get("/api/me").status_code == 401
    old = come("eve")
    c = come("eve")
    assert c.post("/api/me/password", json={"old": "wrong", "new": "another-long-password"}).status_code == 401
    assert c.post("/api/me/password", json={"old": PASSWORDS["eve"], "new": "short"}).status_code == 422
    r = c.post("/api/me/password", json={"old": PASSWORDS["eve"], "new": "another-long-password"})
    assert r.status_code == 200 and old.get("/api/me").status_code == 401
    assert old.get("/api/me", headers={"Authorization": f"Bearer {r.json()['token']}"}).json()["name"] == "eve"


def test_a_token_for_a_program(ctl, come):
    c = come("eve")
    t = c.post("/api/tokens", json={"label": "backup script", "days": 30}).json()
    p = come()
    p.headers["Authorization"] = f"Bearer {t['token']}"
    assert client(p).status_code == 200 and p.get("/api/sites/a/source").status_code == 403
    assert [x["label"] for x in c.get("/api/tokens").json()] == ["backup script"] and t["token"] not in c.get("/api/tokens").text
    assert come("leo").delete(f"/api/tokens/{t['id']}").status_code == 404
    assert c.delete(f"/api/tokens/{t['id']}").status_code == 200 and p.get("/api/me").status_code == 401


def test_nothing_that_opens_the_door_is_kept_readable(ctl, come):
    c = come("root")
    token = c.headers["Authorization"].split()[1]
    raw = b"".join(p.read_bytes() for p in ctl.data.glob("accounts.db*"))
    assert token.encode() not in raw and not any(p.encode() in raw for p in PASSWORDS.values())
    assert (ctl.data / "accounts.db").stat().st_mode & 0o77 == 0


def test_somebody_is_always_left(ctl, come):
    root = come("root")
    assert root.delete("/api/users/root").status_code == 422
    assert root.put("/api/users/root", json={"rights": {"a": "everything"}}).status_code == 422
    for bad in (" a", "a ", "x <y@z>", "x\ny", "x\n", ""):
        with pytest.raises(ValueError):
            ctl.accounts.put(bad, {"*": "look"}, "long-enough-password")


def test_home_assistant_by_the_login_name(ctl, come):
    ctl.cfg.ingress = True
    ctl.accounts.put("kim", {"a": "look"})
    c = come(client=(server.INGRESS_PROXY, 1))
    as_ = lambda name, shown="x": c.get("/api/me", headers={"x-remote-user-name": name, "x-remote-user-display-name": shown})   # noqa: E731
    assert as_("kim").json()["rights"] == {"a": "look"}
    assert as_("someone", "root").status_code == 401      # what it is shown as, anybody can choose
    assert come(client=("192.168.1.7", 1)).get("/api/me", headers={"x-remote-user-name": "kim"}).status_code == 401
    assert come().post("/api/login", json={"name": "kim", "password": ""}).status_code == 401


def test_the_demo_has_a_door_too_when_it_has_accounts(tmp_path):
    cfg = Config(tmp_path / "s", data=tmp_path / "d", demo=True, monitor_interval=0)
    assert TestClient(create_app(cfg)).get("/api/sites").status_code == 200
    access.Accounts(tmp_path / "d" / "accounts.db").put("root", {"*": "everything"}, PASSWORDS["root"])
    assert TestClient(create_app(cfg)).get("/api/sites").status_code == 401


def test_without_accounts_nothing_is_different(tmp_path):
    shutil.copytree(DEMO, tmp_path / "s" / "demo")
    c = TestClient(create_app(Config(tmp_path / "s", data=tmp_path / "d")))
    assert c.get("/api/me").json() == {"name": "local", "rights": {"*": "everything"}, "controller": True, "accounts": False, "homeassistant": None} | PLAIN
    assert client(c, site="demo").status_code == 200 and c.post("/api/tokens", json={"label": "x"}).status_code == 422
    assert c.put("/api/users/first", json={"rights": {"a": "look"}, "password": "long-enough-password"}).status_code == 422


def test_the_last_account_gone_does_not_open_the_door(tmp_path):
    shutil.copytree(DEMO, tmp_path / "s" / "demo")
    cfg = Config(tmp_path / "s", data=tmp_path / "d", loopback=False)
    c = TestClient(create_app(cfg))
    assert c.get("/api/sites").status_code == 401         # not even before there was one
    c.app.state.controller.accounts.put("root", {"*": "everything"}, PASSWORDS["root"])
    token = c.post("/api/login", json={"name": "root", "password": PASSWORDS["root"]}).json()["token"]
    assert c.delete("/api/users/root", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert c.get("/api/sites").status_code == 401 and client(c, site="demo").status_code == 401


def test_serve_says_who_can_reach_it(tmp_path, monkeypatch):
    from lcc import tls
    got = []
    monkeypatch.setattr(tls, "run", lambda app, *_: got.append(app.state.controller.cfg.loopback) or 0)
    (tmp_path / "t").write_text("token")
    for listen in ("127.0.0.1:1", "0.0.0.0:1"):
        assert cli.main(["serve", str(tmp_path), "--listen", listen, "--token-file", str(tmp_path / "t"), "--data", str(tmp_path / "d")]) == 0
    assert got == [True, False]


def test_the_first_account_in_home_assistant_is_ones_own(tmp_path, monkeypatch):
    monkeypatch.setattr(visit, "version", lambda: visit.SINCE)
    shutil.copytree(DEMO, tmp_path / "s" / "demo")
    c = TestClient(create_app(Config(tmp_path / "s", data=tmp_path / "d", ingress=True)), client=(server.INGRESS_PROXY, 1))
    c.headers.update({"x-remote-user-name": "kim müller".encode(), "x-remote-user-display-name": "Kim", "x-remote-user-groups": "system-admin"})
    me = c.get("/api/me").json()
    all_of_it = {"rights": {"*": "everything"}}
    assert me["name"] == "Kim" and me["homeassistant"] == "kim müller"
    assert c.put("/api/users/other", json=all_of_it | {"password": "long-enough-password"}).status_code == 422
    c.headers["x-remote-user-name"] = "kim"
    assert c.put("/api/users/kim", json=all_of_it).status_code == 200
    assert c.get("/api/me").json() == {"name": "kim", "rights": {"*": "everything"}, "controller": True, "accounts": True, "homeassistant": "kim"} | PLAIN
    c.headers["x-remote-user-name"] = "guest"
    assert c.get("/api/sites").status_code == 401
    assert c.post("/api/login", json={"name": "kim", "password": "x"}).status_code == 401          # may try, has none


# --- the record --------------------------------------------------------------

def test_what_was_done_is_written_down_and_no_password_with_it(ctl, come):
    c, root = come("eve"), come("root")
    client(c)
    c.get("/api/sites/a/source")
    root.put("/api/sites/a/secrets/other", json={"value": "a-very-secret-value"})
    come().post("/api/login", json={"name": "root", "password": "wrong-secret-try"})
    got = [(r["user"], r["what"], r["status"]) for r in root.get("/api/record").json()]
    for want in [("eve", "PUT /api/sites/{site}/{collection}/{key}", 200), ("eve", "GET /api/sites/{site}/source", 403),
                 ("root", "PUT /api/sites/{site}/secrets/{name}", 200), ("root", "POST /api/login", 401), ("eve", "POST /api/login", 200)]:
        assert want in got, got
    text = json.dumps(root.get("/api/record").json())
    assert "secret-value" not in text and "secret-try" not in text and '"other"' in text
    assert {r["site"] for r in come("olga").get("/api/sites/a/record").json()} == {"a"}
    # The author of a commit is the account.
    assert ctl.history("a", 5)[-2]["author"] == "eve"


# --- the command line --------------------------------------------------------

def test_the_command_line(tmp_path, monkeypatch, capsys):
    import io
    d = str(tmp_path / "data")
    run = lambda *a, given="": (monkeypatch.setattr("sys.stdin", io.StringIO(given)), cli.main(["user", *a, "--data", d]))[1]   # noqa: E731
    assert run("add", "s", "eve", "--role", "look", "--password-stdin", given="long-enough-password\n") == 1        # who would be left?
    assert run("add", "s", "root", "--role", "everything", "--password-stdin", given="long-enough-password\n") == 0
    assert run("add", "s", "eve", "--role", "everyday", "--site", "a", "--site", "b", "--homeassistant") == 0
    assert run("add", "s", "x", "--role", "look", "--password-stdin", given="short\n") == 1
    assert run("password", "s", "root", "--password-stdin", given="another-long-password\n") == 0
    capsys.readouterr()
    assert run("list", "s") == 0
    assert capsys.readouterr().out.splitlines() == ["eve: everyday on a, everyday on b (through Home Assistant)", "root: everything on all sites"]
    assert run("drop", "s", "eve") == 0 and run("drop", "s", "nobody") == 1
