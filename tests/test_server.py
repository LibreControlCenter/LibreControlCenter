"""The HTTP API against a copy of the demo site in a git repository."""

import shutil
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lcc import state
from lcc.load import load_secrets, load_site
from lcc.server import Config, create_app

DEMO = Path(__file__).parent.parent / "examples" / "demo"


def git(d, *args):
    return subprocess.run(["git", "-C", str(d), *args], capture_output=True, text=True,
                          check=True).stdout


@pytest.fixture
def sites(tmp_path):
    root = tmp_path / "sites"
    shutil.copytree(DEMO, root / "demo")
    git(root, "init", "-q")
    git(root, "-c", "user.name=t", "-c", "user.email=t@t", "add", ".")
    git(root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "start")
    return root


@pytest.fixture
def api(sites):
    return TestClient(create_app(Config(sites)))


def last_commit(root):
    return git(root, "log", "-1", "--format=%an|%s").strip()


def test_sites_and_secrets_stay_names(api):
    assert api.get("/api/sites").json()[0]["id"] == "demo"
    site = api.get("/api/sites/demo").json()
    wlan = site["wifi"]["wlans"][0]
    assert set(wlan["key"]) == {"$secret"}
    names = {s["name"]: s for s in api.get("/api/sites/demo/secrets").json()}
    assert names[wlan["key"]["$secret"]] == {"name": wlan["key"]["$secret"], "set": True, "used": True}


def test_add_change_remove_a_client_are_commits(api, sites):
    c = {"mac": "02:00:00:00:00:99", "network": "lan", "host": 77}
    r = api.put("/api/sites/demo/clients/tablet", json=c)
    assert r.status_code == 200 and r.json()["created"] is True
    assert last_commit(sites) == "local|Add client tablet"
    assert any(x.name == "tablet" for x in load_site(sites / "demo").clients)

    r = api.put("/api/sites/demo/clients/tablet", json=c | {"host": 78})
    assert r.json()["created"] is False
    assert last_commit(sites) == "local|Change client tablet"

    assert api.delete("/api/sites/demo/clients/tablet").status_code == 200
    assert last_commit(sites) == "local|Remove client tablet"
    assert (sites / "demo" / "site.yml").read_text() == (DEMO / "site.yml").read_text()


def test_invalid_change_is_refused_and_not_written(api, sites):
    before = (sites / "demo" / "site.yml").read_text()
    r = api.put("/api/sites/demo/clients/x", json={"mac": "02:00:00:00:00:98", "network": "nowhere"})
    assert r.status_code == 422
    r = api.delete("/api/sites/demo/networks/things")         # still used
    assert r.status_code == 422
    assert (sites / "demo" / "site.yml").read_text() == before
    assert last_commit(sites) == "t|start"


def test_rule_order(api, sites):
    rules = [r["id"] for r in api.get("/api/sites/demo/rules").json()]
    api.post(f"/api/sites/demo/rules/{rules[-1]}/move", json={"before": rules[0]})
    assert [r["id"] for r in api.get("/api/sites/demo/rules").json()] == [rules[-1]] + rules[:-1]
    new = {"name": "Allow-x", "src": "things", "dest": "wan", "proto": "tcp", "dest_port": 443,
           "target": "ACCEPT"}
    api.put(f"/api/sites/demo/rules/x_https?before={rules[-1]}", json=new)
    assert [r["id"] for r in api.get("/api/sites/demo/rules").json()][:2] == ["x_https", rules[-1]]


def test_a_login_on_the_devices_keeps_only_the_hash(api, sites):
    from lcc.stolen import crypt
    put = lambda v: api.put("/api/sites/demo/secrets/root_password_hash", json={"value": v, "hashed": True})      # noqa: E731
    have = lambda: load_secrets(sites / "demo" / "secrets.yml", None)["root_password_hash"]       # noqa: E731
    assert put("a long password").status_code == 200
    kept = have()
    assert kept.startswith("$6$") and kept == crypt("a long password", kept.split("$")[2])
    assert put(kept).status_code == 200 and have() == kept
    assert put("short").status_code == 422 and put("$ $ $ $ $ $").status_code == 200 and have().startswith("$6$")


def test_secret_in_and_never_out(api, sites):
    assert api.put("/api/sites/demo/secrets/new_key", json={"value": "hunter22"}).status_code == 200
    assert load_secrets(sites / "demo" / "secrets.yml")["new_key"] == "hunter22"
    assert "hunter22" not in api.get("/api/sites/demo/secrets").text
    wlan = api.get("/api/sites/demo/wlans").json()[0]
    r = api.put(f"/api/sites/demo/wlans/{wlan['id']}", json=wlan | {"key": {"$secret": "new_key"}})
    assert r.status_code == 200
    assert "!secret new_key" in (sites / "demo" / "site.yml").read_text()
    used = {s["name"]: s["used"] for s in api.get("/api/sites/demo/secrets").json()}
    assert used["new_key"] is True
    assert api.delete("/api/sites/demo/secrets/new_key").status_code == 422


def test_section(api, sites):
    dns = api.get("/api/sites/demo").json()["dns"]
    r = api.put("/api/sites/demo/sections/dns", json=dns | {"cachesize": 4321})
    assert r.status_code == 200
    assert load_site(sites / "demo").dns.cachesize == 4321


def test_files_hide_secret_content(api):
    files = {f["dest"]: f for f in api.get("/api/sites/demo/devices/gw/files").json()}
    assert files["/etc/config/wireless"]["content"] is None
    assert "config interface" in files["/etc/config/network"]["content"]


def test_history(api, sites):
    api.put("/api/sites/demo/clients/tablet", json={"mac": "02:00:00:00:00:99", "network": "lan", "host": 77})
    assert [h["subject"] for h in api.get("/api/sites/demo/history").json()] == \
        ["Add client tablet", "start"]


def test_token(sites):
    api = TestClient(create_app(Config(sites, token="s3cret")))
    assert api.get("/api/sites").status_code == 401
    assert api.get("/api/sites", headers={"Authorization": "Bearer s3cret"}).status_code == 200


def test_ingress_only(sites):
    api = TestClient(create_app(Config(sites, ingress=True)))
    assert api.get("/api/sites").status_code == 401       # testclient is not the proxy
    both = TestClient(create_app(Config(sites, ingress=True, token="s3cret")))      # the add-on with `api_token`
    assert [both.get("/api/sites", headers={"Authorization": f"Bearer {t}"}).status_code for t in ("s3cret", "other", "")] == [200, 401, 401]


def test_unknown_site_and_collection(api):
    assert api.get("/api/sites/nope").status_code == 404
    assert api.get("/api/sites/demo/nope").status_code == 404
    assert api.get("/api/sites/..%2Fetc").status_code == 404


def test_refusals_never_carry_secrets(api, sites):
    from lcc.load import load_secrets
    values = [str(v) for v in load_secrets(sites / "demo" / "secrets.yml").values()]
    for bad in [{"mac": "02:00:00:00:00:98", "network": "nowhere"},
                {"mac": "02:00:00:00:00:98", "network": "lan", "host": 120}]:   # in the pool
        r = api.put("/api/sites/demo/clients/x", json=bad)
        assert r.status_code == 422
        assert not any(v in r.text for v in values)


@pytest.fixture
def remote(tmp_path, sites):
    """`sites` pushed to a bare remote; the API works on a clone of it."""
    bare = tmp_path / "remote.git"
    git(tmp_path, "clone", "-q", "--bare", str(sites), str(bare))
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", str(bare), str(clone))
    outside = tmp_path / "outside"
    git(tmp_path, "clone", "-q", str(bare), str(outside))
    return bare, clone, outside


def outside_commit(outside, text):
    p = outside / "demo" / "site.yml"
    p.write_text(p.read_text().replace("name: demo", f"name: {text}", 1))
    git(outside, "-c", "user.name=o", "-c", "user.email=o@o", "commit", "-qam", f"outside {text}")
    git(outside, "push", "-q")


def test_change_on_top_of_an_outside_push(remote):
    bare, clone, outside = remote
    api = TestClient(create_app(Config(clone, git_push=True)))
    outside_commit(outside, "renamed")
    r = api.put("/api/sites/demo/clients/tablet",
                json={"mac": "02:00:00:00:00:99", "network": "lan", "host": 77})
    assert r.status_code == 200
    api.app.state.controller.handed()
    log = git(bare, "log", "--format=%s", "main").split("\n")[:3]
    assert log == ["Add client tablet", "outside renamed", "start"]
    assert load_site(clone / "demo").name == "renamed"


def test_jobs_see_what_is_on_the_remote(remote):
    bare, clone, outside = remote
    ctl = create_app(Config(clone, git_push=True)).state.controller
    outside_commit(outside, "fresh")
    d = ctl.synced("demo")
    assert load_site(d).name == "fresh"


def pushes_between(ctl, outside, monkeypatch):
    """An outside push lands between the look at the server and the push."""
    real, todo = ctl.origin.give, [1]

    def give(d):
        if todo:
            todo.pop()
            outside_commit(outside, "racer")
        real(d)
    monkeypatch.setattr(ctl.origin, "give", give)


def test_push_race_over_the_same_thing_keeps_both(remote, monkeypatch):
    bare, clone, outside = remote
    app = create_app(Config(clone, git_push=True))
    ctl = app.state.controller
    pushes_between(ctl, outside, monkeypatch)
    api = TestClient(app)
    assert api.put("/api/sites/demo/sections/name", json="mine").status_code == 200
    ctl.handed()
    assert load_site(clone / "demo").name == "mine" and "racer" in git(bare, "show", "main:demo/site.yml")
    assert api.get("/api/sites/demo/status").json()["copy"]["state"] == "both"


def test_push_after_rebase_when_no_conflict(remote, monkeypatch):
    bare, clone, outside = remote
    app = create_app(Config(clone, git_push=True))
    pushes_between(app.state.controller, outside, monkeypatch)
    r = TestClient(app).put("/api/sites/demo/clients/tablet",
                            json={"mac": "02:00:00:00:00:99", "network": "lan", "host": 77})
    assert r.status_code == 200
    app.state.controller.handed()
    assert git(bare, "log", "--format=%s", "-2", "main").split("\n")[:2] == \
        ["Add client tablet", "outside racer"]


def test_applied_state_travels_through_the_remote(remote, tmp_path):
    from lcc import state
    bare, clone, outside = remote
    a = create_app(Config(clone, git_push=True)).state.controller
    a.mark_applied(clone / "demo", ["gw"], state.head(clone / "demo"))
    a.handed()
    other = tmp_path / "other"
    git(tmp_path, "clone", "-q", str(bare), str(other))
    b = create_app(Config(other, git_push=True)).state.controller
    d = b.synced("demo")
    assert state.applied(d, ["gw", "ap-hall"])["gw"]["commit"] == state.head(clone / "demo")
    assert state.applied(d, ["gw", "ap-hall"])["ap-hall"] is None


@pytest.mark.parametrize("how", ["kept", "back"])
def test_an_apply_the_controller_was_stopped_in(sites, tmp_path, monkeypatch, how):
    """The next one asks the device how it ended, and says so."""
    from lcc import credentials, server
    asked = []

    def resume(site, names, ssh, ident, tell, together=()):
        asked.append((names, ident))
        errors = {} if how == "kept" else {"gw": "It lost its power. The old settings are back."}
        return server.Result(not errors, {"gw": {"write": ["/etc/config/network"], "reload": []}}, {"gw": 1}, "", errors)
    monkeypatch.setattr(server, "resume", resume)
    monkeypatch.setattr(credentials, "applied", lambda *a: {})
    ctl = create_app(Config(sites, data=tmp_path / "data", monitor_interval=0)).state.controller
    head = git(sites, "rev-parse", "HEAD").strip()
    ctl.store("demo").note(server.APPLYING, '{"ident": "abc", "names": ["gw"], "commit": "%s", "user": "anna"}' % head)
    job, = ctl.resume_applies()
    for _ in range(100):
        if job.state != "running":
            break
        time.sleep(0.02)
    told = [e for e in ctl.store("demo").events() if e["kind"] == "applied"]
    assert asked == [(["gw"], "abc")] and job.kind == "apply" and len(told) == 1
    if how == "kept":
        assert job.state == "ok" and state.base(sites / "demo", ["gw"]) == head and "Changes are on gw" in told[0]["text"]
    else:
        assert job.state == "failed" and state.base(sites / "demo", ["gw"]) is None and "old settings are back" in told[0]["text"]
    assert ctl.resume_applies() == []
