"""Without accounts: who sits at this computer or administers Home Assistant is
let in, and a web page from elsewhere or any other login there is not."""
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lcc import access, visit
from lcc.server import INGRESS_PROXY, Config, create_app

DEMO = Path(__file__).parent.parent / "examples" / "demo"


@pytest.fixture
def app(tmp_path):
    shutil.copytree(DEMO, tmp_path / "s" / "demo")
    return lambda **k: create_app(Config(tmp_path / "s", data=tmp_path / "d", demo=True, monitor_interval=0, **k))


@pytest.mark.parametrize("at", ["http://localhost", "http://localhost:8740", "http://127.0.0.1:8740", "http://[::1]:8740", "http://LOCALHOST:8740"])
def test_at_this_computer(app, at):
    c = TestClient(app(), base_url=at)
    assert c.get("/api/sites").status_code == 200
    own = {"origin": at.lower(), "sec-fetch-site": "same-origin"}
    assert c.post("/api/sites/demo/plan", headers=own).status_code == 202
    assert c.get("/api/sites", headers={"sec-fetch-site": "none"}).status_code == 200          # typed in


@pytest.mark.parametrize("at", ["http://evil.example", "http://evil.example:8740", "http://localhost.evil.example", "http://127.0.0.1.evil.example", "http://192.168.1.5:8740"])
def test_a_name_that_leads_here(app, at):
    c = TestClient(app(), base_url=at)
    for r in (c.get("/api/sites"), c.get("/api/sites/demo/source"), c.post("/api/sites/demo/plan"), c.get("/api/me")):
        assert r.status_code == 403 and "only answers at localhost" in r.json()["detail"]


@pytest.mark.parametrize("says", [{"origin": "https://evil.example"}, {"origin": "null"}, {"origin": "http://localhost:3000"}, {"origin": ""},
                                  {"sec-fetch-site": "cross-site"}, {"sec-fetch-site": "same-site"}])
def test_a_page_from_elsewhere(app, says):
    c = TestClient(app(), base_url="http://localhost:8740")
    for path in ("devices/gw/do/reboot", "plan", "apply", "firmware/ask", "discard"):
        assert c.post(f"/api/sites/demo/{path}", headers=says).status_code == 403, path


def test_who_signs_in_comes_by_any_name(app):
    a = app()
    a.state.controller.accounts.put("root", {"*": "everything"}, "long-enough-password")
    c = TestClient(a, base_url="https://lcc.example")
    token = c.post("/api/login", json={"name": "root", "password": "long-enough-password"}).json()["token"]
    assert c.get("/api/sites", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    r = c.get("/api/sites")
    assert r.status_code == 401 and r.json()["accounts"] is True


@pytest.mark.parametrize("version, groups, fine", [
    ((2026, 10, 4), "system-admin", True), ((2027, 1, 0), "system-users,system-admin", True),
    ((2026, 12, 4), "system-users", False), ((2026, 12, 4), "", False), ((2026, 12, 4), "not-system-admin", False),
    ((2026, 10, 3), "system-admin", False),          # a browser may have said that itself
    ((), "system-admin", False)])
def test_home_assistant(app, monkeypatch, version, groups, fine):
    monkeypatch.setattr(visit, "version", lambda: version)
    c = TestClient(app(ingress=True, loopback=False), client=(INGRESS_PROXY, 1), headers={"x-remote-user-name": "kim", "x-remote-user-groups": groups})
    r = c.get("/api/sites")
    assert (r.status_code == 200) is fine and (fine or r.status_code == 403)
    assert c.post("/api/sites/demo/plan").status_code == (202 if fine else 403)


def test_accounts_need_no_groups(app, monkeypatch):
    monkeypatch.setattr(visit, "version", lambda: ())
    a = app(ingress=True, loopback=False)
    a.state.controller.accounts.put("kim", {"*": "everything"})
    as_ = lambda name: TestClient(a, client=(INGRESS_PROXY, 1), headers={"x-remote-user-name": name}).get("/api/sites").status_code     # noqa: E731
    assert (as_("kim"), as_("guest")) == (200, 401)


def test_an_older_supervisor_is_asked_again(monkeypatch):
    now, says = [1000.0], [(2026, 9, 0)]
    asked = []
    monkeypatch.setattr(visit.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(visit, "version", lambda: asked.append(1) or says[0])
    s = visit.Supervisor()
    assert not s.says_groups() and not s.says_groups() and len(asked) == 1
    says[0] = (2026, 11, 0)
    assert not s.says_groups()
    now[0] += visit.AGAIN + 1
    assert s.says_groups() and s.says_groups() and len(asked) == 2


def test_what_the_supervisor_answers(monkeypatch):
    import io
    said = [b'{"result": "ok", "data": {"supervisor": "2026.12.4"}}']
    monkeypatch.setattr(visit.urllib.request, "urlopen", lambda ask, timeout: io.BytesIO(said[0]))
    monkeypatch.delenv("SUPERVISOR_TOKEN", raising=False)
    assert visit.version() == ()                    # not an add-on
    monkeypatch.setenv("SUPERVISOR_TOKEN", "x")
    assert visit.version() == (2026, 12, 4)
    for said[0] in (b"", b"[]", b'{"data": null}', b'{"data": {"supervisor": "dev"}}'):
        assert visit.version() == ()


def test_every_route_is_behind_it(app):
    """Nothing but the way in answers a stranger."""
    a = app()
    c = TestClient(a, base_url="http://evil.example")
    for key, needs in access.ROUTES.items():
        method, path = key.split(" ", 1)
        if needs != access.OPEN and "{" not in path:
            assert c.request(method, path).status_code == 403, key
