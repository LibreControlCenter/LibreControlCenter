"""What goes wrong around the controller: the git server, a second person, a
second controller, a full disk. The rows of the table in ROADMAP.md that need
no router; the others are in tests/lab.

A test marked `fault` shows a fault that is there. It is strict: whoever
repairs one has to take the mark away.
"""

import ast
import os
import re
import shutil
import socket
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lcc import state
from lcc.server import Config, create_app

DEMO = Path(__file__).parent.parent / "examples" / "demo"
PATIENCE = 20            # seconds until somebody thinks that it hangs
TABLET = {"mac": "02:00:00:00:00:99", "network": "lan", "host": 77}


def fault(why):
    return pytest.mark.xfail(strict=True, reason=why, raises=AssertionError)


def git(d, *args, check=True):
    return subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                          capture_output=True, text=True, check=check).stdout.strip()


class Place:
    """A controller with a clone of its own of what is on the git server."""
    def __init__(self, root: Path, server: Path, name: str):
        self.dir = root / name
        git(root, "clone", "-q", str(server), name)
        self.site = self.dir / "demo"
        self.api = TestClient(create_app(Config(self.dir, git_push=True, monitor_interval=0, data=root / f"{name}-data")),
                              raise_server_exceptions=False)
        self.ctl = self.api.app.state.controller

    def client(self, name, **what):
        r = self.api.put(f"/api/sites/demo/clients/{name}", json=TABLET | what)
        self.ctl.handed()
        return r

    def text(self):
        return (self.site / "site.yml").read_text()


@pytest.fixture
def server(tmp_path):
    first = tmp_path / "first"
    shutil.copytree(DEMO, first / "demo")
    git(first, "init", "-q", "-b", "main")
    git(first, "add", ".")
    git(first, "commit", "-qm", "start")
    git(tmp_path, "clone", "-q", "--bare", "first", "server.git")
    return tmp_path / "server.git"


@pytest.fixture
def here(tmp_path, server):
    return Place(tmp_path, server, "here")


@pytest.fixture
def there(tmp_path, server):
    return Place(tmp_path, server, "there")


@pytest.fixture
def silent():
    """A server that takes the connection and never says a word."""
    s = socket.create_server(("127.0.0.1", 0))
    kept = []
    threading.Thread(target=lambda: [kept.append(c) for c in iter(lambda: _accept(s), None)], daemon=True).start()
    yield s.getsockname()[1]
    s.close()
    for c in kept:
        c.close()


def _accept(s):
    try:
        return s.accept()[0]
    except OSError:
        return None


def within(seconds, do):
    """What `do` returns, or None if it takes longer."""
    out = []
    t = threading.Thread(target=lambda: out.append(do()), daemon=True)
    t.start()
    t.join(seconds)
    return out[0] if out else None


# --- the git server --------------------------------------------------------------------

def test_saving_works_while_the_git_server_refuses(here):
    git(here.dir, "remote", "set-url", "origin", "git://127.0.0.1:1/nothing")
    r = here.client("tablet")
    assert r.status_code == 200, r.text


def test_applying_starts_while_the_git_server_refuses(here):
    git(here.dir, "remote", "set-url", "origin", "git://127.0.0.1:1/nothing")
    r = here.api.post("/api/sites/demo/plan", json={})
    assert r.status_code == 202, r.text


def test_saving_does_not_wait_for_a_silent_git_server(here, silent):
    git(here.dir, "remote", "set-url", "origin", f"git://127.0.0.1:{silent}/nothing")
    put = lambda n: here.api.put(f"/api/sites/demo/clients/c{n}", json=TABLET | {"mac": f"02:00:00:00:01:0{n}", "host": 50 + n})   # noqa: E731
    for n in range(3):
        r = within(3, lambda n=n: put(n))
        assert r is not None, "waited for the server"
        assert r.status_code == 200, r.text


def test_changes_on_both_sides_are_both_kept(here, there):
    # A save that could not be pushed, as offline work will leave them.
    p = here.site / "site.yml"
    p.write_text(p.read_text().replace("name: demo", "name: home", 1))
    git(here.dir, "commit", "-qam", "Change the name")
    assert there.client("laptop").status_code == 200
    here.client("tablet", mac="02:00:00:00:00:98", host=78)
    assert "name: home" in here.text()
    assert "laptop" in here.text()


def later(place):
    """The minute after which the git server is tried again is over."""
    place.ctl.handed()
    place.ctl.origin._again = 0.0
    place.ctl.origin.take(place.site)
    place.ctl.origin.give(place.site)


def test_what_waited_follows_when_the_git_server_is_back(here, there, server):
    git(here.dir, "remote", "set-url", "origin", "git://127.0.0.1:1/nothing")
    assert here.client("tablet").status_code == 200
    here.ctl.mark_applied(here.site, ["gw", "ap-hall"], state.head(here.site))
    copy = here.api.get("/api/sites/demo/status").json()["copy"]
    assert copy["state"] == "waiting" and copy["waits"] == 1 and copy["why"], copy
    assert there.client("laptop", mac="02:00:00:00:00:98", host=78).status_code == 200
    git(here.dir, "remote", "set-url", "origin", str(server))
    later(here)
    assert here.api.get("/api/sites/demo/status").json()["copy"]["state"] == "ok"
    assert "laptop" in here.text() and "tablet" in here.text()
    there.ctl.synced("demo")
    assert there.text() == here.text()
    # What the devices run is still known, on both sides, though it was joined since.
    for p in (here, there):
        assert [c["key"] for c in p.api.get("/api/sites/demo/pending").json()["changes"]] == ["laptop"]


def test_passwords_of_two_controllers_are_joined_too(here, there, server, tmp_path):
    """Encrypted, every save makes another file of them, so line by line nothing fits."""
    from lcc.load import load_secrets
    pw = tmp_path / "vault"
    pw.write_text("secret\n")
    for p in (here, there):
        p.ctl.cfg.vault_password_file = p.ctl.origin.vault = str(pw)
    put = lambda p, name: p.api.put(f"/api/sites/demo/secrets/{name}", json={"value": f"value-of-{name}"}).status_code   # noqa: E731
    from ansible.parsing.vault import VaultLib, VaultSecret
    f = here.site / "secrets.yml"
    f.write_bytes(VaultLib([("default", VaultSecret(b"secret"))]).encrypt(f.read_bytes()))
    git(here.dir, "commit", "-qam", "Encrypt")
    git(here.dir, "push", "-q")
    there.ctl.synced("demo")
    git(here.dir, "remote", "set-url", "origin", "git://127.0.0.1:1/nothing")
    assert put(here, "one") == 200 and put(there, "two") == 200
    git(here.dir, "remote", "set-url", "origin", str(server))
    later(here)
    there.ctl.synced("demo")
    for p in (here, there):
        f = p.site / "secrets.yml"
        now = load_secrets(f, str(pw))
        assert now["one"] == "value-of-one" and now["two"] == "value-of-two" and f.read_bytes().startswith(b"$ANSIBLE_VAULT")


def both_changed(here, there, server):
    """The same address for two devices: line by line it fits, as a site it does not."""
    git(here.dir, "remote", "set-url", "origin", "git://127.0.0.1:1/nothing")
    assert here.client("tablet").status_code == 200
    assert there.client("laptop", mac="02:00:00:00:00:98").status_code == 200
    git(here.dir, "remote", "set-url", "origin", str(server))
    later(here)
    copy = here.api.get("/api/sites/demo/status").json()["copy"]
    assert copy["state"] == "both" and [c["subject"] for c in copy["here"]] == ["Add client tablet"]
    assert [c["subject"] for c in copy["there"]] == ["Add client laptop"]
    return copy


@pytest.mark.parametrize("side", ["here", "there"])
def test_what_does_not_fit_together_is_chosen(here, there, server, side):
    copy = both_changed(here, there, server)
    assert "tablet" in here.text() and "laptop" not in here.text()
    assert here.client("phone", mac="02:00:00:00:00:97", host=79).status_code == 200            # it goes on meanwhile
    r = here.api.post("/api/sites/demo/copy", json={"side": side, "theirs": copy["theirs"]})
    assert r.status_code == 200 and r.json()["state"] == "ok", r.text
    there.ctl.synced("demo")
    assert there.text() == here.text() and ("tablet" in here.text(), "laptop" in here.text()) == (side == "here", side == "there")
    log = git(server, "log", "--format=%s", "main")
    assert "Add client tablet" in log and "Add client laptop" in log and "Add client phone" in log


def written_anew(server):
    """The same contents with other messages, so that no commit is the one it was."""
    out = git(server, "fast-export", "--all")
    new = server.with_name("anew.git")
    git(server.parent, "init", "-q", "--bare", "-b", "main", new.name)
    lines = re.sub(r"data 6\nstart", "data 6\nbegin", out) + "\n"
    assert lines != out + "\n"
    subprocess.run(["git", "-C", str(new), "fast-import", "--quiet"], input=lines, text=True, check=True)
    shutil.rmtree(server)
    new.rename(server)


def test_a_history_that_was_written_anew_is_followed(here, there, server):
    assert here.client("tablet").status_code == 200
    here.ctl.mark_applied(here.site, ["gw", "ap-hall"], state.head(here.site))
    later(here)
    assert "refs/lcc/applied/demo/gw" in git(server, "for-each-ref")
    was = git(here.dir, "rev-parse", "HEAD")
    written_anew(server)
    refs = git(server, "for-each-ref")
    later(here)
    assert git(here.dir, "rev-parse", "HEAD") == git(server, "rev-parse", "main") != was
    assert "tablet" in here.text() and git(server, "for-each-ref") == refs
    assert here.api.get("/api/sites/demo/pending").json()["changes"] == []
    assert here.api.get("/api/sites/demo/status").json()["copy"]["state"] == "ok"
    assert here.client("phone", mac="02:00:00:00:00:97", host=79).status_code == 200
    assert git(server, "rev-list", "--count", "main") == "3" and was not in git(server, "rev-list", "--all")


def test_what_a_history_written_anew_does_not_have_is_not_lost(here, there, server):
    git(here.dir, "remote", "set-url", "origin", "git://127.0.0.1:1/nothing")
    assert here.client("tablet").status_code == 200
    written_anew(server)
    git(here.dir, "remote", "set-url", "origin", str(server))
    later(here)
    assert "tablet" in here.text() and here.api.get("/api/sites/demo/status").json()["copy"]["state"] == "both"


def test_nobody_chooses_what_they_have_not_seen(here, there, server):
    copy = both_changed(here, there, server)
    assert there.client("printer2", mac="02:00:00:00:00:96", host=80).status_code == 200
    r = here.api.post("/api/sites/demo/copy", json={"side": "here", "theirs": copy["theirs"]})
    assert r.status_code == 409 and "tablet" in here.text(), r.text


def test_changes_elsewhere_are_kept_with_the_next_one(here, there):
    assert there.client("laptop").status_code == 200
    assert here.client("tablet", mac="02:00:00:00:00:98", host=78).status_code == 200
    assert "laptop" in here.text() and "tablet" in here.text()


# --- two people -------------------------------------------------------------------------

def test_two_saves_at_the_same_moment_are_both_kept(here):
    out = []
    ts = [threading.Thread(target=lambda n=n: out.append(here.client(f"c{n}", mac=f"02:00:00:00:01:{n:02x}", host=50 + n).status_code))
          for n in range(6)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    here.ctl.handed()
    assert out == [200] * 6
    assert all(f"c{n}" in here.text() for n in range(6))
    assert git(here.dir, "log", "--oneline", "@{u}..") == ""


def page(p, name="tablet"):
    """A client as a page shows it, and which state of the site that was."""
    r = p.api.get("/api/sites/demo")
    return next({k: v for k, v in c.items() if k != "name"} for c in r.json()["clients"] if c["name"] == name), {"LCC-Seen": r.headers["LCC-Commit"]}


def test_an_old_page_does_not_overwrite_somebody_elses_change(here):
    assert here.client("tablet").status_code == 200
    mine, seen = page(here)
    assert here.client("tablet", host=90).status_code == 200            # somebody else
    r = here.api.put("/api/sites/demo/clients/tablet", json=mine | {"note": "on the shelf"}, headers=seen)
    now, _ = page(here)
    assert r.status_code == 200 and now["host"] == 90 and now["note"] == "on the shelf"


def test_the_same_field_changed_twice_is_said(here):
    assert here.client("tablet").status_code == 200
    mine, seen = page(here)
    assert here.client("tablet", host=90).status_code == 200
    ops = [{"op": "put", "collection": "clients", "key": "tablet", "value": mine | {"host": 91}}]
    r = here.api.post("/api/sites/demo/changes", json={"ops": ops, "message": "Move it"}, headers=seen)
    assert r.status_code == 409 and "tablet" in r.json()["detail"] and "host" in r.json()["detail"], r.text
    now, seen = page(here)
    assert now["host"] == 90
    assert here.api.post("/api/sites/demo/changes", json={"ops": ops, "message": "Move it"}, headers=seen).status_code == 200


def test_what_somebody_else_removed_does_not_come_back(here):
    assert here.client("tablet").status_code == 200
    mine, seen = page(here)
    assert here.api.delete("/api/sites/demo/clients/tablet").status_code == 200
    assert here.api.put("/api/sites/demo/clients/tablet", json=mine | {"host": 91}, headers=seen).status_code == 409
    assert "tablet" not in here.text()


def test_a_password_set_twice_is_said(here):
    seen = {"LCC-Seen": here.api.get("/api/sites/demo").headers["LCC-Commit"]}
    put = lambda name, value, **kw: here.api.put(f"/api/sites/demo/secrets/{name}", json={"value": value}, **kw).status_code   # noqa: E731
    assert put("one", "first-value") == 200 and put("two", "other-value", headers=seen) == 200
    assert put("one", "second-value", headers=seen) == 409
    from lcc.load import load_secrets
    now = load_secrets(here.site / "secrets.yml", None)
    assert now["one"] == "first-value" and now["two"] == "other-value"


# --- two controllers --------------------------------------------------------------------

def test_the_second_controller_knows_what_the_first_applied(here, there):
    assert here.client("tablet").status_code == 200
    here.ctl.mark_applied(here.site, ["gw", "ap-hall"], state.head(here.site))
    here.ctl.handed()
    there.ctl.synced("demo")
    got = there.api.get("/api/sites/demo/pending").json()
    assert got["changes"] == [] and not got["never_applied"]


def test_every_answer_about_what_is_applied_agrees(here):
    """The page asks in two places: what is pending, and which device is current."""
    def said():
        pending, status = (here.api.get(f"/api/sites/demo/{x}").json() for x in ("pending", "status"))
        current = {d["name"]: d["current"] for d in status["devices"]}
        assert all(current.values()) == (not pending["changes"] and not pending["never_applied"]), (current, pending)
        return current
    mark = lambda *names: here.ctl.mark_applied(here.site, list(names), state.head(here.site))  # noqa: E731
    assert not any(said().values())
    mark("gw")
    assert said() == {"gw": True, "ap-hall": False}
    mark("ap-hall")
    assert all(said().values())
    assert here.client("tablet").status_code == 200
    assert not any(said().values())
    mark("gw")
    assert said() == {"gw": True, "ap-hall": False}
    assert here.client("tablet", host=90).status_code == 200 and not any(said().values())
    mark("gw", "ap-hall")
    assert all(said().values())
    assert here.api.delete("/api/sites/demo/clients/tablet").status_code == 200 and not any(said().values())
    assert here.api.post("/api/sites/demo/discard", json={}).status_code == 200 and all(said().values())


def test_what_is_applied_survives_a_push_that_failed(here, server):
    here.ctl.mark_applied(here.site, ["gw", "ap-hall"], state.head(here.site))
    assert here.client("tablet").status_code == 200
    git(here.dir, "remote", "set-url", "origin", "git://127.0.0.1:1/nothing")
    here.ctl.mark_applied(here.site, ["gw", "ap-hall"], state.head(here.site))
    git(here.dir, "remote", "set-url", "origin", str(server))
    assert here.api.get("/api/sites/demo/pending").json()["changes"] == []
    here.ctl.synced("demo")
    assert here.api.get("/api/sites/demo/pending").json()["changes"] == []


# --- a device that does not answer ---------------------------------------------------------

def test_pages_stay_quick_while_a_device_is_silent(tmp_path, silent):
    root = tmp_path / "sites"
    shutil.copytree(DEMO, root / "demo")
    p = root / "demo" / "site.yml"
    p.write_text(p.read_text().replace("    role: gateway\n", f"    role: gateway\n    connect: {{host: 127.0.0.1, port: {silent}}}\n"))
    git(root, "init", "-q")
    git(root, "add", ".")
    git(root, "commit", "-qm", "start")
    with TestClient(create_app(Config(root, monitor_interval=2, data=tmp_path / "data"))) as api:
        time.sleep(4)                                                      # it is being asked right now
        for what in ("", "/status", "/live", "/pending", "/history"):
            t = time.time()
            assert api.get(f"/api/sites/demo{what}").status_code == 200
            assert time.time() - t < 3, what
        assert api.put("/api/sites/demo/clients/tablet", json=TABLET).status_code == 200
        end = time.time() + 40
        while time.time() < end:
            gw = api.get("/api/sites/demo/live").json()["devices"]["gw"]
            if gw.get("error"):
                break
            time.sleep(1)
        else:
            raise AssertionError(f"nobody says that it is off: {gw}")


def test_nothing_waits_without_end():
    """Every program and every connection the controller starts has a time
    limit. Only git and tar on our own files need none."""
    src, found = Path(__file__).parents[1] / "src/lcc", []
    for f in sorted(src.rglob("*.py")):
        for n in ast.walk(ast.parse(f.read_text())):
            what = ast.unparse(n.func).split(".") if isinstance(n, ast.Call) else [""]
            if what[-1] not in ("urlopen", "create_connection", "communicate") and (len(what), what[0]) != (2, "subprocess") or what[-1] in ("Popen", "CompletedProcess", "TimeoutExpired") or any(k.arg == "timeout" for k in n.keywords):
                continue
            if n.args and ast.unparse(n.args[0]).startswith(("['git', '-C'", "['tar'")):
                continue
            found.append(f"{f.name}:{n.lineno} {ast.unparse(n)[:80]}")
    assert not found


# --- storage ----------------------------------------------------------------------------

@pytest.mark.skipif(subprocess.run(["unshare", "-rm", "true"], capture_output=True).returncode != 0, reason="no user namespaces")
def test_a_full_disk_leaves_the_site_as_it_was(tmp_path):
    """A small disk of its own, filled to the last byte before the save."""
    disk = tmp_path / "disk"
    disk.mkdir()
    code = textwrap.dedent(f"""
        import os, shutil, subprocess, sys
        from pathlib import Path
        from fastapi.testclient import TestClient
        from lcc.server import Config, create_app
        root = Path({str(disk)!r}) / "sites"
        shutil.copytree({str(DEMO)!r}, root / "demo")
        g = lambda *a: subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", *a], capture_output=True, text=True).stdout
        g("init", "-q"); g("add", "."); g("commit", "-qm", "start")
        before = (root / "demo/site.yml").read_bytes()
        api = TestClient(create_app(Config(root, monitor_interval=0, data=Path({str(tmp_path)!r}) / "data")), "http://localhost", raise_server_exceptions=False)
        fill = open(Path({str(disk)!r}) / "fill", "wb")
        try:
            while True: fill.write(b"x" * 4096); fill.flush()
        except OSError: pass
        r = api.put("/api/sites/demo/clients/tablet", json={TABLET!r})
        same = (root / "demo/site.yml").read_bytes() == before
        try: fill.close()
        except OSError: pass
        os.unlink(fill.name)
        again = api.put("/api/sites/demo/clients/tablet", json={TABLET!r})
        print(r.status_code, same, again.status_code, repr(g("status", "--porcelain", "--untracked-files=no")))
    """)
    r = subprocess.run(["unshare", "-rm", "sh", "-c", 'mount -t tmpfs -o size=3m lab "$1" && exec "$2" -c "$3"', "sh", str(disk), sys.executable, code],
                       capture_output=True, text=True, env=os.environ)
    assert r.stdout.split(maxsplit=3)[1:] == ["True", "200", "''\n"], r.stdout + r.stderr[-800:]
    assert int(r.stdout.split()[0]) >= 400


# --- a new version -----------------------------------------------------------------------

def test_a_new_version_comes_up_at_the_next_look(here):
    r = here.api.get("/next/")
    assert r.headers["cache-control"] == "no-store"
    for f in ("app.js", "store.js"):
        r = here.api.get(f"/next/{f}")
        assert r.status_code == 200 and r.headers["cache-control"] == "no-cache" and r.headers["etag"]


def test_a_key_never_seen_is_not_a_changed_one():
    from lcc.transport import OTHER_KEY, plain
    end = "Host key verification failed."
    assert "not known here yet" in plain(f"No ED25519 host key is known for 192.0.2.1 and you have requested strict checking.\n{end}")
    assert plain(f"@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\n{end}") == plain(end) == OTHER_KEY


def test_no_name_is_given_twice():
    """A second FIRST further down a file changes what the first one meant, without a word."""
    twice = []
    for f in sorted((Path(__file__).parents[1] / "src/lcc").glob("*.py")):
        names: dict[str, int] = {}
        for n in ast.parse(f.read_text()).body:
            given = [n.name] if isinstance(n, (ast.FunctionDef, ast.ClassDef)) else \
                [x.id for t in n.targets for x in ast.walk(t) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)] if isinstance(n, ast.Assign) else []
            twice += [f"{f.name}:{n.lineno} {x}, as in line {names[x]}" for x in given if x in names]
            names |= dict.fromkeys(given, n.lineno)
    assert not twice
