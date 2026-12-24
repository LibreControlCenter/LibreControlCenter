"""Two controllers (lcc.second): the copy, taking over, and the one that comes back."""
import json
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import uvicorn

from lcc import access, actions, credentials, second, state, transport
from lcc.load import load_site
from lcc.server import Config
from lcc.transport import Ssh, Unreachable

DEMO = Path(__file__).parent.parent / "examples" / "demo"
PW = "long-enough-password"


class Box:
    """One of the two machines. What would start the program anew starts it anew here."""
    def __init__(self, root: Path, port: int):
        self.root, self.port, self.url, self.partner = root, port, f"http://127.0.0.1:{port}/", None
        self.server, self.thread, self.starts = None, None, 0
        (root / "sites").mkdir(parents=True)
        (root / "vault").write_text("the vault password\n")

    def start(self):
        cfg = Config(self.root / "sites", vault_password_file=str(self.root / "vault"), data=self.root / "data", monitor_interval=0, partner=self.partner)
        self.app = second.choose(cfg, self.again)
        self.cfg = cfg
        self.server = uvicorn.Server(uvicorn.Config(self.app, port=self.port, log_level="error", timeout_graceful_shutdown=1))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        while not self.server.started:
            time.sleep(0.02)
        self.starts += 1
        return self

    def stop(self):
        if self.thread:
            self.server.should_exit = True
            self.thread.join(5)
            self.thread = None

    def again(self):
        self.stop()
        self.start()

    def call(self, path, body=None, method=None, token=None):
        r = urllib.request.Request(self.url + "api/" + path, None if body is None else json.dumps(body).encode(),
                                   {"Content-Type": "application/json"} | ({"Authorization": f"Bearer {token}"} if token else {}), method=method)
        try:
            with urllib.request.urlopen(r, timeout=30) as a:
                return a.status, json.loads(a.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def login(self):
        return self.call("login", {"name": "root", "password": PW})[1]["token"]

    def take(self, **more):
        return self.call("second/take", {"name": "root", "password": PW} | more)

    @property
    def role(self):
        return second.Standing.load(self.root / "data").role

    @property
    def ctl(self):
        return self.app.state.controller


def until(what, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if what():
                return
        except (OSError, AttributeError, KeyError):
            pass
        time.sleep(0.05)
    raise AssertionError("it did not come to that")


@pytest.fixture
def two(tmp_path, monkeypatch):
    monkeypatch.setitem(access.SCRYPT, "n", 2 ** 4)
    monkeypatch.setattr(second, "EVERY", 0.2)
    ports = []
    for _ in range(2):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
    a, b = (Box(tmp_path / n, p) for n, p in zip("ab", ports))
    a.partner, b.partner = b.url, a.url
    shutil.copytree(DEMO, a.root / "sites" / "demo")
    git = lambda *x: subprocess.run(["git", "-C", str(a.root / "sites"), *x], check=True, capture_output=True)      # noqa: E731
    git("init", "-q"), git("config", "user.name", "t"), git("config", "user.email", "t@t"), git("add", "."), git("commit", "-qm", "start")
    state.record(a.root / "sites/demo", ["gw"], state.head(a.root / "sites/demo"))
    access.Accounts(a.root / "data" / "accounts.db").put("root", {"*": "everything"}, PW)
    # No device is there. What is said to them is kept.
    said = []

    def ssh(host, port, args, cmd, given=None, seconds=20):
        said.append(cmd)
        return 0, "", ""
    monkeypatch.setattr(transport, "_ssh", ssh)
    a.said = said
    yield a, b
    a.stop(), b.stop()


def copied(b, a):
    until(lambda: b.app.state.second.have.keys() >= second.stamps(a.ctl).keys() and b.app.state.second.why is None
          and all(b.app.state.second.have[k][0][0] == v[0] for k, v in second.stamps(a.ctl).items() if k != "accounts.db"))


def test_handing_over_loses_nothing(two):
    a, b = two
    a.start(), b.start()
    assert a.role == "first" and b.role == "second"
    copied(b, a)
    # The second does nothing, and says so.
    assert b.call("sites")[0] == 503 and b.call("sites/demo/apply", {})[0] == 503
    assert b.call("second")[1]["silent"] is None and urllib.request.urlopen(b.url).url == b.url + "second/"
    root = a.login()
    assert a.call("second", token=root)[1]["seen"] and a.call("second")[0] == 401
    # Changed a moment before: it comes along all the same.
    a.ctl.store("demo").put_credential({"id": "abc12345", "wlan": "main", "name": "Kim", "key": "kims-own-password", "made": 1})
    code, said = a.call("sites/demo/groups/late", {"name": "late"}, "PUT", root)
    assert code == 200, said
    assert b.take(password="not this one at all")[0] == 401 and a.role == "first"
    b.cfg.second_factor = True                       # the password alone is not enough here
    assert b.take()[0] == 403 and a.role == "first"
    b.cfg.second_factor = False
    assert b.take() == (200, {"ok": True})
    until(lambda: b.starts == 2 and a.starts == 2)
    assert b.role == "first" and a.role == "second"
    root = b.login()
    assert any(g["name"] == "late" for g in b.call("sites/demo", token=root)[1]["groups"])
    assert [c["name"] for c in b.ctl.store("demo").credentials()] == ["Kim"] and not b.ctl.store("demo").note(credentials.LEARN)
    assert state.applied(b.root / "sites/demo", ["gw"])["gw"] and b.cfg.ssh.turn.startswith("2 ")
    # And back again: the same way round.
    copied(a, b)
    assert a.take() == (200, {"ok": True})
    until(lambda: a.starts == 3 and b.starts == 3)
    assert a.role == "first" and b.role == "second" and a.cfg.ssh.turn.startswith("3 ")
    assert (a.root / "data/before-3/sites/demo/site.yml").exists()


def test_not_while_it_applies(two):
    a, b = two
    a.start(), b.start()
    copied(b, a)
    go = threading.Event()
    a.ctl.start("demo", "apply", "t", ["gw"], lambda job: go.wait(20))
    code, said = b.take()
    assert code == 409 and "still at work on demo" in said["detail"] and a.ctl.closed is None and b.role == "second"
    go.set()
    until(lambda: not a.ctl._busy)
    assert b.take()[0] == 200


def test_the_first_is_gone_and_comes_back(two):
    a, b = two
    a.start(), b.start()
    copied(b, a)
    a.stop()
    code, said = b.take()
    assert code == 200 and "does not answer" in said["silent"] and b.role == "second"          # asked once more
    b.app.state.second.me.save(b.root / "data")
    assert b.take(sure=True) == (200, {"ok": True})
    until(lambda: b.starts == 2)
    assert b.role == "first" and b.ctl.store("demo").note(credentials.LEARN) == "yes"
    before = (a.root / "sites/demo/site.yml").read_text()
    # It asks before it does anything.
    a.start()
    assert a.role == "second" and a.call("sites")[0] == 503 and (a.root / "sites/demo/site.yml").read_text() == before
    copied(a, b)


def test_it_comes_back_and_cannot_ask(two, monkeypatch):
    """The line between them is cut, and both still reach the devices."""
    a, b = two
    a.start(), b.start()
    copied(b, a)
    monkeypatch.setattr(second.Peer, "ask", lambda *x, **k: (_ for _ in ()).throw(second.No("cut")))
    assert b.take(sure=True)[0] == 200
    until(lambda: b.starts == 2)
    assert a.role == b.role == "first"
    # Whoever dials a device now is told by it.
    monkeypatch.setattr(transport, "_ssh", lambda *x, **k: (97, "", "lcc-turn 2\n"))
    site = load_site(a.root / "sites/demo", str(a.root / "vault"))
    with pytest.raises(Unreachable, match="taken over"):
        transport.remote(site, "gw", a.cfg.ssh, "reboot")
    until(lambda: a.starts == 2)
    assert a.role == "second" and second.Standing.load(a.root / "data").turn == 2


def test_one_that_runs_steps_down(two):
    a, b = two
    monkey = second.Peer.ask
    a.start(), b.start()
    copied(b, a)
    root = a.login()
    try:                                                       # nobody answers b, but a can ask
        second.Peer.ask = lambda self, what, *x, **k: (_ for _ in ()).throw(second.No("cut")) if self.url.startswith(a.url) else monkey(self, what, *x, **k)
        assert b.take(sure=True)[0] == 200
        until(lambda: a.starts == 2)
    finally:
        second.Peer.ask = monkey
    assert a.role == "second" and a.call("sites", token=root)[0] == 503


def test_moving_in_begins_anew_where_it_was_stopped(two, monkeypatch):
    a, b = two
    a.start(), b.start()
    copied(b, a)
    a.stop(), b.stop()
    (b.root / "sites/old.txt").write_text("what was here")
    me = second.Standing.load(b.root / "data")
    second.Standing("taking", 2, me.id, True).save(b.root / "data")
    real, n = shutil.copy2, []

    def power_cut(*x, **k):
        n.append(1)
        if len(n) == 3:
            raise KeyboardInterrupt
        return real(*x, **k)
    monkeypatch.setattr(second.shutil, "copy2", power_cut)
    with pytest.raises(KeyboardInterrupt):
        b.start()
    assert b.role == "taking"
    monkeypatch.setattr(second.shutil, "copy2", real)
    b.start()
    assert b.role == "first" and state.head(b.root / "sites/demo") == state.head(a.root / "sites/demo")
    assert (b.root / "data/before-2/sites/old.txt").read_text() == "what was here"
    assert b.login()


def test_who_is_not_the_partner_hears_nothing(two, tmp_path):
    a, b = two
    a.start()
    for raw in (b"", b"x" * 40, second.seal(b"k" * 32, b'{"what": "status"}', b"ask"), b"x" * 70000):
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(urllib.request.Request(a.url + "api/partner", raw), timeout=5)
        assert e.value.code in (401, 413)
    old = second.seal(second.key_of(str(a.root / "vault")), json.dumps({"what": "status", "at": time.time() - 500, "turn": 1, "id": "x"}).encode(), b"ask")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(urllib.request.Request(a.url + "api/partner", old), timeout=5)
    assert e.value.code == 401
    (b.root / "vault").write_text("another one")
    b.start()
    until(lambda: "another vault password" in (b.app.state.second.why or ""))


def test_the_second_says_what_would_be_in_the_way(two, monkeypatch):
    a, b = two
    monkeypatch.setattr(transport, "_ssh", lambda *x, **k: (_ for _ in ()).throw(Unreachable("it does not accept the controller's SSH key")))
    a.start(), b.start()
    until(lambda: a.ctl.second.about.get("problems"))
    root = a.login()
    assert "SSH key" in a.call("second", token=root)[1]["late"]
    assert any(x["collection"] == "second" for x in a.call("sites/demo/advice", token=root)[1])
    # And that the first is silent, once.
    told = []
    b.app.state.second.watch.send = lambda url, body: told.append(body["message"])
    f = b.root / "data/copy/sites/demo/site.yml"
    copied(b, a)
    a.stop()
    f.write_text(f.read_text() + "\nalerts:\n  webhook: http://127.0.0.1:1/x\n" if "alerts:" not in f.read_text() else f.read_text())
    b.app.state.second.heard = time.time() - 1000
    until(lambda: told or load_site(f.parent, str(b.root / "vault")).alerts.webhook is None)


def test_the_second_is_older_than_the_first(two, monkeypatch):
    a, b = two
    a.start()
    monkeypatch.setattr(second.store, "STEPS", second.store.STEPS[:-1])
    b.start()
    until(lambda: any("newer version" in p for p in a.ctl.second.about.get("problems") or []))
    assert "newer version" in b.call("second")[1]["silent"] and not (b.root / "data/copy/demo.db").exists()


def test_one_program_for_one_that_was_the_second(two):
    a, b = two
    a.start(), b.start()
    copied(b, a)
    b.stop()
    b.partner = None
    with pytest.raises(RuntimeError, match="take-over"):
        b.start()
    from lcc.cli import main
    assert main(["take-over", str(a.root / "sites"), "--data", str(a.root / "data")]) == 1
    assert main(["take-over", str(b.root / "sites"), "--data", str(b.root / "data")]) == 0
    b.start()
    assert b.role == "first" and b.login()


@pytest.fixture
def page():
    pw = pytest.importorskip("playwright.sync_api")
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:  # no browser installed
            pytest.skip(f"no Chromium for Playwright: {e}")
        g = b.new_context(viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True).new_page()
        g.errors = []
        g.on("pageerror", lambda e: g.errors.append(str(e)))
        g.on("console", lambda m: "Content Security Policy" in m.text and g.errors.append(m.text))
        yield g
        b.close()
        assert not g.errors


def test_taking_over_from_the_phone(two, page):
    a, b = two
    a.start(), b.start()
    copied(b, a)
    page.goto(f"{a.url}next/#t={a.login()}/")
    page.locator("main").wait_for()
    page.goto(a.url + "next/#/settings?partner")
    page.reload()
    page.get_by_text("every device lets it in").wait_for()
    a.ctl.second.about = {"problems": ["ap-hall: it does not accept the controller's SSH key"]}
    b.app.state.second.problems = a.ctl.second.about["problems"]
    page.goto(a.url + "next/#/map")
    page.reload()
    page.get_by_text("Second controller needs a look").tap()
    page.get_by_text("ap-hall: it does not accept").wait_for()
    page.get_by_role("link", name="Open the second one").tap()
    page.get_by_text("This one has a copy of all of it").wait_for()
    assert page.evaluate("document.documentElement.scrollWidth") <= 390
    a.stop()
    page.get_by_text("The first one does not answer.").wait_for(timeout=15000)
    page.get_by_role("button", name="Take over").tap()
    page.get_by_label("Name").fill("root")
    page.get_by_label("Password").fill("not this one at all")
    page.get_by_role("button", name="Take over").tap()
    page.get_by_text("The name or the password is wrong").wait_for()
    page.get_by_label("Password").fill(PW)
    page.get_by_role("button", name="Take over").tap()
    page.get_by_role("button", name="Take over all the same").tap()
    page.get_by_role("heading", name="Sign in").wait_for(timeout=15000)
    assert b.role == "first"


def test_passwords_cannot_be_tried_through_on_the_second(two):
    a, b = two
    a.start(), b.start()
    copied(b, a)
    said = []
    for word in [*(f"wrong {i}" for i in range(access.TRIES)), PW]:
        req = urllib.request.Request(b.url + "api/second/take", json.dumps({"name": "root", "password": word}).encode(), {"Content-Type": "application/json"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=10)
        said.append(e.value.code)
    assert said == [401] * access.TRIES + [429] and b.role == "second"


# --- whose turn it is, on a device -------------------------------------------------------

def test_a_device_listens_to_the_latest(tmp_path):
    def say(turn, cmd="echo done"):
        text = Ssh(turn=turn).only(cmd).replace("/etc/lcc", str(tmp_path / "lcc"))
        r = subprocess.run(["sh", "-c", text], capture_output=True, text=True)
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    assert say(None) == (0, "done", "") and not (tmp_path / "lcc").exists()          # with one controller nothing is written
    assert say("1 aa") == say("1 aa") == (0, "done", "")
    assert say("2 bb") == (0, "done", "") and (tmp_path / "lcc/turn").read_text() == "2 bb\n"
    assert say("1 aa") == (97, "", "lcc-turn 2") and say("2 cc") == (97, "", "lcc-turn 2")
    assert say("2 bb", "cat; exit 3") == (3, "", "") and say("10 aa") == (0, "done", "") and say("9 bb")[0] == 97


def test_nothing_goes_around_it():
    """Every place that dials a device as the controller."""
    import re
    src = Path(transport.__file__).parent
    for f in src.glob("*.py"):
        for m in re.finditer(r'f"root@\{host\}", (.+)\]', f.read_text()):
            assert ".only(" in m[1] or f.name == "transport.py" and m[1] == "cmd", (f.name, m[0])
    text = (src / "transport.py").read_text()
    calls = [line.strip() for line in text.splitlines() if re.search(r"(?<!def )\b_ssh\(", line)]
    assert len(calls) == 3 and "ssh.only(cmd)" in calls[0] and all("FRESH" in x for x in calls[1:])    # a fresh device belongs to nobody yet


# --- what only the devices know ----------------------------------------------------------

def test_an_old_copy_does_not_take_logins_back(two, monkeypatch):
    """Handed out and revoked after the last copy: the lists on the devices count."""
    a, _ = two
    a.partner = None
    f = a.root / "sites/demo/site.yml"
    from ruamel.yaml import YAML
    y = YAML()
    doc = y.load(f.read_text())
    w = doc["wifi"]["wlans"][0]
    w["ppsk"], w["encryption"] = True, "psk2+ccmp"
    y.dump(doc, f.open("w"))
    a.start()
    site, store = load_site(f.parent, str(a.root / "vault")), a.ctl.store("demo")
    wid = next(x for x in site.wifi.wlans if x.ppsk).id
    base = {"wlan": wid, "made": 1, "until": 0}
    old = [base | {"id": "aaaa1111", "name": "Kim", "key": "kims-password"}, base | {"id": "bbbb2222", "name": "Sam", "key": "sams-password"},
           base | {"id": "cccc3333", "name": "Alex", "key": "alex-password"}]
    now = [old[0], old[2] | {"key": "alex-got-another"}, base | {"id": "dddd4444", "name": "Robin", "key": "robins password"}]
    creds = [{"kind": "password", "network": "", "vlan": 0, "seen": 0, "serial": ""} | c for c in now]
    sent, up = [], []

    def shell(s, dev, cmd, seconds, ssh, given=None, most=0):
        if not up:
            raise RuntimeError("no answer")
        if cmd.startswith("cat"):
            return credentials.listing(s, dev, creds, store) + "# whole\n"
        sent.append(given)
        return "done"
    monkeypatch.setattr(actions, "shell", shell)
    for c in old:
        store.put_credential(c)
    store.note(credentials.LEARN, "yes")
    seen = {"clients": []}
    snaps = {d.name: {"credentials": "of the one before"} for d in site.devices}
    credentials.settle(a.ctl, "demo", site, seen, snaps, time.time())
    assert "just taken over" in str(credentials.send(a.ctl, "demo", site)) and not sent      # nobody answers: nobody gets a list
    up.append(1)
    credentials.settle(a.ctl, "demo", site, seen, snaps, time.time())
    assert {c["id"]: c["key"] for c in store.credentials()} == {c["id"]: c["key"] for c in now}
    assert {c["name"] for c in store.credentials()} == {"Kim", "Alex", "Unknown dddd"}
    assert sent and all("sams-password" not in x and "robins password" in x for x in sent)
    assert "2 Wi-Fi logins that were new or changed there, and 1 that had been revoked" in store.events(5)[0]["text"]


def test_users_come_back_from_the_list_of_the_radius_server(two):
    a, _ = two
    a.partner = None
    a.start()
    store = a.ctl.store("demo")
    site = load_site(a.root / "sites/demo", str(a.root / "vault"))
    text = ("user 0 0 aaaa1111f00f00 kim\nuser 0 0 bbbb2222f00f00 sam's phone\n+users kim Cleartext-Password := 'it\\'s \\\\ fine'\n+users \n+users sam's phone \n")
    assert credentials.learn(store, site, {"gw": text}) == (2, 0)
    got = {c["id"]: c for c in store.credentials()}
    assert got["aaaa1111"]["key"] == "it's \\ fine" and got["aaaa1111"]["kind"] == "login" and got["bbbb2222"]["kind"] == "certificate"
