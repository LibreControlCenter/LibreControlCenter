"""What somebody without an account can do to the controller: nothing that lasts."""
import threading
import time

import pytest
from fastapi import HTTPException

from lcc import access, factor, oidc
from test_access import PASSWORDS, come, ctl, quick  # noqa: F401


def status(call, *a, **k):
    with pytest.raises(HTTPException) as e:
        call(*a, **k)
    return e.value.status_code


def test_nobody_sends_more_than_fits(come):  # noqa: F811
    c = come()
    r = c.post("/api/login", content=b"x" * 70_000, headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    # Without saying how much it is: that is what `content` from a generator does.
    r = c.post("/api/login", content=(b"x" * 10_000 for _ in range(10)), headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    assert c.post("/api/login", content=b"{}", headers={"Content-Length": "-5"}).status_code == 413
    eve = come("root")
    assert eve.post("/api/sites/a/changes", json={"message": "x" * 100_000, "ops": []}).status_code != 413
    assert eve.post("/api/sites/a/changes", content=b" " * (2 ** 24 + 1)).status_code == 413


def test_the_record_does_not_grow_without_end(come, ctl, monkeypatch):  # noqa: F811
    monkeypatch.setattr(access, "STRANGERS", 3)
    c, was = come(), ctl.accounts.newest()
    for i in range(8):
        c.post("/api/login", json={"name": f"x{i}", "password": "wrong"})
        c.post("/api/login/passkey/new")
    assert ctl.accounts.newest() - was == 3
    come("eve")                                       # whoever gets in is written down all the same
    assert ctl.accounts.record()[0]["user"] == "eve" and ctl.accounts.newest() - was == 4


def test_many_addresses_of_one_count_as_one(ctl):  # noqa: F811
    acc = ctl.accounts
    for i in range(access.TRIES):
        assert status(acc.right, "eve", "wrong", f"2001:db8:1:2::{i}") == 401
    assert status(acc.right, "eve", PASSWORDS["eve"], "2001:db8:1:2:ffff::9") == 429
    acc.right("eve", PASSWORDS["eve"], "2001:db8:1:3::1")
    acc.right("eve", PASSWORDS["eve"], "192.0.2.7")
    assert access.whence("::ffff:192.0.2.7") == "192.0.2.7" and access.whence("testclient") == "testclient"


def test_a_crowd_at_the_login_does_not_hold_up_the_rest(ctl, monkeypatch):  # noqa: F811
    go, acc, got = threading.Event(), ctl.accounts, []
    monkeypatch.setattr(access, "fits", lambda *a: go.wait(10) and False)

    def one(i):
        got.append(status(acc.right, "eve", "wrong", f"192.0.2.{i}"))
    all_ = [threading.Thread(target=one, args=(i,)) for i in range(access.QUEUE + 5)]
    for t in all_:
        t.start()
    end = time.time() + 5
    while len(got) < 5 and time.time() < end:
        time.sleep(.01)
    assert got == [429] * 5
    go.set()
    for t in all_:
        t.join()
    assert got.count(401) == access.QUEUE and acc.tries.waiting == 0


def test_the_pause_after_wrong_codes_grows(ctl, monkeypatch):  # noqa: F811
    acc, now = ctl.accounts, [2_000_000_000.0]
    monkeypatch.setattr(access.time, "time", lambda: now[0])
    secret = acc.factor_new("eve")
    code = lambda: factor.code(secret, int(now[0] // 30))  # noqa: E731
    acc.factor_on("eve", code())
    login = lambda c: acc.login("eve", PASSWORDS["eve"], "192.0.2.7", c)  # noqa: E731
    for pause in (60, 120, 240, 480, 960, 1920, 3600, 3600):
        for _ in range(access.TRIES):
            assert status(login, "zzzzzz") == 401
        now[0] += pause - 1
        assert status(login, code()) == 429 and login(None) is None
        now[0] += 1
    assert login(code())["token"]
    now[0] += 60
    assert status(login, "zzzzzz") == 401 and login(code())["token"]      # and it begins anew


def test_a_token_makes_no_other_tokens(come):  # noqa: F811
    c = come("eve")
    t = c.post("/api/tokens", json={"label": "script"}).json()["token"]
    script = come()
    script.headers["Authorization"] = f"Bearer {t}"
    assert script.get("/api/sites").status_code == 200
    assert script.post("/api/tokens", json={"label": "for ever", "days": 0}).status_code == 403
    assert len(c.get("/api/tokens").json()) == 1


def test_a_company_that_does_not_answer_is_not_asked_by_everybody(monkeypatch):
    c = oidc.Company(oidc.Settings(issuer="https://login.example.com", client_id="x", url="https://net.example.com", rights={"g": {"*": "look"}}))
    asked, now = [], [1000.0]
    monkeypatch.setattr(oidc.time, "time", lambda: now[0])

    def ask(url, *a):
        asked.append(url)
        raise oidc.No("it does not answer")
    c._ask = ask
    for _ in range(5):
        with pytest.raises(oidc.No, match="does not answer"):
            c.begin()
    assert len(asked) == 1
    now[0] += 11
    with pytest.raises(oidc.No):
        c.begin()
    assert len(asked) == 2
