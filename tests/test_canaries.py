"""A word of its own in everything that is secret, and then every answer is searched for them."""
import json
import re

import pytest

from lcc import access, server
from lcc.load import _yaml, load_site, write_secrets
from test_access import applied, come, ctl, fill, quick          # noqa: F401

GROUPS = {"leo": 0, "eve": 1, "olga": 2}


@pytest.fixture
def marked(ctl, monkeypatch):            # noqa: F811
    """Site a with a word in each secret, at first and after a change, and b with others."""
    def nobody(*a, **k):
        raise RuntimeError("no answer")
    monkeypatch.setattr(server.actions, "shell", nobody)
    monkeypatch.setattr(server, "gather_facts", nobody)
    words = {}
    for site in ("a", "b"):
        d = ctl.site_dir(site)
        names = list((_yaml().load((d / "secrets.yml").read_text()) or {}))
        for turn in ("Old", "New"):
            def put(s):
                for i, n in enumerate(names):
                    word = f"canary{site.upper()}{turn}{i:02d}"
                    s[n] = f"$5$canary$canary{site.upper()}{turn}{i:02d}aaaaaaaaaaaaaaaaaaaaaaa" if n.endswith("hash") else word          # noqa: B023
                    words[word] = n                                                                          # noqa: B023
            write_secrets(d, put)
            assert load_site(d)
            ctl._commit(d, ["secrets.yml"], f"{turn} secrets", "root")
            if turn == "Old":
                applied(ctl, site)
    ctl.words = words
    return ctl


def answers(ctl, c, site):               # noqa: F811
    """What every GET says, and what comes back when something is wrong or right."""
    head = ctl.history(site, 5)
    for route in access.ROUTES:
        method, path = route.split(" ")
        path = path.replace("{site}", site).replace("{commit}", head[1]["commit"] if site == "a" else "0" * 40)
        if method == "GET":
            yield route, c.get(fill(path))
            if path.endswith("clients"):
                for coll in ("wlans", "networks", "devices", "rules", "groups", "redirects", "lists"):
                    yield route, c.get(path.replace("clients", coll))
        elif method in ("PUT", "POST", "PATCH") and "/login" not in path and "/copy" not in path and "/logout" not in path:
            for body in ({}, {"value": "x"}, ["x"]):
                yield route, c.request(method, fill(path), json=body)


@pytest.mark.parametrize("name", list(GROUPS))
def test_no_answer_has_a_secret_in_it(marked, come, name):          # noqa: F811
    c, found, told = come(name), set(), 0
    for site in ("a", "b"):
        for route, r in answers(marked, c, site):
            told += r.status_code == 200
            text = r.text + json.dumps(dict(r.headers))
            found |= {(route, marked.words[w]) for w in set(re.findall(r"canary[AB](?:Old|New)\d\d", text))}
    assert told > 20, "nothing was asked"
    # Whoever may do everyday things may show the password of a Wi-Fi, and that is noted.
    shown = {("POST /api/sites/{site}/wlans/{wlan}/join", "wifi_main")} if name != "leo" else set()
    assert found <= shown


def test_no_line_of_the_log_has_one(marked, come, capfd):           # noqa: F811
    c = come("root")
    for site in ("a", "b"):
        for _ in answers(marked, c, site):
            pass
    out = "".join(capfd.readouterr())
    assert not re.findall(r"canary[AB](?:Old|New)\d\d", out)
    rows = json.dumps(marked.accounts.record(limit=1000))
    assert "canary" not in rows


def test_what_only_goes_beyond_one_site_stays_there(marked, come):  # noqa: F811
    """The routes that name no site ask for each of them."""
    store = marked.store("a")
    from lcc.store import Store
    f = dict.fromkeys(Store.FOUND, 0) | {"kind": "address", "whose": "02:00:00:00:00:99", "who": "x", "ip": "", "role": "client", "subject": "x", "severity": "likely",
                                         "family": "address", "state": "open", "evidence": {}, "last": int(__import__("time").time())}
    for s in (store, marked.store("b")):
        s.put_finding(f)
    marked.accounts.put("leo", {"*": "look"})
    marked.accounts.put("eve", {"*": "everyday"})
    assert come("leo").get("/api/findings").json()["list"] == [] and come("eve").get("/api/findings").json()["list"]
    olga = come("olga")
    assert olga.post("/api/across/bring", json={"sites": ["b"]}).json()["sites"]["b"]["error"] == "no site 'b'"
    assert olga.post("/api/rollouts", json={"sites": ["b"]}).status_code == 404
    r = come("root").post("/api/rollouts", json={"sites": ["b"], "at": 4102444800}).json()
    assert olga.get("/api/rollouts").json() == []
    assert olga.post(f"/api/rollouts/{r['id']}/stop").status_code == 404 and olga.post(f"/api/rollouts/{r['id']}/go-on").status_code == 404
    assert 'site="b"' not in olga.get("/api/metrics").text
