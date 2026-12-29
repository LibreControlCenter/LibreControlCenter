"""Coming from every version that was released, and going back.

`versions/<version>/` holds what that version's own code wrote for the demo
site: its files, and its databases as SQL, a few rows of each table. For a new
release, its folder is added; none is ever changed. `lcc.tar.gz` is its code,
for the way there and back (here and in the lab).
"""

import json
import os
import sqlite3
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

from lcc import __version__, cli, older
from lcc import db as versions
from lcc.access import STEPS as ACCOUNTS
from lcc.access import Accounts
from lcc.load import load_facts, load_site
from lcc.render import render
from lcc.store import STEPS, Store

ALL = sorted((Path(__file__).parent / "versions").iterdir(), key=lambda p: tuple(map(int, p.name.split("."))))
KEPT = [p for p in ALL if (p / "site.sql").exists()]


def written(path, sql):
    db = sqlite3.connect(path)
    db.executescript(sql.read_text())
    rows = {t: db.execute(f"select * from {t} order by 1, 2").fetchall()
            for (t,) in db.execute("select name from sqlite_master where type = 'table'").fetchall()}
    db.close()
    return rows


@pytest.mark.parametrize("old", ALL, ids=lambda p: p.name)
def test_a_site_from_then_is_understood(old):
    site, facts = load_site(old), load_facts(old)
    for d in site.devices:
        assert render(site, d.name, facts.get(d.name))


@pytest.mark.parametrize("old", KEPT, ids=lambda p: p.name)
def test_nothing_is_lost_on_the_way_here(old, tmp_path):
    path = tmp_path / "home.db"
    was = written(path, old / "site.sql")
    assert was["usage"] and was["events"] and was["credentials"]
    s = Store(path)
    assert s.db.execute("pragma user_version").fetchone()[0] == len(STEPS)
    for table, rows in was.items():
        assert s.db.execute(f"select * from {table} order by 1, 2").fetchall() == rows, table
    # And it goes on from there.
    s.event("line", "The internet is gone", "bad")
    s.prune(time.time(), 90, 30)
    s.db.close()
    assert Store(path).note("told") == "yes"


@pytest.mark.parametrize("old", KEPT, ids=lambda p: p.name)
def test_and_the_way_back(old, tmp_path):
    """What the old version does with a file that this one has written: its own
    tables are there, with the columns it knows, in the same order."""
    before, after = tmp_path / "a.db", tmp_path / "b.db"
    was = written(before, old / "site.sql")
    Store(after).db.close()
    a, b = sqlite3.connect(before), sqlite3.connect(after)
    for table in was:
        assert a.execute(f"pragma table_info({table})").fetchall() == b.execute(f"pragma table_info({table})").fetchall(), table


@pytest.mark.parametrize("old", [p for p in KEPT if (p / "site.accounts.sql").exists()], ids=lambda p: p.name)
def test_who_had_an_account_still_gets_in(old, tmp_path):
    path = tmp_path / "accounts.db"
    written(path, old / "site.accounts.sql")
    acc = Accounts(path)
    assert acc.who(acc.login("anna", "a long enough password", "192.0.2.1")["token"]).may("home", "everything")


# --- steps, as they will come

ONE, TWO = "create table a (x int);\ninsert into a values (1);", "alter table a add column y text;"


def test_a_step_is_done_once_and_leaves_a_copy(tmp_path):
    path = tmp_path / "x.db"
    db = sqlite3.connect(path)
    versions.prepare(db, path, [ONE])
    versions.prepare(db, path, [ONE])
    assert not (tmp_path / "x.db.v1").exists()
    versions.prepare(db, path, [ONE, TWO])
    assert db.execute("select * from a").fetchall() == [(1, None)]
    copy = sqlite3.connect(tmp_path / "x.db.v1")
    assert copy.execute("select * from a").fetchall() == [(1,)] and copy.execute("pragma user_version").fetchone() == (1,)
    assert (tmp_path / "x.db.v1").stat().st_mode & 0o777 == 0o600


def test_a_step_that_fails_changes_nothing(tmp_path):
    path = tmp_path / "x.db"
    db = sqlite3.connect(path)
    versions.prepare(db, path, [ONE])
    with pytest.raises(sqlite3.Error):
        versions.prepare(db, path, [ONE, TWO + "\nalter table nothing add column z;"])
    assert db.execute("select * from a").fetchall() == [(1,)] and db.execute("pragma user_version").fetchone() == (1,)
    versions.prepare(db, path, [ONE, TWO])


def test_a_file_from_the_future_is_left_alone(tmp_path):
    path = tmp_path / "x.db"
    db = sqlite3.connect(path)
    versions.prepare(db, path, [ONE])
    versions.prepare(db, path, [ONE, TWO])
    with pytest.raises(RuntimeError, match=r"newer version.*x\.db\.v1"):
        versions.prepare(db, path, [ONE])


# --- the way back, with the code of the version it leads to

SHAPE = """
import json, sys
from lcc.model import Site
s = Site.model_json_schema(); defs = s["$defs"]; out = set()
def walk(n, path, seen):
    if "$ref" in n:
        r = n["$ref"].split("/")[-1]
        return None if r in seen else walk(defs[r], path, seen | {r})
    for x in [x for k in ("anyOf", "oneOf", "allOf") for x in n.get(k, [])]:
        walk(x, path, seen)
    out.update(f"{path}={e}" for e in n.get("enum", []) + ([n["const"]] if "const" in n else []))
    if isinstance(n.get("items"), dict):
        walk(n["items"], path + "[]", seen)
    if isinstance(n.get("additionalProperties"), dict):
        names = n.get("propertyNames", {})
        names = defs[names["$ref"].split("/")[-1]] if "$ref" in names else names
        for k in names.get("enum", ["*"]):
            out.add(f"{path}.{k}")
            walk(n["additionalProperties"], f"{path}.{k}", seen)
    for k, v in n.get("properties", {}).items():
        p = f"{path}.{k}" if path else k
        out.add(p)
        walk(v, p, seen)
walk(s, "", frozenset())
print(json.dumps(sorted(out)))
"""


def run(source, code, *args):
    r = subprocess.run([sys.executable, "-c", code, *args], env=os.environ | {"PYTHONPATH": str(source)}, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-1500:]
    return r.stdout


@pytest.fixture(scope="module")
def v043(tmp_path_factory):
    d = tmp_path_factory.mktemp("v043")
    with tarfile.open(Path(__file__).parent / "versions/0.4.3/lcc.tar.gz") as t:
        t.extractall(d, filter="data")
    return d / "src"


def test_every_setting_that_is_new_is_known_as_new(v043):
    was, now = (set(json.loads(run(s, SHAPE))) for s in (v043, Path(older.__file__).parent.parent))
    new = {p: words for paths in older.NEW.values() for p, words in paths.items()}
    assert not was & set(new) and set(new) <= now
    below = lambda p: any(p == n or p.startswith((n + ".", n + "=", n + "[")) for n in new)   # noqa: E731
    assert [p for p in now - was if not below(p)] == []
    assert older.DATABASES[__version__] == (len(ACCOUNTS), len(STEPS))
    assert len(older.ACCOUNTS_BACK) == len(ACCOUNTS) - 1 and len(older.SITE_BACK) == len(STEPS) - 1


def test_a_paused_login_does_not_get_in_with_an_older_version(tmp_path):
    path = tmp_path / "home.db"
    s = Store(path)
    for cid, serial, at in (("p1", "", 5), ("c1", "ab", 5), ("p2", "", 0)):
        s.put_credential({"id": cid, "kind": "password", "name": cid, "made": 1, "serial": serial, "client": "phone", "paused": at})
    s.db.close()
    versions.back(path, 3, STEPS, older.SITE_BACK)
    db = sqlite3.connect(path)
    assert [r[0] for r in db.execute("select id from credentials")] == ["p2"] == [r[0] for r in db.execute("select id from owners")]
    assert [r[0] for r in db.execute("select serial from revoked")] == ["ab"] and not db.execute("select 1 from sqlite_master where name = 'paused'").fetchone()


def controller(tmp_path):
    sites, data = tmp_path / "sites", tmp_path / "data"
    here = Path(__file__).parent / "versions/0.4.3"
    (sites / "home").mkdir(parents=True)
    for f in ("site.yml", "secrets.yml"):
        (sites / "home" / f).write_text((here / f).read_text())
    data.mkdir()
    written(data / "accounts.db", here / "site.accounts.sql")
    written(data / "home.db", here / "site.sql")
    return sites, data


def test_the_older_version_goes_on_where_this_one_stopped(tmp_path, v043, capsys):
    sites, data = controller(tmp_path)
    s = Store(data / "home.db")
    s.event("line", "since the update", "bad")
    s.db.close()
    acc = Accounts(data / "accounts.db")
    acc.put("ben", {"*": "look"}, "another long password")
    with sqlite3.connect(data / "accounts.db") as db:
        db.execute("update users set factor = 'x' where name = 'ben'")
        db.execute("insert into passkeys values ('x', 'ben', 'phone', 'x', 'x', 0, 0, null)")
    ask = ["older", "0.4.3", str(sites), "--data", str(data)]
    login = "import sys\nfrom pathlib import Path\nfrom lcc.access import Accounts\nprint(bool(Accounts(Path(sys.argv[1])).login('ben', 'another long password', '192.0.2.1')))"
    assert cli.main(ask) == 0
    assert "ben gets in with the password alone" in (said := capsys.readouterr().out) and "ben cannot sign in with a passkey" in said and "Nothing is changed yet" in said
    assert sqlite3.connect(data / "accounts.db").execute("pragma user_version").fetchone() == (len(ACCOUNTS),)
    assert cli.main([*ask, "--do"]) == 0
    assert "True" in run(v043, login, str(data / "accounts.db"))
    assert "since the update" in run(v043, "import sys\nfrom pathlib import Path\nfrom lcc.store import Store\nprint(Store(Path(sys.argv[1])).db.execute('select text from events').fetchall())", str(data / "home.db"))
    # How it was is beside it, and this version takes it up again.
    assert sqlite3.connect(data / f"accounts.db.v{len(ACCOUNTS)}").execute("select factor from users where name = 'ben'").fetchone() == ("x",)
    assert Accounts(data / "accounts.db").login("ben", "another long password", "192.0.2.1")


def test_what_the_older_version_does_not_know_is_named(tmp_path, v043, capsys):
    sites, data = controller(tmp_path)
    f = sites / "home/site.yml"
    raw = f.read_text()
    assert cli.main(["older", "0.4.3", str(sites), "--data", str(data)]) == 0
    f.write_text(raw + "\nfollows: {site: other, parts: [dns]}\n")
    assert cli.main(["older", "0.4.3", str(sites), "--data", str(data), "--do"]) == 1
    assert "site home: follows: settings from another site" in capsys.readouterr().out
    doc = {"networks": [{"name": "lan", "address": "10.0.0.1/23"}, {"name": "x", "address": "10.1.0.1/24"}],
           "devices": [{"name": "gw", "role": "gateway", "wan": {"port": "eth1", "proto": "pppoe", "vlan": 7}}, {"name": "sw", "role": "switch"}]}
    assert older.not_understood(doc, "0.4.3") == [
        "devices gw.wan.proto: PPPoE", "devices gw.wan.vlan: a VLAN tag on the internet line", "devices sw.role: a switch as a device",
        "network lan: 10.0.0.1/23, it knows only /24"]
    assert older.not_understood(doc, __version__) == []


@pytest.mark.parametrize("to", ["0.2.0", "9.9.9", __version__])
def test_there_is_no_way_to(tmp_path, to, capsys):
    sites, data = controller(tmp_path)
    assert cli.main(["older", to, str(sites), "--data", str(data)]) != 0


def test_a_way_back_that_fails_changes_nothing(tmp_path):
    path = tmp_path / "x.db"
    db = sqlite3.connect(path)
    versions.prepare(db, path, [ONE, TWO])
    db.close()
    with pytest.raises(sqlite3.Error):
        versions.back(path, 1, [ONE, TWO], ["alter table a drop column y; alter table nothing drop column z;"])
    db = sqlite3.connect(path)
    assert db.execute("select * from a").fetchall() == [(1, None)] and db.execute("pragma user_version").fetchone() == (2,)
